use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::audit::Actor;
use crate::identity::orgs::record;
use crate::platform::authz::{self, Permission};
use crate::platform::error::{ServiceError, ServiceResult, invalid, text};

use super::models::{Action, Definition};

#[derive(Debug, Clone, Serialize)]
pub struct Workflow {
    pub id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub name: String,
    pub enabled: bool,
    pub published_version_id: Option<Uuid>,
    pub latest_version: i32,
    pub definition: Definition,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

type WorkflowRow = (
    Uuid,
    Option<Uuid>,
    String,
    bool,
    Option<Uuid>,
    i32,
    Value,
    DateTime<Utc>,
    DateTime<Utc>,
);

macro_rules! workflow_select {
    () => {
        "SELECT w.id, w.workspace_id, w.name, w.enabled, w.published_version_id, v.version, v.definition,
                w.created_at, w.updated_at
         FROM workflows w
         JOIN LATERAL (SELECT version, definition FROM workflow_versions
                       WHERE workflow_id = w.id ORDER BY version DESC LIMIT 1) v ON true"
    };
}

fn workflow_from(row: WorkflowRow) -> ServiceResult<Workflow> {
    let (
        id,
        workspace_id,
        name,
        enabled,
        published_version_id,
        latest_version,
        definition,
        created_at,
        updated_at,
    ) = row;
    Ok(Workflow {
        id,
        workspace_id,
        name,
        enabled,
        published_version_id,
        latest_version,
        definition: serde_json::from_value(definition).map_err(anyhow::Error::from)?,
        created_at,
        updated_at,
    })
}

pub async fn list(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
) -> ServiceResult<Vec<Workflow>> {
    authz::require(conn, org_id, actor, Permission::WorkflowsManage).await?;
    let rows: Vec<WorkflowRow> = sqlx::query_as(concat!(
        workflow_select!(),
        " WHERE w.org_id = $1 ORDER BY w.name"
    ))
    .bind(org_id)
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(workflow_from).collect()
}

pub async fn get(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<Workflow> {
    authz::require(conn, org_id, actor, Permission::WorkflowsManage).await?;
    load(conn, org_id, id).await
}

async fn load(conn: &mut PgConnection, org_id: Uuid, id: Uuid) -> ServiceResult<Workflow> {
    let row: WorkflowRow = sqlx::query_as(concat!(
        workflow_select!(),
        " WHERE w.org_id = $1 AND w.id = $2"
    ))
    .bind(org_id)
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(ServiceError::NotFound)?;
    workflow_from(row)
}

async fn check_references(
    conn: &mut PgConnection,
    org_id: Uuid,
    definition: &Definition,
) -> ServiceResult<()> {
    for action in &definition.actions {
        let ok: bool =
            match action {
                Action::SetStatus { status } => sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM case_statuses WHERE org_id = $1 AND key = $2)",
                )
                .bind(org_id)
                .bind(status)
                .fetch_one(&mut *conn)
                .await?,
                Action::SetPriority { priority } => sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM case_priorities WHERE org_id = $1 AND key = $2)",
                )
                .bind(org_id)
                .bind(priority)
                .fetch_one(&mut *conn)
                .await?,
                Action::AssignTeam {
                    team_id: Some(team_id),
                } => {
                    sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM teams WHERE org_id = $1 AND id = $2)",
                    )
                    .bind(org_id)
                    .bind(team_id)
                    .fetch_one(&mut *conn)
                    .await?
                }
                Action::AssignUser {
                    user_id: Some(user_id),
                } => sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM memberships WHERE org_id = $1 AND user_id = $2)",
                )
                .bind(org_id)
                .bind(user_id)
                .fetch_one(&mut *conn)
                .await?,
                Action::Plugin {
                    install_id,
                    action,
                    input,
                } => {
                    crate::plugins::check_action(conn, org_id, *install_id, action, input).await?;
                    true
                }
                _ => true,
            };
        if !ok {
            return Err(invalid(
                "definition",
                "refers to a status, priority, team, or member that does not exist",
            ));
        }
    }
    Ok(())
}

pub async fn create(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    name: &str,
    workspace_id: Option<Uuid>,
    definition: Definition,
) -> ServiceResult<Workflow> {
    let name = text("name", name, 200)?;
    definition.validate()?;
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkflowsManage).await?;
    check_references(&mut tx, org_id, &definition).await?;
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO workflows (id, org_id, workspace_id, name) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(org_id)
        .bind(workspace_id)
        .bind(&name)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if err.as_database_error().and_then(|e| e.code()).as_deref() == Some("23503") {
                invalid("workspace_id", "is not a workspace in this organization")
            } else {
                err.into()
            }
        })?;
    insert_version(&mut tx, org_id, id, 1, &definition, actor).await?;
    record(
        &mut tx,
        org_id,
        actor,
        "workflow.created",
        "workflow",
        id,
        json!({ "name": name }),
    )
    .await?;
    let workflow = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(workflow)
}

async fn insert_version(
    conn: &mut PgConnection,
    org_id: Uuid,
    workflow_id: Uuid,
    version: i32,
    definition: &Definition,
    actor: Actor,
) -> ServiceResult<Uuid> {
    let id = Uuid::now_v7();
    let created_by = match actor {
        Actor::User(id) => Some(id),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO workflow_versions (id, org_id, workflow_id, version, definition, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(org_id)
    .bind(workflow_id)
    .bind(version)
    .bind(serde_json::to_value(definition).map_err(anyhow::Error::from)?)
    .bind(created_by)
    .execute(conn)
    .await?;
    Ok(id)
}

pub async fn update(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
    name: Option<&str>,
    definition: Option<Definition>,
) -> ServiceResult<Workflow> {
    let name = name.map(|n| text("name", n, 200)).transpose()?;
    if let Some(definition) = &definition {
        definition.validate()?;
    }
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkflowsManage).await?;
    let current = load(&mut tx, org_id, id).await?;
    if let Some(name) = &name {
        sqlx::query("UPDATE workflows SET name = $3 WHERE org_id = $1 AND id = $2")
            .bind(org_id)
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(definition) = &definition {
        check_references(&mut tx, org_id, definition).await?;
        insert_version(
            &mut tx,
            org_id,
            id,
            current.latest_version + 1,
            definition,
            actor,
        )
        .await?;
    }
    record(
        &mut tx,
        org_id,
        actor,
        "workflow.updated",
        "workflow",
        id,
        json!({ "name": name, "new_version": definition.is_some() }),
    )
    .await?;
    let workflow = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(workflow)
}

pub async fn set_enabled(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
    enabled: bool,
) -> ServiceResult<Workflow> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkflowsPublish).await?;
    let updated = sqlx::query(
        "UPDATE workflows SET enabled = $3,
             published_version_id = CASE WHEN $3 THEN
                 (SELECT id FROM workflow_versions WHERE workflow_id = $2 ORDER BY version DESC LIMIT 1)
             ELSE published_version_id END
         WHERE org_id = $1 AND id = $2",
    )
    .bind(org_id)
    .bind(id)
    .bind(enabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(ServiceError::NotFound);
    }
    record(
        &mut tx,
        org_id,
        actor,
        if enabled {
            "workflow.published"
        } else {
            "workflow.disabled"
        },
        "workflow",
        id,
        json!({}),
    )
    .await?;
    let workflow = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(workflow)
}

pub async fn delete(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkflowsManage).await?;
    sqlx::query("SET CONSTRAINTS workflows_published_version_fkey DEFERRED")
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query("DELETE FROM workflows WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ServiceError::NotFound);
    }
    record(
        &mut tx,
        org_id,
        actor,
        "workflow.deleted",
        "workflow",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
