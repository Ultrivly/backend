use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use crate::audit::Actor;
use crate::identity::orgs::{record, require_member};
use crate::platform::authz::{self, Permission};
use crate::platform::error::{ServiceError, ServiceResult, invalid};
use crate::platform::events::{self, Cause};

use super::foreign_key_in_use;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SlaPolicy {
    pub id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub priority_id: Uuid,
    pub first_response_minutes: Option<i32>,
    pub resolution_minutes: Option<i32>,
}

pub async fn list_sla(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
) -> ServiceResult<Vec<SlaPolicy>> {
    require_member(conn, org_id, actor).await?;
    Ok(sqlx::query_as(
        "SELECT id, workspace_id, priority_id, first_response_minutes, resolution_minutes
         FROM sla_policies WHERE org_id = $1 ORDER BY created_at",
    )
    .bind(org_id)
    .fetch_all(conn)
    .await?)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SlaInput {
    pub workspace_id: Option<Uuid>,
    pub priority_id: Uuid,
    pub first_response_minutes: Option<i32>,
    pub resolution_minutes: Option<i32>,
}

pub async fn save_sla(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    input: SlaInput,
) -> ServiceResult<SlaPolicy> {
    let in_range = |m: Option<i32>| m.is_none_or(|m| (1..=525_600).contains(&m));
    if !in_range(input.first_response_minutes) || !in_range(input.resolution_minutes) {
        return Err(invalid(
            "resolution_minutes",
            "must be between 1 minute and 1 year",
        ));
    }
    if input.first_response_minutes.is_none() && input.resolution_minutes.is_none() {
        return Err(invalid(
            "resolution_minutes",
            "set a first response or resolution target",
        ));
    }
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    let policy: SlaPolicy = sqlx::query_as(
        "INSERT INTO sla_policies (id, org_id, workspace_id, priority_id, first_response_minutes, resolution_minutes)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (org_id, workspace_id, priority_id) DO UPDATE
             SET first_response_minutes = EXCLUDED.first_response_minutes,
                 resolution_minutes = EXCLUDED.resolution_minutes
         RETURNING id, workspace_id, priority_id, first_response_minutes, resolution_minutes",
    )
    .bind(Uuid::now_v7())
    .bind(org_id)
    .bind(input.workspace_id)
    .bind(input.priority_id)
    .bind(input.first_response_minutes)
    .bind(input.resolution_minutes)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| {
        if foreign_key_in_use(&err) {
            invalid("priority_id", "or workspace_id is not in this organization")
        } else {
            err.into()
        }
    })?;
    record(
        &mut tx,
        org_id,
        actor,
        "sla_policy.saved",
        "sla_policy",
        policy.id,
        json!({ "first_response_minutes": policy.first_response_minutes, "resolution_minutes": policy.resolution_minutes }),
    )
    .await?;
    tx.commit().await?;
    Ok(policy)
}

pub async fn delete_sla(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    let deleted = sqlx::query("DELETE FROM sla_policies WHERE org_id = $1 AND id = $2")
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
        "sla_policy.deleted",
        "sla_policy",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn apply_sla(
    conn: &mut PgConnection,
    org_id: Uuid,
    case_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE cases c SET
             first_response_due_at = c.created_at + make_interval(mins => sp.first_response_minutes),
             resolution_due_at = c.created_at + make_interval(mins => sp.resolution_minutes)
         FROM cases base
         LEFT JOIN LATERAL (
             SELECT first_response_minutes, resolution_minutes FROM sla_policies
             WHERE org_id = base.org_id AND priority_id = base.priority_id
               AND (workspace_id = base.workspace_id OR workspace_id IS NULL)
             ORDER BY workspace_id NULLS LAST LIMIT 1
         ) sp ON true
         WHERE base.id = c.id AND c.org_id = $1 AND c.id = $2",
    )
    .bind(org_id)
    .bind(case_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn mark_breaches(pool: &PgPool) -> sqlx::Result<usize> {
    let mut tx = pool.begin().await?;
    let breached: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE cases c SET sla_breached_at = now()
         FROM case_statuses s
         WHERE s.id = c.status_id AND c.sla_breached_at IS NULL AND c.deleted_at IS NULL
           AND s.category NOT IN ('resolved', 'closed')
           AND ((c.first_response_due_at < now() AND c.first_response_at IS NULL)
                OR (c.resolution_due_at < now() AND c.resolved_at IS NULL))
         RETURNING c.org_id, c.id",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (org_id, case_id) in &breached {
        events::emit(
            &mut tx,
            *org_id,
            "case.sla_breached",
            "case",
            *case_id,
            json!({ "case_id": case_id }),
            Cause::default(),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(breached.len())
}
