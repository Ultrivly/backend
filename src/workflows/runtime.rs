use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::audit::Actor;
use crate::cases::messages;
use crate::cases::records::{self, Case, CaseChanges, normalize_tags};
use crate::platform::authz::{self, Permission};
use crate::platform::error::ServiceResult;
use crate::platform::events::{self, Cause, MAX_DEPTH};
use crate::platform::page::Page;
use crate::platform::secrets::Secrets;

use super::models::{Action, Condition, Definition, Field, Op};

const MAX_RUNS_PER_HOUR: i64 = 1000;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Run {
    pub id: Uuid,
    pub version_id: Uuid,
    pub event_id: Uuid,
    pub case_id: Option<Uuid>,
    pub status: String,
    pub steps: Value,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
}

pub async fn runs(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    workflow_id: Uuid,
    page: Page,
) -> ServiceResult<Vec<Run>> {
    authz::require(conn, org_id, actor, Permission::WorkflowsManage).await?;
    Ok(sqlx::query_as(
        "SELECT id, version_id, event_id, case_id, status, steps, error, created_at FROM workflow_runs
         WHERE org_id = $1 AND workflow_id = $2 AND ($3::uuid IS NULL OR id < $3)
         ORDER BY id DESC LIMIT $4",
    )
    .bind(org_id)
    .bind(workflow_id)
    .bind(page.cursor)
    .bind(page.limit + 1)
    .fetch_all(conn)
    .await?)
}

fn field_value(case: &Case, field: Field) -> Value {
    match field {
        Field::Status => json!(case.status),
        Field::StatusCategory => json!(case.status_category),
        Field::Priority => json!(case.priority),
        Field::SourceChannel => json!(case.source_channel),
        Field::TeamId => json!(case.team_id),
        Field::AssigneeUserId => json!(case.assignee_user_id),
        Field::Tags => json!(case.tags),
        Field::Subject => json!(case.subject),
        Field::Category => json!(case.category),
    }
}

pub fn matches(case: &Case, condition: &Condition) -> bool {
    let actual = field_value(case, condition.field);
    let empty =
        actual.is_null() || actual.as_array().is_some_and(|a| a.is_empty()) || actual == json!("");
    let as_text = |v: &Value| v.as_str().map(|s| s.to_lowercase());
    match condition.op {
        Op::IsEmpty => empty,
        Op::IsNotEmpty => !empty,
        Op::Eq => actual == condition.value,
        Op::Neq => actual != condition.value,
        Op::In => condition
            .value
            .as_array()
            .is_some_and(|options| options.contains(&actual)),
        Op::Contains => match (&actual, as_text(&condition.value)) {
            (Value::Array(items), _) => items.contains(&condition.value),
            (Value::String(s), Some(needle)) => s.to_lowercase().contains(&needle),
            _ => false,
        },
    }
}

pub async fn evaluate(pool: &PgPool, secrets: &Secrets, event_id: Uuid) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    let Some(event) = events::load(&mut conn, event_id).await? else {
        return Ok(());
    };
    if event.depth >= MAX_DEPTH || event.subject_type != "case" {
        return Ok(());
    }
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workflow_runs WHERE org_id = $1 AND created_at > now() - interval '1 hour'",
    )
    .bind(event.org_id)
    .fetch_one(&mut *conn)
    .await?;
    if recent >= MAX_RUNS_PER_HOUR {
        tracing::warn!(org_id = %event.org_id, "workflow run limit reached; skipping event");
        return Ok(());
    }
    let candidates: Vec<(Uuid, Option<Uuid>, Uuid, Value)> = sqlx::query_as(
        "SELECT w.id, w.workspace_id, v.id, v.definition FROM workflows w
         JOIN workflow_versions v ON v.id = w.published_version_id
         WHERE w.org_id = $1 AND w.enabled",
    )
    .bind(event.org_id)
    .fetch_all(&mut *conn)
    .await?;

    for (workflow_id, workspace_id, version_id, definition) in candidates {
        let Ok(definition) = serde_json::from_value::<Definition>(definition) else {
            continue;
        };
        if definition.trigger.event_kind() != event.kind {
            continue;
        }
        let run_id = Uuid::now_v7();
        let claimed = sqlx::query(
            "INSERT INTO workflow_runs (id, org_id, workflow_id, version_id, event_id, case_id, status)
             VALUES ($1, $2, $3, $4, $5, $6, 'skipped') ON CONFLICT (version_id, event_id) DO NOTHING",
        )
        .bind(run_id)
        .bind(event.org_id)
        .bind(workflow_id)
        .bind(version_id)
        .bind(event.id)
        .bind(event.subject_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if claimed == 0 {
            continue;
        }
        let actor = Actor::Workflow {
            id: workflow_id,
            org_id: event.org_id,
        };
        let case = match records::load(&mut conn, event.org_id, event.subject_id, false).await {
            Ok(case) => case,
            Err(_) => continue,
        };
        if workspace_id.is_some_and(|w| w != case.workspace_id)
            || !definition.conditions.iter().all(|c| matches(&case, c))
        {
            continue;
        }
        let cause = Cause::next(event.id, event.depth);
        let mut steps = Vec::new();
        let mut failure = None;
        for action in &definition.actions {
            match apply(
                &mut conn,
                secrets,
                event.org_id,
                actor,
                case.id,
                action,
                cause,
            )
            .await
            {
                Ok(()) => steps.push(json!({ "action": action, "status": "succeeded" })),
                Err(err) => {
                    steps.push(
                        json!({ "action": action, "status": "failed", "error": err.to_string() }),
                    );
                    failure = Some(err.to_string());
                    break;
                }
            }
        }
        metrics::counter!(
            "ultrivly_workflow_runs_total",
            "status" => if failure.is_some() { "failed" } else { "succeeded" }
        )
        .increment(1);
        sqlx::query("UPDATE workflow_runs SET status = $2, steps = $3, error = $4 WHERE id = $1")
            .bind(run_id)
            .bind(if failure.is_some() {
                "failed"
            } else {
                "succeeded"
            })
            .bind(json!(steps))
            .bind(failure)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

async fn apply(
    conn: &mut PgConnection,
    secrets: &Secrets,
    org_id: Uuid,
    actor: Actor,
    case_id: Uuid,
    action: &Action,
    cause: Cause,
) -> ServiceResult<()> {
    let changes = match action {
        Action::SetStatus { status } => CaseChanges {
            status: Some(status.clone()),
            ..CaseChanges::default()
        },
        Action::SetPriority { priority } => CaseChanges {
            priority: Some(priority.clone()),
            ..CaseChanges::default()
        },
        Action::AddTags { tags } | Action::RemoveTags { tags } => {
            let current = records::load(conn, org_id, case_id, false).await?;
            let tags = normalize_tags(tags)?;
            let next: Vec<String> = if matches!(action, Action::AddTags { .. }) {
                current.tags.iter().cloned().chain(tags).collect()
            } else {
                current
                    .tags
                    .into_iter()
                    .filter(|t| !tags.contains(t))
                    .collect()
            };
            CaseChanges {
                tags: Some(next),
                ..CaseChanges::default()
            }
        }
        Action::AssignTeam { team_id } => CaseChanges {
            team_id: Some(*team_id),
            ..CaseChanges::default()
        },
        Action::AssignUser { user_id } => CaseChanges {
            assignee_user_id: Some(*user_id),
            ..CaseChanges::default()
        },
        Action::AddNote { body } => {
            messages::add(
                conn,
                org_id,
                actor,
                messages::NewMessage {
                    case_id,
                    visibility: "internal",
                    body,
                    body_format: Some("text"),
                },
                cause,
            )
            .await?;
            return Ok(());
        }
        Action::Plugin {
            install_id,
            action,
            input,
        } => {
            crate::plugins::check_action(conn, org_id, *install_id, action, input).await?;
            return crate::plugins::queue_action(
                conn,
                secrets,
                org_id,
                *install_id,
                action,
                input,
                case_id,
            )
            .await;
        }
    };
    records::update(conn, org_id, actor, case_id, changes, cause).await?;
    Ok(())
}
