use serde::Deserialize;
use serde_json::json;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::audit::Actor;
use crate::cases::{Priority, Status};
use crate::identity::orgs::record;
use crate::platform::authz::{self, Permission};
use crate::platform::error::{
    ServiceError, ServiceResult, conflict, invalid, text, unique_violation,
};

use super::{check_key, foreign_key_in_use};

const CATEGORIES: &[&str] = &["new", "open", "pending", "resolved", "closed"];

#[derive(Debug, Clone, Deserialize)]
pub struct StatusInput {
    pub key: Option<String>,
    pub label: Option<String>,
    pub category: Option<String>,
    pub position: Option<i32>,
    pub is_default: Option<bool>,
}

pub async fn save_status(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    existing: Option<Uuid>,
    input: StatusInput,
) -> ServiceResult<Status> {
    let label = input
        .label
        .as_deref()
        .map(|l| text("label", l, 100))
        .transpose()?;
    if let Some(category) = &input.category
        && !CATEGORIES.contains(&category.as_str())
    {
        return Err(invalid(
            "category",
            "must be new, open, pending, resolved, or closed",
        ));
    }
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    if input.is_default == Some(true) {
        sqlx::query("UPDATE case_statuses SET is_default = false WHERE org_id = $1")
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
    }
    let id = match existing {
        Some(id) => {
            if input.is_default == Some(false) {
                return Err(invalid(
                    "is_default",
                    "make another status the default instead",
                ));
            }
            let updated = sqlx::query(
                "UPDATE case_statuses SET label = coalesce($3, label), position = coalesce($4, position),
                     is_default = coalesce($5, is_default)
                 WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(id)
            .bind(&label)
            .bind(input.position)
            .bind(input.is_default)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated == 0 {
                return Err(ServiceError::NotFound);
            }
            id
        }
        None => {
            let key = input.key.as_deref().unwrap_or_default();
            check_key("key", key)?;
            let category = input
                .category
                .as_deref()
                .ok_or(invalid("category", "is required"))?;
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO case_statuses (id, org_id, key, label, category, position, is_default)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(id)
            .bind(org_id)
            .bind(key)
            .bind(label.as_deref().unwrap_or(key))
            .bind(category)
            .bind(input.position.unwrap_or(100))
            .bind(input.is_default.unwrap_or(false))
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if unique_violation(&err, "case_statuses_org_id_key_key") {
                    conflict("key_taken", "a status with this key already exists")
                } else {
                    err.into()
                }
            })?;
            id
        }
    };
    record(
        &mut tx,
        org_id,
        actor,
        "case_status.saved",
        "case_status",
        id,
        json!({ "label": label }),
    )
    .await?;
    let status = sqlx::query_as(
        "SELECT id, key, label, category, position, is_default FROM case_statuses WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(status)
}

pub async fn delete_status(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    let is_default: Option<bool> =
        sqlx::query_scalar("SELECT is_default FROM case_statuses WHERE org_id = $1 AND id = $2")
            .bind(org_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    match is_default {
        None => return Err(ServiceError::NotFound),
        Some(true) => {
            return Err(conflict(
                "status_is_default",
                "the default status cannot be deleted",
            ));
        }
        Some(false) => {}
    }
    sqlx::query("DELETE FROM case_statuses WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if foreign_key_in_use(&err) {
                conflict("status_in_use", "cases still use this status")
            } else {
                err.into()
            }
        })?;
    record(
        &mut tx,
        org_id,
        actor,
        "case_status.deleted",
        "case_status",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
pub struct PriorityInput {
    pub key: Option<String>,
    pub label: Option<String>,
    pub rank: Option<i32>,
    pub is_default: Option<bool>,
}

pub async fn save_priority(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    existing: Option<Uuid>,
    input: PriorityInput,
) -> ServiceResult<Priority> {
    let label = input
        .label
        .as_deref()
        .map(|l| text("label", l, 100))
        .transpose()?;
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    if input.is_default == Some(true) {
        sqlx::query("UPDATE case_priorities SET is_default = false WHERE org_id = $1")
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
    }
    let id = match existing {
        Some(id) => {
            if input.is_default == Some(false) {
                return Err(invalid(
                    "is_default",
                    "make another priority the default instead",
                ));
            }
            let updated = sqlx::query(
                "UPDATE case_priorities SET label = coalesce($3, label), rank = coalesce($4, rank),
                     is_default = coalesce($5, is_default)
                 WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(id)
            .bind(&label)
            .bind(input.rank)
            .bind(input.is_default)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated == 0 {
                return Err(ServiceError::NotFound);
            }
            id
        }
        None => {
            let key = input.key.as_deref().unwrap_or_default();
            check_key("key", key)?;
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO case_priorities (id, org_id, key, label, rank, is_default)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(id)
            .bind(org_id)
            .bind(key)
            .bind(label.as_deref().unwrap_or(key))
            .bind(input.rank.unwrap_or(0))
            .bind(input.is_default.unwrap_or(false))
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if unique_violation(&err, "case_priorities_org_id_key_key") {
                    conflict("key_taken", "a priority with this key already exists")
                } else {
                    err.into()
                }
            })?;
            id
        }
    };
    record(
        &mut tx,
        org_id,
        actor,
        "case_priority.saved",
        "case_priority",
        id,
        json!({ "label": label }),
    )
    .await?;
    let priority = sqlx::query_as(
        "SELECT id, key, label, rank, is_default FROM case_priorities WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(priority)
}

pub async fn delete_priority(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    let is_default: Option<bool> =
        sqlx::query_scalar("SELECT is_default FROM case_priorities WHERE org_id = $1 AND id = $2")
            .bind(org_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    match is_default {
        None => return Err(ServiceError::NotFound),
        Some(true) => {
            return Err(conflict(
                "priority_is_default",
                "the default priority cannot be deleted",
            ));
        }
        Some(false) => {}
    }
    sqlx::query("DELETE FROM case_priorities WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if foreign_key_in_use(&err) {
                conflict("priority_in_use", "cases still use this priority")
            } else {
                err.into()
            }
        })?;
    record(
        &mut tx,
        org_id,
        actor,
        "case_priority.deleted",
        "case_priority",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
