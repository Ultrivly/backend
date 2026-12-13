use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::audit::Actor;
use crate::cases::records;
use crate::identity::accounts::normalize_email;
use crate::identity::orgs::record;
use crate::platform::authz::{self, Permission};
use crate::platform::error::{ServiceError, ServiceResult, invalid, text};
use crate::platform::secrets::{Secrets, random_token};

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Channel {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub kind: String,
    pub name: String,
    pub address: Option<String>,
    pub allowed_origins: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

macro_rules! channel_columns {
    () => {
        "id, workspace_id, kind, name, address, allowed_origins, enabled, created_at, updated_at"
    };
}

pub(super) fn secret_context(id: Uuid) -> String {
    format!("channel:{id}")
}

fn check_origins(origins: &[String]) -> ServiceResult<Vec<String>> {
    if origins.len() > 20 {
        return Err(invalid("allowed_origins", "has too many entries"));
    }
    origins
        .iter()
        .map(|o| {
            let url = url::Url::parse(o.trim()).map_err(|_| {
                invalid(
                    "allowed_origins",
                    "must be origins like https://www.example.com",
                )
            })?;
            let local = url
                .host_str()
                .is_some_and(|h| h == "localhost" || h == "127.0.0.1");
            if !(url.scheme() == "https" || (url.scheme() == "http" && local))
                || url.path() != "/"
                || url.query().is_some()
            {
                return Err(invalid(
                    "allowed_origins",
                    "must be origins like https://www.example.com",
                ));
            }
            Ok(url.origin().ascii_serialization())
        })
        .collect()
}

pub struct NewChannel<'a> {
    pub workspace_id: Uuid,
    pub kind: &'a str,
    pub name: &'a str,
    pub address: Option<&'a str>,
    pub allowed_origins: &'a [String],
}

pub async fn list(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
) -> ServiceResult<Vec<Channel>> {
    authz::require(conn, org_id, actor, Permission::WorkspacesManage).await?;
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        channel_columns!(),
        " FROM channels WHERE org_id = $1 ORDER BY created_at"
    ))
    .bind(org_id)
    .fetch_all(conn)
    .await?)
}

pub async fn create(
    conn: &mut PgConnection,
    secrets: &Secrets,
    org_id: Uuid,
    actor: Actor,
    new: NewChannel<'_>,
) -> ServiceResult<(Channel, String)> {
    if !matches!(new.kind, "email" | "chat" | "social") {
        return Err(invalid("kind", "must be email, chat, or social"));
    }
    let name = text("name", new.name, 100)?;
    let address = match (new.kind, new.address) {
        ("email", Some(a)) => Some(
            normalize_email(a)
                .map_err(|_| invalid("address", "must be the support email address"))?
                .to_lowercase(),
        ),
        ("email", None) => return Err(invalid("address", "is required for email channels")),
        _ => None,
    };
    let origins = check_origins(new.allowed_origins)?;
    if new.kind == "chat" && origins.is_empty() {
        return Err(invalid(
            "allowed_origins",
            "list the websites that embed the chat widget",
        ));
    }
    let mut tx = conn.begin().await?;
    authz::require_in(
        &mut tx,
        org_id,
        Some(new.workspace_id),
        actor,
        Permission::WorkspacesManage,
    )
    .await?;
    records::workspace_open(&mut tx, org_id, new.workspace_id).await?;
    let id = Uuid::now_v7();
    let secret = format!("chsec_{}", random_token());
    let channel: Channel = sqlx::query_as(concat!(
        "INSERT INTO channels (id, org_id, workspace_id, kind, name, address, secret_ciphertext, allowed_origins)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ",
        channel_columns!()
    ))
    .bind(id)
    .bind(org_id)
    .bind(new.workspace_id)
    .bind(new.kind)
    .bind(&name)
    .bind(&address)
    .bind(secrets.encrypt(&secret_context(id), secret.as_bytes()))
    .bind(&origins)
    .fetch_one(&mut *tx)
    .await?;
    record(
        &mut tx,
        org_id,
        actor,
        "channel.created",
        "channel",
        id,
        json!({ "kind": new.kind, "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok((channel, secret))
}

pub struct ChannelChanges<'a> {
    pub name: Option<&'a str>,
    pub enabled: Option<bool>,
    pub allowed_origins: Option<&'a [String]>,
}

pub async fn update(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
    changes: ChannelChanges<'_>,
) -> ServiceResult<Channel> {
    let name = changes.name.map(|n| text("name", n, 100)).transpose()?;
    let origins = changes.allowed_origins.map(check_origins).transpose()?;
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkspacesManage).await?;
    let channel: Channel = sqlx::query_as(concat!(
        "UPDATE channels SET name = coalesce($3, name), enabled = coalesce($4, enabled),
             allowed_origins = coalesce($5, allowed_origins)
         WHERE org_id = $1 AND id = $2 RETURNING ",
        channel_columns!()
    ))
    .bind(org_id)
    .bind(id)
    .bind(&name)
    .bind(changes.enabled)
    .bind(&origins)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServiceError::NotFound)?;
    record(
        &mut tx,
        org_id,
        actor,
        "channel.updated",
        "channel",
        id,
        json!({ "enabled": changes.enabled }),
    )
    .await?;
    tx.commit().await?;
    Ok(channel)
}

pub async fn rotate_secret(
    conn: &mut PgConnection,
    secrets: &Secrets,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<String> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkspacesManage).await?;
    let secret = format!("chsec_{}", random_token());
    let updated =
        sqlx::query("UPDATE channels SET secret_ciphertext = $3 WHERE org_id = $1 AND id = $2")
            .bind(org_id)
            .bind(id)
            .bind(secrets.encrypt(&secret_context(id), secret.as_bytes()))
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
        "channel.secret_rotated",
        "channel",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(secret)
}

pub async fn delete(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::WorkspacesManage).await?;
    let deleted = sqlx::query("DELETE FROM channels WHERE org_id = $1 AND id = $2")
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
        "channel.deleted",
        "channel",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_normalized() {
        assert_eq!(
            check_origins(&["https://www.example.com/".into()]).unwrap(),
            ["https://www.example.com"]
        );
        assert!(check_origins(&["http://example.com".into()]).is_err());
        assert!(check_origins(&["https://example.com/path".into()]).is_err());
        assert!(check_origins(&["http://localhost:3000".into()]).is_ok());
    }
}
