use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::audit::Actor;
use crate::identity::orgs::record;
use crate::integrations::api_credentials::{self, NewCredential};
use crate::integrations::webhooks::{self, NewEndpoint};
use crate::platform::authz::{self, Permission};
use crate::platform::error::{ServiceError, ServiceResult, conflict, invalid, unique_violation};
use crate::platform::net::HttpClient;
use crate::platform::secrets::{Secrets, random_token};

use super::Builtin;
use super::manifest::Manifest;

#[derive(Debug, Clone, Serialize)]
pub struct Install {
    pub id: Uuid,
    pub kind: String,
    pub plugin_key: String,
    pub name: String,
    pub base_url: Option<String>,
    pub manifest: Manifest,
    pub permissions: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

type InstallRow = (
    Uuid,
    String,
    String,
    String,
    Option<String>,
    Value,
    Vec<String>,
    bool,
    DateTime<Utc>,
);

macro_rules! install_columns {
    () => {
        "id, kind, plugin_key, name, base_url, manifest, permissions, enabled, created_at"
    };
}

fn install_from(row: InstallRow) -> ServiceResult<Install> {
    let (id, kind, plugin_key, name, base_url, manifest, permissions, enabled, created_at) = row;
    Ok(Install {
        id,
        kind,
        plugin_key,
        name,
        base_url,
        manifest: serde_json::from_value(manifest).map_err(anyhow::Error::from)?,
        permissions,
        enabled,
        created_at,
    })
}

pub(super) fn context(id: Uuid, part: &str) -> String {
    format!("plugin:{id}:{part}")
}

pub fn catalogue() -> Vec<Manifest> {
    Builtin::ALL.iter().map(|b| b.manifest()).collect()
}

pub async fn list(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
) -> ServiceResult<Vec<Install>> {
    authz::require(conn, org_id, actor, Permission::PluginsManage).await?;
    let rows: Vec<InstallRow> = sqlx::query_as(concat!(
        "SELECT ",
        install_columns!(),
        " FROM plugin_installs WHERE org_id = $1 ORDER BY created_at"
    ))
    .bind(org_id)
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(install_from).collect()
}

pub(super) async fn load(
    conn: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> ServiceResult<Install> {
    let row: InstallRow = sqlx::query_as(concat!(
        "SELECT ",
        install_columns!(),
        " FROM plugin_installs WHERE org_id = $1 AND id = $2"
    ))
    .bind(org_id)
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(ServiceError::NotFound)?;
    install_from(row)
}

pub async fn install_builtin(
    conn: &mut PgConnection,
    secrets: &Secrets,
    org_id: Uuid,
    actor: Actor,
    key: &str,
    config: &Value,
) -> ServiceResult<Install> {
    let builtin = Builtin::find(key).ok_or(invalid("plugin_key", "is not a built-in plugin"))?;
    let config = builtin.validate_config(config)?;
    let manifest = builtin.manifest();
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::PluginsManage).await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO plugin_installs (id, org_id, kind, plugin_key, name, manifest, config_ciphertext, secret_ciphertext)
         VALUES ($1, $2, 'builtin', $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(org_id)
    .bind(&manifest.key)
    .bind(&manifest.name)
    .bind(serde_json::to_value(&manifest).map_err(anyhow::Error::from)?)
    .bind(secrets.encrypt(&context(id, "config"), config.to_string().as_bytes()))
    .bind(secrets.encrypt(&context(id, "secret"), random_token().as_bytes()))
    .execute(&mut *tx)
    .await
    .map_err(already_installed)?;
    record(
        &mut tx,
        org_id,
        actor,
        "plugin.installed",
        "plugin",
        id,
        json!({ "key": manifest.key }),
    )
    .await?;
    let install = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(install)
}

fn already_installed(err: sqlx::Error) -> ServiceError {
    if unique_violation(&err, "plugin_installs_org_id_plugin_key_key") {
        conflict("already_installed", "this plugin is already installed")
    } else {
        err.into()
    }
}

#[derive(Debug, Serialize)]
pub struct WebhookInstall {
    pub install: Install,
    pub api_token: Option<String>,
    pub signing_secret: String,
}

pub async fn install_webhook(
    conn: &mut PgConnection,
    http: &HttpClient,
    secrets: &Secrets,
    org_id: Uuid,
    actor: Actor,
    base_url: &str,
) -> ServiceResult<WebhookInstall> {
    let base =
        url::Url::parse(base_url.trim()).map_err(|_| invalid("base_url", "is not a valid URL"))?;
    http.policy()
        .check_url(&base)
        .map_err(|_| invalid("base_url", "must be a public https URL"))?;
    if base.query().is_some() || !base.username().is_empty() {
        return Err(invalid(
            "base_url",
            "must not contain a query or credentials",
        ));
    }
    let base = base.as_str().trim_end_matches('/').to_string();
    authz::require(conn, org_id, actor, Permission::PluginsManage).await?;

    let (status, body) = http
        .get(&format!("{base}/manifest"))
        .await
        .map_err(|_| invalid("base_url", "did not serve a plugin manifest"))?;
    if !(200..300).contains(&status) {
        return Err(invalid("base_url", "did not serve a plugin manifest"));
    }
    let manifest: Manifest =
        serde_json::from_slice(&body).map_err(|_| invalid("manifest", "is not valid"))?;
    let permissions = manifest.validate()?;
    let missing =
        authz::missing_permissions(conn, org_id, None, actor, permissions.iter().copied()).await?;
    if !missing.is_empty() {
        return Err(ServiceError::CannotGrant(missing));
    }

    let mut tx = conn.begin().await?;
    let api_token = if permissions.is_empty() {
        None
    } else {
        Some(
            api_credentials::create(
                &mut tx,
                org_id,
                actor,
                NewCredential {
                    name: &format!(
                        "Plugin: {}",
                        manifest.name.chars().take(80).collect::<String>()
                    ),
                    permissions: &permissions,
                    expires_in_days: None,
                },
            )
            .await?,
        )
    };
    let (endpoint, signing_secret) = if manifest.events.is_empty() {
        (None, format!("whsec_{}", random_token()))
    } else {
        let (endpoint, secret) = webhooks::create(
            &mut tx,
            http.policy(),
            secrets,
            org_id,
            actor,
            NewEndpoint {
                url: &format!("{base}/events"),
                description: &format!("Plugin {}", manifest.key),
                events: &manifest.events,
            },
        )
        .await?;
        (Some(endpoint.id), secret)
    };
    let id = Uuid::now_v7();
    let stored: Vec<&str> = permissions.iter().map(|p| p.as_str()).collect();
    sqlx::query(
        "INSERT INTO plugin_installs (id, org_id, kind, plugin_key, name, base_url, manifest, secret_ciphertext,
                                      permissions, api_credential_id, webhook_endpoint_id)
         VALUES ($1, $2, 'webhook', $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(org_id)
    .bind(&manifest.key)
    .bind(manifest.name.trim())
    .bind(&base)
    .bind(serde_json::to_value(&manifest).map_err(anyhow::Error::from)?)
    .bind(secrets.encrypt(&context(id, "secret"), signing_secret.as_bytes()))
    .bind(&stored)
    .bind(api_token.as_ref().map(|t| t.info.id))
    .bind(endpoint)
    .execute(&mut *tx)
    .await
    .map_err(already_installed)?;
    record(
        &mut tx,
        org_id,
        actor,
        "plugin.installed",
        "plugin",
        id,
        json!({ "key": manifest.key, "base_url": base, "permissions": stored, "events": manifest.events }),
    )
    .await?;
    let install = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(WebhookInstall {
        install,
        api_token: api_token.map(|t| t.token),
        signing_secret,
    })
}

pub async fn set_enabled(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
    enabled: bool,
) -> ServiceResult<Install> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::PluginsManage).await?;
    let ids: Option<(Option<Uuid>,)> = sqlx::query_as(
        "UPDATE plugin_installs SET enabled = $3 WHERE org_id = $1 AND id = $2 RETURNING webhook_endpoint_id",
    )
    .bind(org_id)
    .bind(id)
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await?;
    let (endpoint,) = ids.ok_or(ServiceError::NotFound)?;
    if let Some(endpoint) = endpoint {
        sqlx::query("UPDATE webhook_endpoints SET enabled = $2 WHERE id = $1")
            .bind(endpoint)
            .bind(enabled)
            .execute(&mut *tx)
            .await?;
    }
    record(
        &mut tx,
        org_id,
        actor,
        if enabled {
            "plugin.enabled"
        } else {
            "plugin.disabled"
        },
        "plugin",
        id,
        json!({}),
    )
    .await?;
    let install = load(&mut tx, org_id, id).await?;
    tx.commit().await?;
    Ok(install)
}

pub async fn uninstall(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> ServiceResult<()> {
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::PluginsManage).await?;
    let ids: Option<(Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "DELETE FROM plugin_installs WHERE org_id = $1 AND id = $2 RETURNING api_credential_id, webhook_endpoint_id",
    )
    .bind(org_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let (credential, endpoint) = ids.ok_or(ServiceError::NotFound)?;
    if let Some(credential) = credential {
        sqlx::query(
            "UPDATE api_credentials SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1",
        )
        .bind(credential)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(endpoint) = endpoint {
        sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(endpoint)
            .execute(&mut *tx)
            .await?;
    }
    record(
        &mut tx,
        org_id,
        actor,
        "plugin.uninstalled",
        "plugin",
        id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
