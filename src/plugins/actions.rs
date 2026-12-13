use chrono::Utc;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::cases::records::{self, Case};
use crate::integrations::webhooks::sign;
use crate::platform::error::{ServiceResult, invalid};
use crate::platform::jobs::{self, NewJob};
use crate::platform::net::HttpClient;
use crate::platform::secrets::Secrets;

use super::Builtin;
use super::install::{context, load};
use super::manifest::{Manifest, check_input};

pub async fn check_action(
    conn: &mut PgConnection,
    org_id: Uuid,
    install_id: Uuid,
    action: &str,
    input: &Map<String, Value>,
) -> ServiceResult<()> {
    let install = load(conn, org_id, install_id)
        .await
        .map_err(|_| invalid("definition", "refers to a plugin that is not installed"))?;
    let spec = install.manifest.action(action).ok_or(invalid(
        "definition",
        "refers to a plugin action that does not exist",
    ))?;
    check_input(spec, input)
}

pub const RUN_ACTION: &str = "plugin.action";

pub async fn queue_action(
    conn: &mut PgConnection,
    secrets: &Secrets,
    org_id: Uuid,
    install_id: Uuid,
    action: &str,
    input: &Map<String, Value>,
    case_id: Uuid,
) -> ServiceResult<()> {
    let payload = json!({ "org_id": org_id, "install_id": install_id, "action": action, "input": input, "case_id": case_id });
    jobs::enqueue(
        conn,
        NewJob {
            org_id: Some(org_id),
            max_attempts: 5,
            ..NewJob::new(RUN_ACTION, jobs::seal(secrets, RUN_ACTION, &payload))
        },
    )
    .await?;
    Ok(())
}

pub async fn run_job(
    pool: &PgPool,
    http: &HttpClient,
    secrets: &Secrets,
    payload: &Value,
) -> anyhow::Result<()> {
    let payload = jobs::unseal(secrets, RUN_ACTION, payload)?;
    let id = |key: &str| -> anyhow::Result<Uuid> {
        payload[key]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("invalid plugin job"))
    };
    let (org_id, install_id, case_id) = (id("org_id")?, id("install_id")?, id("case_id")?);
    let action = payload["action"].as_str().unwrap_or_default();
    let input = payload["input"].as_object().cloned().unwrap_or_default();
    let mut conn = pool.acquire().await?;
    let Ok(case) = records::load(&mut conn, org_id, case_id, false).await else {
        return Ok(());
    };
    drop(conn);
    run_action(
        pool, http, secrets, org_id, install_id, action, &input, &case,
    )
    .await
}

type ActionRow = (
    String,
    String,
    Option<String>,
    Value,
    Option<Vec<u8>>,
    Vec<u8>,
    bool,
);

#[allow(clippy::too_many_arguments)]
async fn run_action(
    pool: &PgPool,
    http: &HttpClient,
    secrets: &Secrets,
    org_id: Uuid,
    install_id: Uuid,
    action: &str,
    input: &Map<String, Value>,
    case: &Case,
) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    let row: Option<ActionRow> = sqlx::query_as(
        "SELECT kind, plugin_key, base_url, manifest, config_ciphertext, secret_ciphertext, enabled
         FROM plugin_installs WHERE org_id = $1 AND id = $2",
    )
    .bind(org_id)
    .bind(install_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((kind, key, base_url, manifest, config, secret, enabled)) = row else {
        anyhow::bail!("plugin is not installed");
    };
    if !enabled {
        anyhow::bail!("plugin is disabled");
    }
    let manifest: Manifest = serde_json::from_value(manifest)?;
    let spec = manifest
        .action(action)
        .ok_or_else(|| anyhow::anyhow!("unknown plugin action"))?;
    check_input(spec, input).map_err(|e| anyhow::anyhow!("{e}"))?;
    match (kind.as_str(), base_url) {
        ("builtin", _) => {
            let builtin = Builtin::find(&key)
                .ok_or_else(|| anyhow::anyhow!("built-in plugin no longer exists"))?;
            let config: Value = match config {
                Some(c) => {
                    serde_json::from_slice(&secrets.decrypt(&context(install_id, "config"), &c)?)?
                }
                None => Value::Null,
            };
            builtin.run(http, &config, action, input, case).await
        }
        ("webhook", Some(base)) => {
            let secret =
                String::from_utf8(secrets.decrypt(&context(install_id, "secret"), &secret)?)?;
            let body = serde_json::to_vec(&json!({
                "install_id": install_id,
                "org_id": org_id,
                "action": action,
                "input": input,
                "case": {
                    "id": case.id, "number": case.number, "subject": case.subject, "status": case.status,
                    "priority": case.priority, "tags": case.tags, "workspace_id": case.workspace_id,
                },
            }))?;
            let timestamp = Utc::now().timestamp();
            let status = http
                .post(
                    &format!("{base}/actions/{action}"),
                    &[
                        ("content-type", "application/json".into()),
                        (
                            "ultrivly-signature",
                            format!("t={timestamp},v1={}", sign(&secret, timestamp, &body)),
                        ),
                    ],
                    body,
                )
                .await?;
            if !(200..300).contains(&status) {
                anyhow::bail!("plugin answered {status}");
            }
            Ok(())
        }
        _ => anyhow::bail!("plugin install is misconfigured"),
    }
}
