use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::platform::error::{ServiceResult, invalid};
use crate::platform::secrets::Secrets;

use super::email::Received;
use super::inbound::{append, authenticate_inbound, open_case};

#[derive(Debug, Deserialize)]
pub struct InboundSocial {
    pub platform: String,
    pub external_user_id: String,
    pub name: Option<String>,
    pub text: String,
    pub message_id: String,
    pub thread_id: String,
}

pub async fn receive_social(
    pool: &PgPool,
    secrets: &Secrets,
    channel_id: Uuid,
    signature: Option<&str>,
    body: &[u8],
) -> ServiceResult<Received> {
    let mut tx = pool.begin().await?;
    let channel =
        authenticate_inbound(&mut tx, secrets, channel_id, "social", signature, body).await?;
    let message: InboundSocial = serde_json::from_slice(body)
        .map_err(|_| invalid("body", "is not a valid inbound message"))?;
    let platform = message.platform.trim().to_lowercase();
    let platform_ok = (1..=30).contains(&platform.len())
        && platform.starts_with(|c: char| c.is_ascii_lowercase())
        && platform
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !platform_ok {
        return Err(invalid("platform", "must be a short lowercase identifier"));
    }
    for (field, value) in [
        ("external_user_id", &message.external_user_id),
        ("message_id", &message.message_id),
        ("thread_id", &message.thread_id),
    ] {
        if value.trim().is_empty() || value.len() > 200 {
            return Err(invalid(field, "must be between 1 and 200 characters"));
        }
    }
    let text = message.text.trim();
    if text.is_empty() || text.chars().count() > 100_000 {
        return Err(invalid("text", "must be between 1 and 100000 characters"));
    }
    let external_id = format!("{platform}:{}", message.message_id.trim());
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT case_id FROM case_messages WHERE org_id = $1 AND source_channel = 'social' AND external_message_id = $2",
    )
    .bind(channel.org_id)
    .bind(&external_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(case_id) = existing {
        return Ok(Received {
            case_id: Some(case_id),
            duplicate: true,
        });
    }

    let contact_id: Uuid = match sqlx::query_scalar::<_, Uuid>(
        "SELECT contact_id FROM contact_identities WHERE org_id = $1 AND platform = $2 AND external_id = $3",
    )
    .bind(channel.org_id)
    .bind(&platform)
    .bind(message.external_user_id.trim())
    .fetch_optional(&mut *tx)
    .await?
    {
        Some(id) => id,
        None => {
            let id = Uuid::now_v7();
            let name: String = message
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(message.external_user_id.trim())
                .chars()
                .take(200)
                .collect();
            sqlx::query("INSERT INTO contacts (id, org_id, display_name) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(channel.org_id)
                .bind(&name)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO contact_identities (org_id, contact_id, platform, external_id) VALUES ($1, $2, $3, $4)",
            )
            .bind(channel.org_id)
            .bind(id)
            .bind(&platform)
            .bind(message.external_user_id.trim())
            .execute(&mut *tx)
            .await?;
            id
        }
    };
    let thread = format!("{platform}:{}", message.thread_id.trim());
    let open: Option<Uuid> = sqlx::query_scalar(
        "SELECT c.id FROM cases c JOIN case_statuses s ON s.id = c.status_id AND s.category <> 'closed'
         WHERE c.org_id = $1 AND c.channel_id = $2 AND c.channel_thread_id = $3 AND c.deleted_at IS NULL",
    )
    .bind(channel.org_id)
    .bind(channel.id)
    .bind(&thread)
    .fetch_optional(&mut *tx)
    .await?;
    let case_id = match open {
        Some(id) => id,
        None => {
            sqlx::query("UPDATE cases SET channel_thread_id = NULL WHERE org_id = $1 AND channel_id = $2 AND channel_thread_id = $3")
                .bind(channel.org_id)
                .bind(channel.id)
                .bind(&thread)
                .execute(&mut *tx)
                .await?;
            let subject: String = text.chars().take(80).collect();
            open_case(
                &mut tx,
                &channel,
                "social",
                &subject,
                text,
                contact_id,
                Some(thread),
                false,
            )
            .await?
        }
    };
    append(
        &mut tx,
        channel.org_id,
        case_id,
        contact_id,
        text,
        "social",
        Some(&external_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Received {
        case_id: Some(case_id),
        duplicate: false,
    })
}
