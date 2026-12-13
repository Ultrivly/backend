use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::cases::contacts;
use crate::cases::messages::{Message, message_select};
use crate::identity::accounts::normalize_email;
use crate::platform::error::{ServiceError, ServiceResult, conflict, invalid, text};
use crate::platform::events::Cause;
use crate::platform::secrets::{random_token, token_hash};

use super::inbound::{append, live, open_case};

const CHAT_SESSION_DAYS: i64 = 30;

pub async fn chat_origin_allowed(
    conn: &mut PgConnection,
    channel_id: Uuid,
    origin: Option<&str>,
) -> ServiceResult<bool> {
    let channel = live(conn, channel_id, "chat").await?;
    Ok(origin.is_some_and(|o| channel.allowed_origins.iter().any(|a| a == o)))
}

#[derive(Debug, Serialize)]
pub struct ChatStarted {
    pub conversation_id: Uuid,
    pub token: String,
}

pub async fn start_chat(
    pool: &PgPool,
    channel_id: Uuid,
    origin: Option<&str>,
    name: &str,
    email: &str,
    message: &str,
) -> ServiceResult<ChatStarted> {
    let mut tx = pool.begin().await?;
    let channel = live(&mut tx, channel_id, "chat").await?;
    if !origin.is_some_and(|o| channel.allowed_origins.iter().any(|a| a == o)) {
        return Err(ServiceError::Forbidden);
    }
    let message = message.trim();
    if message.is_empty() || message.chars().count() > 10_000 {
        return Err(invalid("message", "must be between 1 and 10000 characters"));
    }
    let name = text("name", name, 200)?;
    let email =
        normalize_email(email).map_err(|_| invalid("email", "is not a valid email address"))?;
    let contact_id = contacts::find_or_create(
        &mut tx,
        channel.org_id,
        email,
        Some(&name),
        None,
        Cause::default(),
    )
    .await?;
    let subject: String = message.chars().take(80).collect();
    let case_id = open_case(
        &mut tx, &channel, "chat", &subject, message, contact_id, None, true,
    )
    .await?;
    append(
        &mut tx,
        channel.org_id,
        case_id,
        contact_id,
        message,
        "chat",
        None,
    )
    .await?;
    let token = random_token();
    sqlx::query(
        "INSERT INTO chat_sessions (token_hash, org_id, channel_id, case_id, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(days => $5::int))",
    )
    .bind(token_hash(&token))
    .bind(channel.org_id)
    .bind(channel.id)
    .bind(case_id)
    .bind(CHAT_SESSION_DAYS as i32)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ChatStarted {
        conversation_id: case_id,
        token,
    })
}

async fn chat_session(
    conn: &mut PgConnection,
    channel_id: Uuid,
    case_id: Uuid,
    token: &str,
) -> ServiceResult<(Uuid, Uuid)> {
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT s.org_id, c.requester_contact_id FROM chat_sessions s
         JOIN cases c ON c.id = s.case_id AND c.deleted_at IS NULL
         JOIN channels ch ON ch.id = s.channel_id AND ch.enabled
         WHERE s.token_hash = $1 AND s.channel_id = $2 AND s.case_id = $3 AND s.expires_at > now()",
    )
    .bind(token_hash(token))
    .bind(channel_id)
    .bind(case_id)
    .fetch_optional(conn)
    .await?;
    row.ok_or(ServiceError::NotFound)
}

pub async fn chat_messages(
    conn: &mut PgConnection,
    channel_id: Uuid,
    case_id: Uuid,
    token: &str,
    after: Option<Uuid>,
) -> ServiceResult<Vec<Message>> {
    chat_session(conn, channel_id, case_id, token).await?;
    Ok(sqlx::query_as(concat!(
        message_select!(),
        " WHERE m.case_id = $1 AND m.visibility = 'public' AND ($2::uuid IS NULL OR m.id > $2)
          ORDER BY m.id LIMIT 200"
    ))
    .bind(case_id)
    .bind(after)
    .fetch_all(conn)
    .await?)
}

pub async fn chat_reply(
    pool: &PgPool,
    channel_id: Uuid,
    case_id: Uuid,
    token: &str,
    body: &str,
) -> ServiceResult<Uuid> {
    let body = body.trim();
    if body.is_empty() || body.chars().count() > 10_000 {
        return Err(invalid("body", "must be between 1 and 10000 characters"));
    }
    let mut tx = pool.begin().await?;
    let (org_id, contact_id) = chat_session(&mut tx, channel_id, case_id, token).await?;
    let closed: bool = sqlx::query_scalar(
        "SELECT s.category = 'closed' FROM cases c JOIN case_statuses s ON s.id = c.status_id WHERE c.id = $1",
    )
    .bind(case_id)
    .fetch_one(&mut *tx)
    .await?;
    if closed {
        return Err(conflict("case_closed", "this conversation has ended"));
    }
    let id = append(&mut tx, org_id, case_id, contact_id, body, "chat", None).await?;
    tx.commit().await?;
    Ok(id)
}
