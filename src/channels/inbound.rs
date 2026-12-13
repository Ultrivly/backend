use chrono::Utc;
use serde_json::json;
use sqlx::PgConnection;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::audit::Actor;
use crate::cases::records::{self, NewCase, Requester, history};
use crate::integrations::webhooks::sign;
use crate::platform::error::{ServiceError, ServiceResult};
use crate::platform::events::{self, Cause};
use crate::platform::secrets::Secrets;

use super::admin::secret_context;

const SIGNATURE_TOLERANCE_SECS: i64 = 300;

pub(super) struct Live {
    pub(super) id: Uuid,
    pub(super) org_id: Uuid,
    pub(super) workspace_id: Uuid,
    pub(super) address: Option<String>,
    pub(super) allowed_origins: Vec<String>,
    pub(super) secret: Vec<u8>,
}

type LiveRow = (Uuid, Uuid, Option<String>, Vec<String>, Vec<u8>);

pub(super) async fn live(
    conn: &mut PgConnection,
    channel_id: Uuid,
    kind: &str,
) -> ServiceResult<Live> {
    let row: Option<LiveRow> = sqlx::query_as(
        "SELECT c.org_id, c.workspace_id, c.address, c.allowed_origins, c.secret_ciphertext FROM channels c
         JOIN organizations o ON o.id = c.org_id AND o.deleted_at IS NULL
         JOIN workspaces w ON w.id = c.workspace_id AND w.deleted_at IS NULL
         WHERE c.id = $1 AND c.kind = $2 AND c.enabled",
    )
    .bind(channel_id)
    .bind(kind)
    .fetch_optional(conn)
    .await?;
    let (org_id, workspace_id, address, allowed_origins, secret) =
        row.ok_or(ServiceError::NotFound)?;
    Ok(Live {
        id: channel_id,
        org_id,
        workspace_id,
        address,
        allowed_origins,
        secret,
    })
}

pub fn verify_signature(secret: &str, header: Option<&str>, body: &[u8], now: i64) -> bool {
    let Some((t, v1)) = header
        .and_then(|h| h.strip_prefix("t="))
        .and_then(|h| h.split_once(",v1="))
    else {
        return false;
    };
    let Ok(t) = t.parse::<i64>() else {
        return false;
    };
    if (now - t).abs() > SIGNATURE_TOLERANCE_SECS {
        return false;
    }
    bool::from(sign(secret, t, body).as_bytes().ct_eq(v1.as_bytes()))
}

pub(super) async fn authenticate_inbound(
    conn: &mut PgConnection,
    secrets: &Secrets,
    channel_id: Uuid,
    kind: &str,
    signature: Option<&str>,
    body: &[u8],
) -> ServiceResult<Live> {
    let channel = live(conn, channel_id, kind).await?;
    let secret = String::from_utf8(secrets.decrypt(&secret_context(channel.id), &channel.secret)?)
        .map_err(anyhow::Error::from)?;
    if !verify_signature(&secret, signature, body, Utc::now().timestamp()) {
        return Err(ServiceError::Forbidden);
    }
    Ok(channel)
}

pub(super) fn normalize_message_id(id: &str) -> Option<String> {
    let id = id
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    (!id.is_empty() && id.len() <= 500 && !id.chars().any(char::is_control)).then(|| id.to_string())
}

pub(super) async fn append(
    conn: &mut PgConnection,
    org_id: Uuid,
    case_id: Uuid,
    contact_id: Uuid,
    body: &str,
    source: &str,
    external_id: Option<&str>,
) -> ServiceResult<Uuid> {
    let status: String = sqlx::query_scalar(
        "SELECT s.category FROM cases c JOIN case_statuses s ON s.id = c.status_id WHERE c.id = $1 FOR UPDATE OF c",
    )
    .bind(case_id)
    .fetch_one(&mut *conn)
    .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO case_messages (id, org_id, case_id, visibility, author_kind, author_contact_id, body,
                                    body_format, source_channel, external_message_id)
         VALUES ($1, $2, $3, 'public', 'contact', $4, $5, 'text', $6, $7)",
    )
    .bind(id)
    .bind(org_id)
    .bind(case_id)
    .bind(contact_id)
    .bind(body)
    .bind(source)
    .bind(external_id)
    .execute(&mut *conn)
    .await?;
    if status == "resolved" {
        let open: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM case_statuses WHERE org_id = $1 AND category = 'open' ORDER BY position LIMIT 1",
        )
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(open) = open {
            sqlx::query("UPDATE cases SET status_id = $2, resolved_at = NULL WHERE id = $1")
                .bind(case_id)
                .bind(open)
                .execute(&mut *conn)
                .await?;
            events::emit(
                conn,
                org_id,
                "case.status_changed",
                "case",
                case_id,
                json!({ "case_id": case_id, "from": "resolved", "to": "open" }),
                Cause::default(),
            )
            .await?;
        }
    }
    sqlx::query("UPDATE cases SET updated_at = now() WHERE id = $1")
        .bind(case_id)
        .execute(&mut *conn)
        .await?;
    history(
        conn,
        org_id,
        case_id,
        Actor::System,
        "message_added",
        json!({ "message_id": id, "visibility": "public", "source": source }),
    )
    .await?;
    events::emit(
        conn,
        org_id,
        "case.message_added",
        "case",
        case_id,
        json!({ "case_id": case_id, "message_id": id, "visibility": "public", "author_kind": "contact" }),
        Cause::default(),
    )
    .await?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn open_case(
    conn: &mut PgConnection,
    channel: &Live,
    source: &str,
    subject: &str,
    body: &str,
    contact_id: Uuid,
    thread_id: Option<String>,
    unverified: bool,
) -> ServiceResult<Uuid> {
    let subject: String = subject.trim().chars().take(500).collect();
    let case = records::create(
        conn,
        channel.org_id,
        Actor::System,
        NewCase {
            workspace_id: channel.workspace_id,
            subject: if subject.is_empty() {
                "(no subject)".into()
            } else {
                subject
            },
            description: body.chars().take(100_000).collect(),
            requester: Requester::Existing { contact_id },
            status: None,
            priority: None,
            category: None,
            tags: Vec::new(),
            team_id: None,
            assignee_user_id: None,
            source_channel: Some(source.into()),
            custom_fields: Default::default(),
            channel_id: Some(channel.id),
            channel_thread_id: thread_id,
            requester_unverified: unverified,
        },
        Cause::default(),
    )
    .await?;
    Ok(case.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_expire_and_must_match() {
        let body = br#"{"a":1}"#;
        let now = 1_000_000;
        let header = format!("t={now},v1={}", sign("chsec_x", now, body));
        assert!(verify_signature("chsec_x", Some(&header), body, now + 10));
        assert!(!verify_signature("chsec_x", Some(&header), body, now + 301));
        assert!(!verify_signature("chsec_y", Some(&header), body, now));
        assert!(!verify_signature("chsec_x", Some(&header), b"{}", now));
        assert!(!verify_signature("chsec_x", None, body, now));
    }
}
