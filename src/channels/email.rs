use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::cases::contacts;
use crate::identity::accounts::normalize_email;
use crate::platform::error::{ServiceResult, invalid};
use crate::platform::events::Cause;
use crate::platform::jobs::{self, NewJob};
use crate::platform::mail::{Email, Mailer, send_checked};
use crate::platform::secrets::Secrets;

use super::inbound::{append, authenticate_inbound, normalize_message_id, open_case};
use super::mail_domains;

pub const EMAIL_REPLY: &str = "channel.email_reply";

#[derive(Debug, Deserialize)]
pub struct Address {
    pub email: String,
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct InboundEmail {
    pub from: Address,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub text: String,
    pub message_id: String,
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub auto_submitted: bool,
}

#[derive(Debug, Serialize)]
pub struct Received {
    pub case_id: Option<Uuid>,
    pub duplicate: bool,
}

pub async fn receive_email(
    pool: &PgPool,
    secrets: &Secrets,
    channel_id: Uuid,
    signature: Option<&str>,
    body: &[u8],
) -> ServiceResult<Received> {
    let mut tx = pool.begin().await?;
    let channel =
        authenticate_inbound(&mut tx, secrets, channel_id, "email", signature, body).await?;
    let email: InboundEmail = serde_json::from_slice(body)
        .map_err(|_| invalid("body", "is not a valid inbound email"))?;
    let from = normalize_email(&email.from.email)
        .map_err(|_| invalid("from", "is not a valid email address"))?
        .to_lowercase();
    if email.auto_submitted || channel.address.as_deref() == Some(from.as_str()) {
        return Ok(Received {
            case_id: None,
            duplicate: false,
        });
    }
    let message_id =
        normalize_message_id(&email.message_id).ok_or(invalid("message_id", "is required"))?;
    if email.text.chars().count() > 100_000 {
        return Err(invalid("text", "is too long"));
    }
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT case_id FROM case_messages WHERE org_id = $1 AND source_channel = 'email' AND external_message_id = $2",
    )
    .bind(channel.org_id)
    .bind(&message_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(case_id) = existing {
        return Ok(Received {
            case_id: Some(case_id),
            duplicate: true,
        });
    }

    let contact_id = contacts::find_or_create(
        &mut tx,
        channel.org_id,
        &from,
        email.from.name.as_deref(),
        None,
        Cause::default(),
    )
    .await?;
    let mut related: Vec<String> = email
        .references
        .iter()
        .filter_map(|r| normalize_message_id(r))
        .collect();
    related.extend(email.in_reply_to.as_deref().and_then(normalize_message_id));
    related.truncate(50);
    let mut case_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT m.case_id FROM case_messages m
         JOIN cases c ON c.id = m.case_id AND c.deleted_at IS NULL
         JOIN case_statuses s ON s.id = c.status_id AND s.category <> 'closed'
         WHERE m.org_id = $1 AND m.external_message_id = ANY($2) AND c.requester_contact_id = $3
         ORDER BY m.created_at DESC LIMIT 1",
    )
    .bind(channel.org_id)
    .bind(&related)
    .bind(contact_id)
    .fetch_optional(&mut *tx)
    .await?;
    if case_id.is_none()
        && let Some(number) = subject_number(&email.subject)
    {
        case_id = sqlx::query_scalar(
            "SELECT c.id FROM cases c JOIN case_statuses s ON s.id = c.status_id AND s.category <> 'closed'
             WHERE c.org_id = $1 AND c.number = $2 AND c.requester_contact_id = $3 AND c.deleted_at IS NULL",
        )
        .bind(channel.org_id)
        .bind(number)
        .bind(contact_id)
        .fetch_optional(&mut *tx)
        .await?;
    }
    let case_id = match case_id {
        Some(id) => id,
        None => {
            open_case(
                &mut tx,
                &channel,
                "email",
                &email.subject,
                &email.text,
                contact_id,
                None,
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
        email.text.trim(),
        "email",
        Some(&message_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Received {
        case_id: Some(case_id),
        duplicate: false,
    })
}

fn subject_number(subject: &str) -> Option<i64> {
    let start = subject.rfind("[#")? + 2;
    let end = subject[start..].find(']')? + start;
    subject[start..end].parse().ok().filter(|n| *n > 0)
}

pub async fn queue_email_reply(
    conn: &mut PgConnection,
    org_id: Uuid,
    case_id: Uuid,
    message_id: Uuid,
) -> sqlx::Result<()> {
    let is_email: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cases c JOIN channels ch ON ch.id = c.channel_id
                        WHERE c.id = $1 AND ch.kind = 'email' AND ch.enabled)",
    )
    .bind(case_id)
    .fetch_one(&mut *conn)
    .await?;
    if is_email {
        let key = message_id.to_string();
        jobs::enqueue(
            conn,
            NewJob {
                org_id: Some(org_id),
                dedupe_key: Some(&key),
                max_attempts: 8,
                ..NewJob::new(EMAIL_REPLY, json!({ "message_id": message_id }))
            },
        )
        .await?;
    }
    Ok(())
}

pub async fn send_email_reply(
    pool: &PgPool,
    secrets: &Secrets,
    mailer: &Mailer,
    message_id: Uuid,
) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    type Row = (
        Uuid,
        String,
        Option<String>,
        i64,
        String,
        Option<String>,
        Option<String>,
        String,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT m.org_id, m.body, m.external_message_id, c.number, c.subject, ct.email, ch.address, ch.name
         FROM case_messages m
         JOIN cases c ON c.id = m.case_id AND c.deleted_at IS NULL
         JOIN contacts ct ON ct.id = c.requester_contact_id
         JOIN channels ch ON ch.id = c.channel_id
         WHERE m.id = $1 AND m.visibility = 'public'",
    )
    .bind(message_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((org_id, body, sent, number, subject, to, address, channel_name)) = row else {
        return Ok(());
    };
    let (Some(to), Some(address), None) = (to, address, sent) else {
        return Ok(());
    };
    let last_inbound: Option<String> = sqlx::query_scalar(
        "SELECT m.external_message_id FROM case_messages m JOIN case_messages me ON me.id = $1
         WHERE m.case_id = me.case_id AND m.source_channel = 'email' AND m.external_message_id IS NOT NULL
         ORDER BY m.created_at DESC LIMIT 1",
    )
    .bind(message_id)
    .fetch_optional(&mut *conn)
    .await?;
    let domain = address
        .rsplit_once('@')
        .map(|(_, d)| d)
        .unwrap_or("localhost");
    let own_id = format!("{message_id}@{domain}");
    let subject = if subject.contains(&format!("[#{number}]")) {
        format!("Re: {subject}")
    } else {
        format!("Re: {subject} [#{number}]")
    };
    let dkim = mail_domains::signing_key(&mut conn, secrets, org_id, &address).await?;
    let from = dkim.as_ref().map(|_| match &channel_name {
        name if !name.trim().is_empty() => format!(
            "\"{}\" <{address}>",
            name.replace(['"', '\\', '\r', '\n'], "")
        ),
        _ => address.clone(),
    });
    drop(conn);
    let sent_now = send_checked(
        pool,
        mailer,
        &Email {
            to,
            subject: subject.replace(['\r', '\n'], " "),
            body,
            message_id: Some(format!("<{own_id}>")),
            in_reply_to: last_inbound.map(|id| format!("<{id}>")),
            reply_to: Some(address),
            from,
            dkim,
            ..Email::default()
        },
    )
    .await?;
    if !sent_now {
        return Ok(());
    }
    let mut conn = pool.acquire().await?;
    sqlx::query("UPDATE case_messages SET external_message_id = $3 WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(message_id)
        .bind(&own_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_and_message_ids() {
        assert_eq!(subject_number("Re: Printer [#42]"), Some(42));
        assert_eq!(subject_number("Re: Printer"), None);
        assert_eq!(
            normalize_message_id(" <abc@x.test> ").as_deref(),
            Some("abc@x.test")
        );
        assert!(normalize_message_id("a\r\nb").is_none());
    }
}
