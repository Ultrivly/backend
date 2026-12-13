use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::audit::Actor;
use crate::identity::orgs::{record, require_member};
use crate::platform::authz::{self, Permission};
use crate::platform::error::{
    ServiceError, ServiceResult, conflict, invalid, text, unique_violation,
};

use super::check_key;

const FIELD_TYPES: &[&str] = &["text", "number", "boolean", "date", "select"];

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CustomField {
    pub id: Uuid,
    pub key: String,
    pub label: String,
    pub field_type: String,
    pub options: Vec<String>,
    pub required: bool,
    pub position: i32,
    pub archived_at: Option<chrono::DateTime<chrono::Utc>>,
}

macro_rules! field_columns {
    () => {
        "id, key, label, field_type, options, required, position, archived_at"
    };
}

pub async fn list_custom_fields(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
) -> ServiceResult<Vec<CustomField>> {
    require_member(conn, org_id, actor).await?;
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        field_columns!(),
        " FROM custom_field_definitions WHERE org_id = $1 ORDER BY position, key"
    ))
    .bind(org_id)
    .fetch_all(conn)
    .await?)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomFieldInput {
    pub key: Option<String>,
    pub label: Option<String>,
    pub field_type: Option<String>,
    pub options: Option<Vec<String>>,
    pub required: Option<bool>,
    pub position: Option<i32>,
    pub archived: Option<bool>,
}

pub async fn save_custom_field(
    conn: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    existing: Option<Uuid>,
    input: CustomFieldInput,
) -> ServiceResult<CustomField> {
    let label = input
        .label
        .as_deref()
        .map(|l| text("label", l, 100))
        .transpose()?;
    if let Some(options) = &input.options
        && (options.len() > 100
            || options
                .iter()
                .any(|o| o.trim().is_empty() || o.chars().count() > 100))
    {
        return Err(invalid(
            "options",
            "must be at most 100 values of 1-100 characters",
        ));
    }
    let mut tx = conn.begin().await?;
    authz::require(&mut tx, org_id, actor, Permission::OrganizationManage).await?;
    let id = match existing {
        Some(id) => {
            let updated = sqlx::query(
                "UPDATE custom_field_definitions SET label = coalesce($3, label), options = coalesce($4, options),
                     required = coalesce($5, required), position = coalesce($6, position),
                     archived_at = CASE WHEN $7 IS NULL THEN archived_at WHEN $7 THEN coalesce(archived_at, now()) ELSE NULL END
                 WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(id)
            .bind(&label)
            .bind(&input.options)
            .bind(input.required)
            .bind(input.position)
            .bind(input.archived)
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
            let field_type = input.field_type.as_deref().unwrap_or_default();
            if !FIELD_TYPES.contains(&field_type) {
                return Err(invalid(
                    "field_type",
                    "must be text, number, boolean, date, or select",
                ));
            }
            let options = input.options.clone().unwrap_or_default();
            if field_type == "select" && options.is_empty() {
                return Err(invalid("options", "are required for select fields"));
            }
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO custom_field_definitions (id, org_id, key, label, field_type, options, required, position)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(id)
            .bind(org_id)
            .bind(key)
            .bind(label.as_deref().unwrap_or(key))
            .bind(field_type)
            .bind(&options)
            .bind(input.required.unwrap_or(false))
            .bind(input.position.unwrap_or(0))
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if unique_violation(&err, "custom_field_definitions_org_id_key_key") {
                    conflict("key_taken", "a field with this key already exists")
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
        "custom_field.saved",
        "custom_field",
        id,
        json!({ "label": label }),
    )
    .await?;
    let field = sqlx::query_as(concat!(
        "SELECT ",
        field_columns!(),
        " FROM custom_field_definitions WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(field)
}

pub(crate) async fn validate_custom_fields(
    conn: &mut PgConnection,
    org_id: Uuid,
    input: &Map<String, Value>,
    current: Option<&Value>,
) -> ServiceResult<Value> {
    let defs: Vec<CustomField> = sqlx::query_as(concat!(
        "SELECT ",
        field_columns!(),
        " FROM custom_field_definitions WHERE org_id = $1 AND archived_at IS NULL"
    ))
    .bind(org_id)
    .fetch_all(conn)
    .await?;
    let mut out = current
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (key, value) in input {
        let def = defs.iter().find(|d| &d.key == key).ok_or(invalid(
            "custom_fields",
            "contains a field that is not defined",
        ))?;
        if value.is_null() {
            out.remove(key);
            continue;
        }
        let ok = match def.field_type.as_str() {
            "text" => value.as_str().is_some_and(|s| s.chars().count() <= 1000),
            "number" => value.as_f64().is_some_and(f64::is_finite),
            "boolean" => value.is_boolean(),
            "date" => value
                .as_str()
                .is_some_and(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()),
            "select" => value
                .as_str()
                .is_some_and(|s| def.options.iter().any(|o| o == s)),
            _ => false,
        };
        if !ok {
            return Err(invalid(
                "custom_fields",
                "contains a value of the wrong type",
            ));
        }
        out.insert(key.clone(), value.clone());
    }
    if defs.iter().any(|d| d.required && !out.contains_key(&d.key)) {
        return Err(invalid("custom_fields", "is missing a required field"));
    }
    Ok(Value::Object(out))
}
