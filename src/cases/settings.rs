mod catalogue;
mod fields;
mod sla;

pub use catalogue::{
    PriorityInput, StatusInput, delete_priority, delete_status, save_priority, save_status,
};
pub(crate) use fields::validate_custom_fields;
pub use fields::{CustomField, CustomFieldInput, list_custom_fields, save_custom_field};
pub(crate) use sla::apply_sla;
pub use sla::{SlaInput, SlaPolicy, delete_sla, list_sla, mark_breaches, save_sla};

use crate::platform::error::{ServiceResult, invalid};

fn check_key(field: &'static str, key: &str) -> ServiceResult<()> {
    let ok = (1..=50).contains(&key.len())
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(invalid(
            field,
            "must be lowercase letters, digits, and underscores, starting with a letter",
        ))
    }
}

fn foreign_key_in_use(err: &sqlx::Error) -> bool {
    err.as_database_error().and_then(|e| e.code()).as_deref() == Some("23503")
}
