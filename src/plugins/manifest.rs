use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::platform::authz::Permission;
use crate::platform::error::{ServiceResult, invalid};
use crate::platform::events::KINDS;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSpec {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub inputs: Vec<InputSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub key: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
}

fn identifier(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

impl Manifest {
    pub fn validate(&self) -> ServiceResult<Vec<Permission>> {
        let bad = |reason| invalid("manifest", reason);
        if !identifier(&self.key, 63) {
            return Err(bad("has an invalid key"));
        }
        if self.name.trim().is_empty()
            || self.name.chars().count() > 100
            || self.version.is_empty()
            || self.version.len() > 50
        {
            return Err(bad("has an invalid name or version"));
        }
        if self.events.len() > 20
            || self
                .events
                .iter()
                .any(|e| e != "*" && !KINDS.contains(&e.as_str()))
        {
            return Err(bad("subscribes to unknown events"));
        }
        if self.actions.len() > 20 {
            return Err(bad("declares too many actions"));
        }
        let mut keys = Vec::new();
        for action in &self.actions {
            if !identifier(&action.key, 50)
                || keys.contains(&&action.key)
                || action.name.trim().is_empty()
            {
                return Err(bad("has an invalid or duplicate action"));
            }
            keys.push(&action.key);
            if action.inputs.len() > 20
                || action.inputs.iter().any(|i| {
                    !identifier(&i.key, 50)
                        || i.label.trim().is_empty()
                        || !matches!(i.kind.as_str(), "text" | "number" | "boolean")
                })
            {
                return Err(bad("has an invalid action input"));
            }
        }
        self.permissions
            .iter()
            .map(|p| {
                p.parse::<Permission>()
                    .map_err(|_| bad("requests an unknown permission"))
            })
            .collect()
    }

    pub(super) fn action(&self, key: &str) -> Option<&ActionSpec> {
        self.actions.iter().find(|a| a.key == key)
    }
}

pub fn check_input(spec: &ActionSpec, input: &Map<String, Value>) -> ServiceResult<()> {
    for (key, value) in input {
        let Some(field) = spec.inputs.iter().find(|i| &i.key == key) else {
            return Err(invalid(
                "input",
                "contains a field the action does not accept",
            ));
        };
        let ok = match field.kind.as_str() {
            "text" => value.as_str().is_some_and(|s| s.chars().count() <= 10_000),
            "number" => value.as_f64().is_some_and(f64::is_finite),
            "boolean" => value.is_boolean(),
            _ => false,
        };
        if !ok {
            return Err(invalid("input", "contains a value of the wrong type"));
        }
    }
    if spec
        .inputs
        .iter()
        .any(|i| i.required && !input.contains_key(&i.key))
    {
        return Err(invalid("input", "is missing a required field"));
    }
    Ok(())
}
