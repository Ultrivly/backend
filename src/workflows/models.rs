use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::cases::records::normalize_tags;
use crate::platform::error::{ServiceResult, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    CaseCreated,
    CaseUpdated,
    CaseStatusChanged,
    CaseAssigned,
    CaseMessageAdded,
    CaseSlaBreached,
}

impl Trigger {
    pub(super) fn event_kind(self) -> &'static str {
        match self {
            Trigger::CaseCreated => "case.created",
            Trigger::CaseUpdated => "case.updated",
            Trigger::CaseStatusChanged => "case.status_changed",
            Trigger::CaseAssigned => "case.assigned",
            Trigger::CaseMessageAdded => "case.message_added",
            Trigger::CaseSlaBreached => "case.sla_breached",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Status,
    StatusCategory,
    Priority,
    SourceChannel,
    TeamId,
    AssigneeUserId,
    Tags,
    Subject,
    Category,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Eq,
    Neq,
    In,
    Contains,
    IsEmpty,
    IsNotEmpty,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: Field,
    pub op: Op,
    #[serde(default)]
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    SetStatus {
        status: String,
    },
    SetPriority {
        priority: String,
    },
    AddTags {
        tags: Vec<String>,
    },
    RemoveTags {
        tags: Vec<String>,
    },
    AssignTeam {
        team_id: Option<Uuid>,
    },
    AssignUser {
        user_id: Option<Uuid>,
    },
    AddNote {
        body: String,
    },
    Plugin {
        install_id: Uuid,
        action: String,
        #[serde(default)]
        input: Map<String, Value>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub trigger: Trigger,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    pub actions: Vec<Action>,
}

impl Definition {
    pub(super) fn validate(&self) -> ServiceResult<()> {
        if self.actions.is_empty() || self.actions.len() > 10 {
            return Err(invalid("definition", "must have between 1 and 10 actions"));
        }
        if self.conditions.len() > 20 {
            return Err(invalid("definition", "has too many conditions"));
        }
        for condition in &self.conditions {
            let needs_value = !matches!(condition.op, Op::IsEmpty | Op::IsNotEmpty);
            let ok = match condition.op {
                Op::In => condition
                    .value
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a.len() <= 50),
                _ if needs_value => condition.value.is_string(),
                _ => true,
            };
            if !ok {
                return Err(invalid(
                    "definition",
                    "has a condition with an invalid value",
                ));
            }
        }
        for action in &self.actions {
            match action {
                Action::AddTags { tags } | Action::RemoveTags { tags } => {
                    normalize_tags(tags)?;
                }
                Action::AddNote { body }
                    if body.trim().is_empty() || body.chars().count() > 10_000 =>
                {
                    return Err(invalid(
                        "definition",
                        "has a note that is empty or too long",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}
