use serde_json::{Map, Value, json};

use crate::cases::records::Case;
use crate::platform::error::{ServiceResult, invalid};
use crate::platform::net::HttpClient;

use super::{ActionSpec, InputSpec, Manifest};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    SlackNotify,
}

impl Builtin {
    pub const ALL: &[Builtin] = &[Builtin::SlackNotify];

    pub fn find(key: &str) -> Option<Builtin> {
        Self::ALL.iter().copied().find(|b| b.manifest().key == key)
    }

    pub fn manifest(self) -> Manifest {
        match self {
            Builtin::SlackNotify => Manifest {
                key: "slack_notify".into(),
                name: "Slack notifications".into(),
                version: "1".into(),
                permissions: Vec::new(),
                events: Vec::new(),
                actions: vec![ActionSpec {
                    key: "notify".into(),
                    name: "Post to Slack".into(),
                    inputs: vec![InputSpec {
                        key: "text".into(),
                        label: "Message ({number} and {subject} are replaced)".into(),
                        kind: "text".into(),
                        required: true,
                    }],
                }],
            },
        }
    }

    pub(super) fn validate_config(self, config: &Value) -> ServiceResult<Value> {
        match self {
            Builtin::SlackNotify => {
                let url = config["webhook_url"].as_str().unwrap_or_default();
                let parsed = url::Url::parse(url)
                    .map_err(|_| invalid("config", "needs a Slack webhook_url"))?;
                if parsed.scheme() != "https" || parsed.host_str() != Some("hooks.slack.com") {
                    return Err(invalid(
                        "config",
                        "webhook_url must be an https://hooks.slack.com URL",
                    ));
                }
                Ok(json!({ "webhook_url": parsed.to_string() }))
            }
        }
    }

    pub(super) async fn run(
        self,
        http: &HttpClient,
        config: &Value,
        action: &str,
        input: &Map<String, Value>,
        case: &Case,
    ) -> anyhow::Result<()> {
        match (self, action) {
            (Builtin::SlackNotify, "notify") => {
                let text = input["text"]
                    .as_str()
                    .unwrap_or_default()
                    .replace("{number}", &case.number.to_string())
                    .replace("{subject}", &case.subject);
                let url = config["webhook_url"].as_str().unwrap_or_default();
                let status = http
                    .post(
                        url,
                        &[("content-type", "application/json".into())],
                        serde_json::to_vec(&json!({ "text": text }))?,
                    )
                    .await?;
                if !(200..300).contains(&status) {
                    anyhow::bail!("Slack answered {status}");
                }
                Ok(())
            }
            _ => anyhow::bail!("unknown action {action}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_are_validated() {
        let mut manifest = Builtin::SlackNotify.manifest();
        assert!(manifest.validate().is_ok());
        manifest.permissions = vec!["cases.fly".into()];
        assert!(manifest.validate().is_err());
        let mut manifest = Builtin::SlackNotify.manifest();
        manifest.events = vec!["case.exploded".into()];
        assert!(manifest.validate().is_err());
        let json = json!({ "key": "x", "name": "X", "version": "1", "run": "rm -rf /" });
        assert!(serde_json::from_value::<Manifest>(json).is_err());
    }

    #[test]
    fn slack_config_must_point_at_slack() {
        assert!(
            Builtin::SlackNotify
                .validate_config(&json!({ "webhook_url": "https://hooks.slack.com/services/x" }))
                .is_ok()
        );
        assert!(
            Builtin::SlackNotify
                .validate_config(&json!({ "webhook_url": "https://evil.example/x" }))
                .is_err()
        );
        assert!(
            Builtin::SlackNotify
                .validate_config(&json!({ "webhook_url": "http://hooks.slack.com/x" }))
                .is_err()
        );
    }
}
