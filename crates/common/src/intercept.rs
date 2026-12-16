//! Live interception and match-and-replace configuration.

use serde::{Deserialize, Serialize};

use crate::{HeaderField, RequestId};

pub const MIN_INTERCEPT_BODY: u64 = 1024;
pub const MAX_INTERCEPT_BODY: u64 = 64 * 1024 * 1024;
pub const MAX_INTERCEPT_RULES: usize = 64;
pub const MIN_INTERCEPT_HOLD_SECS: u64 = 5;
pub const MAX_INTERCEPT_HOLD_SECS: u64 = 3600;
pub const MAX_RULE_SEARCH: usize = 4096;
pub const MAX_RULE_REPLACEMENT: usize = 64 * 1024;

/// Persistent settings for live interception and automatic rewrites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InterceptConfig {
    pub requests: bool,
    pub responses: bool,
    /// Bodies larger than this are forwarded without pausing, so a huge upload
    /// cannot be held in memory by the proxy.
    pub max_body_bytes: u64,
    /// A paused message is forwarded unchanged after this many seconds.
    pub hold_timeout_secs: u64,
    pub rules: Vec<MatchReplaceRule>,
}

impl Default for InterceptConfig {
    fn default() -> Self {
        Self {
            requests: false,
            responses: false,
            max_body_bytes: 1024 * 1024,
            hold_timeout_secs: 120,
            rules: Vec::new(),
        }
    }
}

impl InterceptConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_INTERCEPT_BODY..=MAX_INTERCEPT_BODY).contains(&self.max_body_bytes) {
            return Err(format!(
                "proxy.intercept.max_body_bytes must be between {MIN_INTERCEPT_BODY} and {MAX_INTERCEPT_BODY}"
            ));
        }
        if !(MIN_INTERCEPT_HOLD_SECS..=MAX_INTERCEPT_HOLD_SECS).contains(&self.hold_timeout_secs) {
            return Err(format!(
                "proxy.intercept.hold_timeout_secs must be between {MIN_INTERCEPT_HOLD_SECS} and {MAX_INTERCEPT_HOLD_SECS}"
            ));
        }
        if self.rules.len() > MAX_INTERCEPT_RULES {
            return Err(format!(
                "proxy.intercept.rules supports at most {MAX_INTERCEPT_RULES} entries"
            ));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            rule.validate()
                .map_err(|error| format!("proxy.intercept.rules[{}]: {error}", index + 1))?;
        }
        Ok(())
    }

    /// Rules that are enabled and target one direction, in file order.
    pub fn enabled_rules(
        &self,
        direction: InterceptDirection,
    ) -> impl Iterator<Item = &MatchReplaceRule> {
        self.rules
            .iter()
            .filter(move |rule| rule.enabled && rule.direction == direction)
    }
}

/// Which side of the exchange a rewrite applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptDirection {
    #[default]
    Request,
    Response,
}

impl InterceptDirection {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "Request",
            Self::Response => "Response",
        }
    }
}

/// The part of the message a rewrite applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptPart {
    #[default]
    Headers,
    Body,
}

impl InterceptPart {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Headers => "Headers",
            Self::Body => "Body",
        }
    }
}

/// One literal search-and-replace rule. Framing headers are always left alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MatchReplaceRule {
    pub enabled: bool,
    pub direction: InterceptDirection,
    pub part: InterceptPart,
    pub search: String,
    pub replacement: String,
}

impl Default for MatchReplaceRule {
    fn default() -> Self {
        Self {
            enabled: true,
            direction: InterceptDirection::Request,
            part: InterceptPart::Headers,
            search: String::new(),
            replacement: String::new(),
        }
    }
}

impl MatchReplaceRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.search.is_empty() {
            return Err("search text must not be empty".into());
        }
        if self.search.len() > MAX_RULE_SEARCH {
            return Err(format!("search text exceeds {MAX_RULE_SEARCH} bytes"));
        }
        if self.replacement.len() > MAX_RULE_REPLACEMENT {
            return Err(format!(
                "replacement text exceeds {MAX_RULE_REPLACEMENT} bytes"
            ));
        }
        Ok(())
    }
}

/// Whether a paused message is a request or a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptStage {
    Request,
    Response,
}

impl InterceptStage {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "Request",
            Self::Response => "Response",
        }
    }
}

/// A message held by the proxy until the operator forwards or drops it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIntercept {
    pub id: RequestId,
    pub stage: InterceptStage,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    pub status: Option<u16>,
    pub headers: Vec<HeaderField>,
    pub body: Vec<u8>,
}

impl PendingIntercept {
    #[must_use]
    pub fn label(&self) -> String {
        match self.stage {
            InterceptStage::Request => {
                format!("{} {}{}", self.method, self.scheme_and_host(), self.target)
            }
            InterceptStage::Response => format!(
                "{} {} {}{}",
                self.status.unwrap_or(0),
                self.method,
                self.scheme_and_host(),
                self.target
            ),
        }
    }

    fn scheme_and_host(&self) -> String {
        let default_port = match self.scheme.as_str() {
            "https" => 443,
            _ => 80,
        };
        if self.port == default_port {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// Operator edits applied to the paused message before forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterceptEdit {
    pub method: String,
    pub target: String,
    pub status: Option<u16>,
    pub headers: Vec<HeaderField>,
    pub body: Vec<u8>,
}

impl PendingIntercept {
    /// The unchanged message as a forward decision, used by bulk forward and
    /// hold expiry.
    #[must_use]
    pub fn unchanged_edit(&self) -> InterceptEdit {
        InterceptEdit {
            method: self.method.clone(),
            target: self.target.clone(),
            status: self.status,
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

/// What to do with a paused message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptAction {
    Forward(InterceptEdit),
    Drop,
}
