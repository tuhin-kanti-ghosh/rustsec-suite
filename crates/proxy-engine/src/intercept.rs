//! Live interception: pause a request or response until the operator decides.

use std::sync::{Mutex, PoisonError, RwLock};

use rustsec_common::{
    HeaderField, InterceptAction, InterceptConfig, InterceptDirection, InterceptEdit,
    InterceptPart, InterceptStage, PendingIntercept, ProjectId, RequestId,
};
use rustsec_event_system::{AppEvent, EventBus};
use tokio::sync::{oneshot, watch};

use crate::http::{
    ConnectionMode, MAX_HEAD_BYTES, is_token, serialize_request_head, serialize_response_head,
};

const MAX_TARGET_BYTES: usize = 8192;

#[derive(Debug)]
struct PendingSlot {
    pending: PendingIntercept,
    decision: oneshot::Sender<InterceptAction>,
}

/// Shared state between the proxy worker and the core: settings, the paused
/// queue, and the channel that wakes a paused connection.
#[derive(Debug)]
pub struct InterceptControl {
    settings: RwLock<InterceptConfig>,
    pending: Mutex<Vec<PendingSlot>>,
    events: EventBus,
    project_id: ProjectId,
}

impl InterceptControl {
    #[must_use]
    pub fn new(
        config: InterceptConfig,
        events: EventBus,
        project_id: ProjectId,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            settings: RwLock::new(config),
            pending: Mutex::new(Vec::new()),
            events,
            project_id,
        })
    }

    #[must_use]
    pub fn project_id(&self) -> ProjectId {
        self.project_id
    }

    #[must_use]
    pub fn settings(&self) -> InterceptConfig {
        self.settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Applies a saved configuration to the running proxy without a restart.
    pub fn set_config(&self, config: InterceptConfig) {
        *self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner) = config;
    }

    #[must_use]
    pub fn list(&self) -> Vec<PendingIntercept> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|slot| slot.pending.clone())
            .collect()
    }

    /// Validates and delivers an operator decision to the paused connection.
    /// Returns `Ok(false)` when the connection disappeared between list and
    /// resolve; the decision was still valid but nobody was waiting.
    pub fn resolve(&self, id: RequestId, action: InterceptAction) -> Result<bool, String> {
        let config = self.settings();
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = guard.iter().position(|slot| slot.pending.id == id) else {
            return Err("this intercept is no longer pending".into());
        };
        if let InterceptAction::Forward(edit) = &action {
            let stage = guard[index].pending.stage;
            match stage {
                InterceptStage::Request => {
                    normalize_request_edit(edit, config.max_body_bytes)?;
                }
                InterceptStage::Response => {
                    normalize_response_edit(
                        edit,
                        &guard[index].pending.method,
                        config.max_body_bytes,
                    )?;
                }
            }
        }
        let slot = guard.remove(index);
        Ok(slot.decision.send(action).is_ok())
    }

    /// Forwards every paused message unchanged and returns how many handlers
    /// were released.
    pub fn resolve_all(&self, drop: bool) -> usize {
        let slots =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner));
        let mut delivered = 0;
        for slot in slots {
            let action = if drop {
                InterceptAction::Drop
            } else {
                InterceptAction::Forward(slot.pending.unchanged_edit())
            };
            if slot.decision.send(action).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }

    /// Registers the message, wakes the UI, and waits for a decision.
    /// `None` means the proxy is shutting down. An expired hold forwards the
    /// message unchanged so a forgotten breakpoint cannot hang the connection.
    pub(crate) async fn ask(
        &self,
        pending: PendingIntercept,
        mut cancel: watch::Receiver<bool>,
    ) -> Option<InterceptAction> {
        let id = pending.id;
        let stage = pending.stage;
        let fallback = pending.unchanged_edit();
        let hold = std::time::Duration::from_secs(self.settings().hold_timeout_secs);
        let (decision, mut wait) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(PendingSlot { pending, decision });
        self.events.emit(AppEvent::InterceptPending {
            project_id: self.project_id,
            request_id: id,
            stage,
        });

        let mut expired = false;
        let action = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel) => None,
            result = &mut wait => result.ok(),
            () = tokio::time::sleep(hold) => {
                if let Ok(action) = wait.try_recv() {
                    Some(action)
                } else {
                    let claim = {
                        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                        guard
                            .iter()
                            .position(|slot| slot.pending.id == id)
                            .map(|index| guard.remove(index))
                    };
                    if claim.is_some() {
                        expired = true;
                        Some(InterceptAction::Forward(fallback))
                    } else {
                        // An operator decision claimed the slot first.
                        wait.await.ok()
                    }
                }
            },
        };

        if expired {
            self.events.emit(AppEvent::InterceptExpired {
                project_id: self.project_id,
                request_id: id,
                stage,
            });
        }
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|slot| slot.pending.id != id);
        self.events.emit(AppEvent::InterceptResolved {
            project_id: self.project_id,
            request_id: id,
        });
        action
    }
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

fn framing_header(name: &str) -> bool {
    [
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "expect",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// Applies header rewrites to every non-framing value. Returns whether any
/// value changed. A value that would grow past the head limit is left alone.
pub(crate) fn apply_header_rules(
    headers: &mut [HeaderField],
    direction: InterceptDirection,
    config: &InterceptConfig,
) -> bool {
    let mut changed = false;
    for rule in config.enabled_rules(direction) {
        if rule.part != InterceptPart::Headers || rule.search.is_empty() {
            continue;
        }
        for header in headers.iter_mut() {
            if framing_header(&header.name) {
                continue;
            }
            if let Some(replaced) = replace_bytes(
                &header.value,
                rule.search.as_bytes(),
                rule.replacement.as_bytes(),
                MAX_HEAD_BYTES,
            ) {
                changed |= replaced != header.value;
                header.value = replaced;
            }
        }
    }
    changed
}

/// Applies body rewrites in rule order. An oversized result aborts the rules
/// with an error rather than silently sending a different body.
pub(crate) fn apply_body_rules(
    body: &mut Vec<u8>,
    direction: InterceptDirection,
    config: &InterceptConfig,
) -> Result<bool, String> {
    let limit = usize::try_from(config.max_body_bytes).unwrap_or(usize::MAX);
    let mut changed = false;
    for rule in config.enabled_rules(direction) {
        if rule.part != InterceptPart::Body || rule.search.is_empty() {
            continue;
        }
        let replaced = replace_bytes(
            body,
            rule.search.as_bytes(),
            rule.replacement.as_bytes(),
            limit,
        )
        .ok_or_else(|| "rewritten body exceeds the interception size limit".to_owned())?;
        changed |= replaced != *body;
        *body = replaced;
    }
    Ok(changed)
}

fn replace_bytes(
    haystack: &[u8],
    needle: &[u8],
    replacement: &[u8],
    limit: usize,
) -> Option<Vec<u8>> {
    if needle.is_empty() || haystack.len() > limit {
        return None;
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            if out.len().checked_add(replacement.len())? > limit {
                return None;
            }
            out.extend_from_slice(replacement);
            index += needle.len();
        } else {
            if out.len() >= limit {
                return None;
            }
            out.push(haystack[index]);
            index += 1;
        }
    }
    Some(out)
}

fn sanitize_headers(headers: &[HeaderField]) -> Result<Vec<HeaderField>, String> {
    let mut out = Vec::with_capacity(headers.len());
    for header in headers {
        if !is_token(&header.name) {
            return Err(format!("invalid header name {:?}", header.name));
        }
        if header
            .value
            .iter()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        {
            return Err(format!("header {:?} contains a line break", header.name));
        }
        if framing_header(&header.name) {
            continue;
        }
        out.push(header.clone());
    }
    Ok(out)
}

fn with_content_length(mut headers: Vec<HeaderField>, body_len: usize) -> Vec<HeaderField> {
    if body_len > 0 {
        headers.push(HeaderField {
            name: "Content-Length".into(),
            value: body_len.to_string().into_bytes(),
        });
    }
    headers
}

/// Validates an edited request and recomputes its framing. The authority is
/// not editable here, so scope checks remain valid.
pub(crate) fn normalize_request_edit(
    edit: &InterceptEdit,
    max_body: u64,
) -> Result<(String, String, Vec<HeaderField>, Vec<u8>), String> {
    if !is_token(&edit.method) {
        return Err("invalid method".into());
    }
    let target = edit.target.trim();
    if !target.starts_with('/')
        || target.len() > MAX_TARGET_BYTES
        || target.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
    {
        return Err("target must be an origin-form path without spaces".into());
    }
    if u64::try_from(edit.body.len()).unwrap_or(u64::MAX) > max_body {
        return Err("edited body exceeds the interception size limit".into());
    }
    let headers = with_content_length(sanitize_headers(&edit.headers)?, edit.body.len());
    let head = serialize_request_head(
        &edit.method,
        target,
        rustsec_common::HttpVersion::Http11,
        &headers,
        ConnectionMode::Close,
    );
    if head.len() > MAX_HEAD_BYTES {
        return Err("edited request head is too large".into());
    }
    Ok((
        edit.method.clone(),
        target.to_owned(),
        headers,
        edit.body.clone(),
    ))
}

/// Validates an edited response and recomputes its framing. Bodies on HEAD,
/// 204 and 304 are discarded because the protocol forbids them.
pub(crate) fn normalize_response_edit(
    edit: &InterceptEdit,
    request_method: &str,
    max_body: u64,
) -> Result<(u16, Vec<HeaderField>, Vec<u8>), String> {
    let status = edit
        .status
        .ok_or_else(|| "response edit is missing a status".to_owned())?;
    if !(100..=599).contains(&status) || status == 101 {
        return Err("response status must be between 100 and 599 and not 101".into());
    }
    let body_allowed = request_method != "HEAD" && status != 204 && status != 304;
    let body = if body_allowed {
        edit.body.clone()
    } else {
        Vec::new()
    };
    if u64::try_from(body.len()).unwrap_or(u64::MAX) > max_body {
        return Err("edited body exceeds the interception size limit".into());
    }
    let headers = with_content_length(sanitize_headers(&edit.headers)?, body.len());
    let head = serialize_response_head(
        status,
        rustsec_common::HttpVersion::Http11,
        &headers,
        ConnectionMode::Close,
    );
    if head.len() > MAX_HEAD_BYTES {
        return Err("edited response head is too large".into());
    }
    Ok((status, headers, body))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustsec_common::{
        HeaderField, InterceptAction, InterceptConfig, InterceptDirection, InterceptEdit,
        InterceptPart, InterceptStage, MatchReplaceRule, PendingIntercept, ProjectId, RequestId,
    };
    use rustsec_event_system::{AppEvent, EventBus};
    use tokio::sync::watch;

    use super::*;

    fn pending(stage: InterceptStage) -> PendingIntercept {
        PendingIntercept {
            id: RequestId::generate(),
            stage,
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            method: "GET".into(),
            target: "/".into(),
            status: (stage == InterceptStage::Response).then_some(200),
            headers: vec![HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            }],
            body: Vec::new(),
        }
    }

    #[tokio::test]
    async fn forwards_an_edit_to_the_waiting_handler() {
        let events = EventBus::new(8);
        let mut subscription = events.subscription();
        let control =
            InterceptControl::new(InterceptConfig::default(), events, ProjectId::generate());
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = tokio::spawn({
            let control = Arc::clone(&control);
            async move {
                control
                    .ask(pending(InterceptStage::Request), cancel_rx)
                    .await
            }
        });

        let id = wait_for_pending(&control).await;
        assert_eq!(
            subscription.try_recv(),
            Ok(AppEvent::InterceptPending {
                project_id: control.project_id(),
                request_id: id,
                stage: InterceptStage::Request,
            })
        );

        let edit = InterceptEdit {
            method: "POST".into(),
            target: "/edited".into(),
            status: None,
            headers: vec![HeaderField {
                name: "X-Test".into(),
                value: b"1".to_vec(),
            }],
            body: b"hello".to_vec(),
        };
        assert!(
            control
                .resolve(id, InterceptAction::Forward(edit.clone()))
                .unwrap()
        );
        assert_eq!(task.await.unwrap(), Some(InterceptAction::Forward(edit)));
        assert_eq!(control.list().len(), 0);
        let _ = cancel_tx;
        assert_eq!(
            subscription.try_recv(),
            Ok(AppEvent::InterceptResolved {
                project_id: control.project_id(),
                request_id: id,
            })
        );
    }

    #[tokio::test]
    async fn proxy_shutdown_releases_a_paused_handler() {
        let control = InterceptControl::new(
            InterceptConfig::default(),
            EventBus::new(8),
            ProjectId::generate(),
        );
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = tokio::spawn({
            let control = Arc::clone(&control);
            async move {
                control
                    .ask(pending(InterceptStage::Response), cancel_rx)
                    .await
            }
        });
        wait_for_pending(&control).await;
        cancel_tx.send(true).unwrap();
        assert_eq!(task.await.unwrap(), None);
        assert_eq!(control.list().len(), 0);
    }

    #[tokio::test]
    async fn invalid_edits_are_rejected_without_releasing_the_handler() {
        let control = InterceptControl::new(
            InterceptConfig::default(),
            EventBus::new(8),
            ProjectId::generate(),
        );
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let task = tokio::spawn({
            let control = Arc::clone(&control);
            async move {
                control
                    .ask(pending(InterceptStage::Request), cancel_rx)
                    .await
            }
        });
        let id = wait_for_pending(&control).await;

        let bad = InterceptEdit {
            method: "GET".into(),
            target: "/ok".into(),
            status: None,
            headers: vec![HeaderField {
                name: "Bad Name".into(),
                value: b"x".to_vec(),
            }],
            body: Vec::new(),
        };
        assert!(control.resolve(id, InterceptAction::Forward(bad)).is_err());
        assert_eq!(control.list().len(), 1);

        assert!(control.resolve(id, InterceptAction::Drop).unwrap());
        assert_eq!(task.await.unwrap(), Some(InterceptAction::Drop));
    }

    async fn wait_for_pending(control: &InterceptControl) -> RequestId {
        for _ in 0..100 {
            if let Some(row) = control.list().first() {
                return row.id;
            }
            tokio::task::yield_now().await;
        }
        panic!("intercept did not become pending");
    }

    #[test]
    fn header_rules_rewrite_values_but_not_framing() {
        let config = InterceptConfig {
            rules: vec![
                MatchReplaceRule {
                    direction: InterceptDirection::Request,
                    part: InterceptPart::Headers,
                    search: "secret".into(),
                    replacement: "redacted".into(),
                    ..MatchReplaceRule::default()
                },
                MatchReplaceRule {
                    direction: InterceptDirection::Request,
                    part: InterceptPart::Headers,
                    search: "10".into(),
                    replacement: "99".into(),
                    ..MatchReplaceRule::default()
                },
            ],
            ..InterceptConfig::default()
        };
        let mut headers = vec![
            HeaderField {
                name: "Authorization".into(),
                value: b"Bearer secret".to_vec(),
            },
            HeaderField {
                name: "Content-Length".into(),
                value: b"10".to_vec(),
            },
        ];
        assert!(apply_header_rules(
            &mut headers,
            InterceptDirection::Request,
            &config
        ));
        assert_eq!(headers[0].value, b"Bearer redacted");
        assert_eq!(headers[1].value, b"10");
    }

    #[test]
    fn body_rules_replace_all_without_looping() {
        let config = InterceptConfig {
            rules: vec![MatchReplaceRule {
                direction: InterceptDirection::Response,
                part: InterceptPart::Body,
                search: "aa".into(),
                replacement: "aaa".into(),
                ..MatchReplaceRule::default()
            }],
            ..InterceptConfig::default()
        };
        let mut body = b"aaaa".to_vec();
        assert!(apply_body_rules(&mut body, InterceptDirection::Response, &config).unwrap());
        assert_eq!(body, b"aaaaaa");
    }

    #[test]
    fn edits_get_recomputed_content_length() {
        let edit = InterceptEdit {
            method: "POST".into(),
            target: "/submit".into(),
            status: None,
            headers: vec![
                HeaderField {
                    name: "Content-Length".into(),
                    value: b"1".to_vec(),
                },
                HeaderField {
                    name: "Transfer-Encoding".into(),
                    value: b"chunked".to_vec(),
                },
                HeaderField {
                    name: "X-Kept".into(),
                    value: b"yes".to_vec(),
                },
            ],
            body: b"hello".to_vec(),
        };
        let (method, target, headers, body) = normalize_request_edit(&edit, 1024).unwrap();
        assert_eq!(method, "POST");
        assert_eq!(target, "/submit");
        assert_eq!(body, b"hello");
        assert!(headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("content-length") && header.value == b"5"
        }));
        assert!(headers.iter().any(|header| header.name == "X-Kept"));
        assert!(
            !headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("transfer-encoding"))
        );
    }

    #[test]
    fn response_edits_drop_head_bodies() {
        let edit = InterceptEdit {
            method: "GET".into(),
            target: "/".into(),
            status: Some(204),
            headers: Vec::new(),
            body: b"not allowed".to_vec(),
        };
        let (status, headers, body) = normalize_response_edit(&edit, "GET", 1024).unwrap();
        assert_eq!(status, 204);
        assert_eq!(body.len(), 0);
        assert!(
            !headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("content-length"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn hold_timeout_auto_forwards_unchanged() {
        let events = EventBus::new(8);
        let mut subscription = events.subscription();
        let config = InterceptConfig {
            hold_timeout_secs: 5,
            ..InterceptConfig::default()
        };
        let control = InterceptControl::new(config, events, ProjectId::generate());
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let row = pending(InterceptStage::Request);
        let expected = row.clone();
        let task = tokio::spawn({
            let control = Arc::clone(&control);
            async move { control.ask(row, cancel_rx).await }
        });
        let id = wait_for_pending(&control).await;
        assert!(matches!(
            subscription.try_recv(),
            Ok(AppEvent::InterceptPending { .. })
        ));

        tokio::time::advance(Duration::from_secs(5)).await;
        match task.await.unwrap() {
            Some(InterceptAction::Forward(edit)) => {
                assert_eq!(edit.method, expected.method);
                assert_eq!(edit.target, expected.target);
                assert_eq!(edit.headers, expected.headers);
                assert_eq!(edit.body, expected.body);
            }
            other => panic!("expected auto-forward, got {other:?}"),
        }
        assert_eq!(control.list().len(), 0);
        assert!(matches!(
            subscription.try_recv(),
            Ok(AppEvent::InterceptExpired { request_id, stage: InterceptStage::Request, .. })
                if request_id == id
        ));
        assert!(matches!(
            subscription.try_recv(),
            Ok(AppEvent::InterceptResolved { request_id, .. }) if request_id == id
        ));
        let _ = cancel_tx;
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_all_forwards_every_pending_handler() {
        let control = InterceptControl::new(
            InterceptConfig::default(),
            EventBus::new(8),
            ProjectId::generate(),
        );
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let control = Arc::clone(&control);
            let row = pending(InterceptStage::Request);
            tasks.push((
                cancel_tx,
                tokio::spawn(async move { control.ask(row, cancel_rx).await }),
            ));
        }
        for _ in 0..100 {
            if control.list().len() == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(control.list().len(), 2);
        assert_eq!(control.resolve_all(false), 2);
        assert_eq!(control.list().len(), 0);
        for (cancel_tx, task) in tasks {
            assert!(matches!(
                task.await.unwrap(),
                Some(InterceptAction::Forward(edit)) if edit.target == "/"
            ));
            let _ = cancel_tx;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_all_can_drop_every_pending_handler() {
        let control = InterceptControl::new(
            InterceptConfig::default(),
            EventBus::new(8),
            ProjectId::generate(),
        );
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let row = pending(InterceptStage::Response);
        let task = tokio::spawn({
            let control = Arc::clone(&control);
            async move { control.ask(row, cancel_rx).await }
        });
        wait_for_pending(&control).await;
        assert_eq!(control.resolve_all(true), 1);
        assert_eq!(control.list().len(), 0);
        assert_eq!(task.await.unwrap(), Some(InterceptAction::Drop));
        let _ = cancel_tx;
    }
}
