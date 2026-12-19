use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use chrono::Utc;
use rustsec_common::{
    DirectRequest, HeaderField, IntruderMode, IntruderResultSummary, IntruderRun, IntruderRunId,
    ProjectId, ScopePolicy, TrafficSource,
};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_storage::ProjectStore;
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};

use crate::{
    ProxyError,
    client::{DirectSettings, send_direct},
};

/// Placeholder for an insertion point; each occurrence is one marker position.
pub const MARKER: &str = "{{payload}}";
/// Maximum payloads in one payload set, and maximum attempts in one run.
pub const MAX_PAYLOADS: usize = 5000;
/// Maximum marker positions (and payload sets) in one template.
pub const MAX_PAYLOAD_SETS: usize = 16;
const MAX_IN_FLIGHT: usize = 10;

#[derive(Debug, Clone)]
pub struct IntruderSpec {
    pub template: DirectRequest,
    pub mode: IntruderMode,
    pub payload_sets: Vec<Vec<String>>,
    pub policy: ScopePolicy,
    pub settings: DirectSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntruderRunStatus {
    pub run_id: IntruderRunId,
    pub completed: u32,
    pub total: u32,
    pub running: bool,
}

#[must_use]
pub fn template_has_marker(template: &DirectRequest) -> bool {
    template_marker_count(template) > 0
}

/// Counts `{{payload}}` marker positions in substitution order: scheme, host,
/// method, target, headers (name then value per header), then body.
#[must_use]
pub fn template_marker_count(template: &DirectRequest) -> usize {
    let str_markers = |text: &str| text.matches(MARKER).count();
    let mut count = str_markers(&template.scheme)
        + str_markers(&template.host)
        + str_markers(&template.method)
        + str_markers(&template.origin_form);
    for header in &template.headers {
        count += str_markers(&header.name);
        count += byte_marker_count(&header.value);
    }
    count + byte_marker_count(&template.body)
}

fn byte_marker_count(bytes: &[u8]) -> usize {
    bytes
        .windows(MARKER.len())
        .filter(|window| *window == MARKER.as_bytes())
        .count()
}

fn validate_spec(spec: &IntruderSpec) -> Result<u32, String> {
    validate_intruder_request(spec.mode, &spec.template, &spec.payload_sets)
}

/// Validates an attack template/payload shape and returns the total attempt count.
pub fn validate_intruder_request(
    mode: IntruderMode,
    template: &DirectRequest,
    payload_sets: &[Vec<String>],
) -> Result<u32, String> {
    let markers = template_marker_count(template);
    if markers == 0 {
        return Err(format!("template contains no {MARKER} marker"));
    }
    if markers > MAX_PAYLOAD_SETS {
        return Err(format!(
            "template has {markers} {MARKER} markers; maximum is {MAX_PAYLOAD_SETS}"
        ));
    }
    let required_sets = match mode {
        IntruderMode::Sniper => {
            if markers != 1 {
                return Err(format!(
                    "sniper mode requires exactly one {MARKER} marker (found {markers}); use battering ram for multiple markers"
                ));
            }
            1
        }
        IntruderMode::BatteringRam => 1,
        IntruderMode::Pitchfork | IntruderMode::ClusterBomb => markers,
    };
    if payload_sets.len() != required_sets {
        return Err(format!(
            "{mode} mode requires {required_sets} payload set{} for {markers} marker{} (found {})",
            if required_sets == 1 { "" } else { "s" },
            if markers == 1 { "" } else { "s" },
            payload_sets.len()
        ));
    }
    for (index, set) in payload_sets.iter().enumerate() {
        if set.is_empty() {
            return Err(format!("payload set {} is empty", index + 1));
        }
        if set.len() > MAX_PAYLOADS {
            return Err(format!(
                "payload set {} exceeds the maximum of {MAX_PAYLOADS} payloads",
                index + 1
            ));
        }
    }
    let total = match mode {
        IntruderMode::Sniper | IntruderMode::BatteringRam => {
            payload_sets.first().map_or(0, Vec::len)
        }
        IntruderMode::Pitchfork => payload_sets.iter().map(Vec::len).min().unwrap_or(0),
        IntruderMode::ClusterBomb => {
            let mut total = 1usize;
            for set in payload_sets {
                total = total
                    .checked_mul(set.len())
                    .filter(|product| *product <= MAX_PAYLOADS)
                    .ok_or_else(|| {
                        format!("cluster bomb would exceed the maximum of {MAX_PAYLOADS} attempts")
                    })?;
            }
            total
        }
    };
    u32::try_from(total).map_err(|_| format!("run exceeds the maximum of {MAX_PAYLOADS} attempts"))
}

fn attempt_payloads(mode: IntruderMode, sets: &[Vec<String>], index: usize) -> Vec<String> {
    match mode {
        IntruderMode::Sniper | IntruderMode::BatteringRam => sets
            .first()
            .and_then(|set| set.get(index))
            .cloned()
            .into_iter()
            .collect(),
        IntruderMode::Pitchfork => sets
            .iter()
            .map(|set| set.get(index).cloned().unwrap_or_default())
            .collect(),
        IntruderMode::ClusterBomb => {
            let mut combo = vec![String::new(); sets.len()];
            let mut remaining = index;
            for (slot, set) in combo.iter_mut().zip(sets).rev() {
                let len = set.len().max(1);
                if let Some(value) = set.get(remaining % len) {
                    slot.clone_from(value);
                }
                remaining /= len;
            }
            combo
        }
    }
}

fn substitute(template: &DirectRequest, payload: &str) -> DirectRequest {
    let replace = |text: &str| text.replace(MARKER, payload);
    DirectRequest {
        scheme: replace(&template.scheme),
        host: replace(&template.host),
        port: template.port,
        method: replace(&template.method),
        origin_form: replace(&template.origin_form),
        headers: template
            .headers
            .iter()
            .map(|header| HeaderField {
                name: replace(&header.name),
                value: replace_bytes(&header.value, MARKER.as_bytes(), payload.as_bytes()),
            })
            .collect(),
        body: replace_bytes(&template.body, MARKER.as_bytes(), payload.as_bytes()),
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn replace_marker_seq_str(text: &str, payloads: &[String], cursor: &mut usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(MARKER) {
        out.push_str(&rest[..pos]);
        if let Some(payload) = payloads.get(*cursor) {
            out.push_str(payload);
        } else {
            out.push_str(MARKER);
        }
        *cursor += 1;
        rest = &rest[pos + MARKER.len()..];
    }
    out.push_str(rest);
    out
}

fn replace_marker_seq_bytes(haystack: &[u8], payloads: &[String], cursor: &mut usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(MARKER.as_bytes()) {
            if let Some(payload) = payloads.get(*cursor) {
                out.extend_from_slice(payload.as_bytes());
            } else {
                out.extend_from_slice(MARKER.as_bytes());
            }
            *cursor += 1;
            i += MARKER.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn substitute_positional(template: &DirectRequest, payloads: &[String]) -> DirectRequest {
    let mut cursor = 0;
    let scheme = replace_marker_seq_str(&template.scheme, payloads, &mut cursor);
    let host = replace_marker_seq_str(&template.host, payloads, &mut cursor);
    let method = replace_marker_seq_str(&template.method, payloads, &mut cursor);
    let origin_form = replace_marker_seq_str(&template.origin_form, payloads, &mut cursor);
    let headers = template
        .headers
        .iter()
        .map(|header| HeaderField {
            name: replace_marker_seq_str(&header.name, payloads, &mut cursor),
            value: replace_marker_seq_bytes(&header.value, payloads, &mut cursor),
        })
        .collect();
    let body = replace_marker_seq_bytes(&template.body, payloads, &mut cursor);
    DirectRequest {
        scheme,
        host,
        port: template.port,
        method,
        origin_form,
        headers,
        body,
    }
}

fn substitute_attempt(
    template: &DirectRequest,
    mode: IntruderMode,
    payloads: &[String],
) -> DirectRequest {
    match mode {
        IntruderMode::Sniper | IntruderMode::BatteringRam => {
            substitute(template, payloads.first().map_or("", String::as_str))
        }
        IntruderMode::Pitchfork | IntruderMode::ClusterBomb => {
            substitute_positional(template, payloads)
        }
    }
}

/// Handle to a running attack on its own thread. Dropping (or `cancel`)
/// aborts in-flight sends and finalizes the run row as cancelled.
pub struct IntruderHandle {
    status: Arc<Mutex<IntruderRunStatus>>,
    cancel_tx: watch::Sender<bool>,
    thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for IntruderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntruderHandle")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl IntruderHandle {
    pub fn start(
        spec: IntruderSpec,
        project_id: ProjectId,
        project_db: PathBuf,
        events: &EventBus,
    ) -> Result<(Self, IntruderRunId), ProxyError> {
        let total = validate_spec(&spec).map_err(ProxyError::Runtime)?;
        let run_id = IntruderRunId::generate();
        let status = Arc::new(Mutex::new(IntruderRunStatus {
            run_id,
            completed: 0,
            total,
            running: true,
        }));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let thread_status = Arc::clone(&status);
        let thread_events = events.clone();
        let thread = std::thread::Builder::new()
            .name("rustsec-intruder".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        tracing::warn!(%error, "intruder runtime failed to start");
                        if let Ok(mut guard) = thread_status.lock() {
                            guard.running = false;
                        }
                        thread_events.emit(AppEvent::IntruderFinished {
                            project_id,
                            run_id,
                            error: Some(format!("runtime failed to start: {error}")),
                        });
                        return;
                    }
                };
                runtime.block_on(run_engine(
                    spec,
                    project_id,
                    project_db,
                    thread_events,
                    run_id,
                    thread_status,
                    cancel_rx,
                ));
            })
            .map_err(|error| ProxyError::Runtime(error.to_string()))?;
        Ok((
            Self {
                status,
                cancel_tx,
                thread: std::sync::Mutex::new(Some(thread)),
            },
            run_id,
        ))
    }

    #[must_use]
    pub fn status(&self) -> IntruderRunStatus {
        self.status
            .lock()
            .map_or_else(|poisoned| *poisoned.into_inner(), |guard| *guard)
    }

    pub fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }

    fn shutdown(&self) {
        self.cancel();
        if let Ok(mut guard) = self.thread.lock()
            && let Some(thread) = guard.take()
        {
            let _ = thread.join();
        }
    }
}

impl Drop for IntruderHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_lines)]
async fn run_engine(
    spec: IntruderSpec,
    project_id: ProjectId,
    project_db: PathBuf,
    events: EventBus,
    run_id: IntruderRunId,
    status: Arc<Mutex<IntruderRunStatus>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let finish = |events: &EventBus, error: Option<String>| {
        if let Ok(mut guard) = status.lock() {
            guard.running = false;
        }
        events.emit(AppEvent::IntruderFinished {
            project_id,
            run_id,
            error,
        });
    };

    let store = match ProjectStore::open(&project_db).await {
        Ok(store) => store,
        Err(error) => {
            finish(
                &events,
                Some(format!("failed to open project store: {error}")),
            );
            return;
        }
    };
    let total = status.lock().map_or(0, |guard| guard.total);
    let run_row = IntruderRun {
        id: run_id,
        started_at: Utc::now(),
        total,
        mode: spec.mode,
        template_scheme: spec.template.scheme.clone(),
        template_host: spec.template.host.clone(),
        template_port: spec.template.port,
    };
    if let Err(error) = store.insert_intruder_run(&run_row).await {
        finish(&events, Some(format!("failed to record run: {error}")));
        store.close().await;
        return;
    }

    let semaphore = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut cancelled = false;
    let attempt_count = usize::try_from(total).unwrap_or(0);

    'spawn: for index in 0..attempt_count {
        if *cancel_rx.borrow() {
            cancelled = true;
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                cancelled = true;
                break 'spawn;
            }
            acquired = semaphore.clone().acquire_owned() => {
                if let Ok(permit) = acquired {
                    permit
                } else {
                    cancelled = true;
                    break 'spawn;
                }
            }
        };
        let task_store = store.clone();
        let task_events = events.clone();
        let task_status = Arc::clone(&status);
        let template = spec.template.clone();
        let mode = spec.mode;
        let payloads = attempt_payloads(spec.mode, &spec.payload_sets, index);
        let policy = spec.policy.clone();
        let settings = spec.settings.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let substituted = substitute_attempt(&template, mode, &payloads);
            let result = match send_direct(&substituted, &policy, &settings).await {
                Ok(mut exchange) => {
                    exchange.source = TrafficSource::Intruder;
                    let response_length = exchange
                        .response
                        .as_ref()
                        .map_or(0, |response| response.body.observed_len);
                    let summary = IntruderResultSummary {
                        exchange_id: Some(exchange.id),
                        payloads: payloads.clone(),
                        status: exchange.response.as_ref().and_then(|r| r.status),
                        response_length,
                        duration_ms: u64::try_from(exchange.timing.duration.as_millis())
                            .unwrap_or(u64::MAX),
                        error: exchange.error.clone(),
                    };
                    match task_store.insert_exchange(&exchange).await {
                        Ok(()) => summary,
                        Err(error) => IntruderResultSummary {
                            exchange_id: None,
                            payloads: payloads.clone(),
                            status: summary.status,
                            response_length: summary.response_length,
                            duration_ms: summary.duration_ms,
                            error: Some(format!("storage failed: {error}")),
                        },
                    }
                }
                Err(message) => IntruderResultSummary {
                    exchange_id: None,
                    payloads: payloads.clone(),
                    status: None,
                    response_length: 0,
                    duration_ms: 0,
                    error: Some(message),
                },
            };
            if let Err(error) = task_store.insert_intruder_result(run_id, &result).await {
                tracing::warn!(%error, "failed to record intruder result");
            }
            let completed = {
                let mut guard = task_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.completed += 1;
                guard.completed
            };
            task_events.emit(AppEvent::IntruderProgress {
                project_id,
                run_id,
                completed,
                total,
            });
        });
    }

    if cancelled {
        tasks.abort_all();
    }
    while !tasks.is_empty() {
        tokio::select! {
            biased;
            _ = cancel_rx.changed(), if !cancelled => {
                cancelled = true;
                tasks.abort_all();
            }
            next = tasks.join_next() => {
                if next.is_none() {
                    break;
                }
            }
        }
    }

    let completed = status.lock().map_or_else(
        |poisoned| poisoned.into_inner().completed,
        |guard| guard.completed,
    );
    let final_status = if cancelled { "cancelled" } else { "complete" };
    if let Err(error) = store
        .finish_intruder_run(run_id, final_status, completed)
        .await
    {
        tracing::warn!(%error, "failed to finalize intruder run");
    }
    finish(&events, None);
    store.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker_template() -> DirectRequest {
        DirectRequest {
            scheme: "{{payload}}".into(),
            host: "{{payload}}".into(),
            port: 80,
            method: "{{payload}}".into(),
            origin_form: "/{{payload}}".into(),
            headers: vec![HeaderField {
                name: "{{payload}}".into(),
                value: b"{{payload}}".to_vec(),
            }],
            body: b"{{payload}}".to_vec(),
        }
    }

    #[test]
    fn marker_count_and_positional_substitution_follow_field_order() {
        let template = marker_template();
        assert_eq!(template_marker_count(&template), 7);
        let payloads: Vec<String> = ["s", "h", "m", "p", "hn", "hv", "b"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let out = substitute_positional(&template, &payloads);
        assert_eq!(out.scheme, "s");
        assert_eq!(out.host, "h");
        assert_eq!(out.method, "m");
        assert_eq!(out.origin_form, "/p");
        assert_eq!(out.headers[0].name, "hn");
        assert_eq!(out.headers[0].value, b"hv");
        assert_eq!(out.body, b"b");
    }

    #[test]
    fn attempt_payloads_follow_mode_semantics() {
        let sets = vec![
            vec!["a".to_owned(), "b".to_owned()],
            vec!["1".to_owned(), "2".to_owned()],
        ];
        assert_eq!(attempt_payloads(IntruderMode::Sniper, &sets, 1), ["b"]);
        assert_eq!(
            attempt_payloads(IntruderMode::BatteringRam, &sets, 0),
            ["a"]
        );
        assert_eq!(
            attempt_payloads(IntruderMode::Pitchfork, &sets, 1),
            ["b", "2"]
        );
        assert_eq!(
            attempt_payloads(IntruderMode::ClusterBomb, &sets, 0),
            ["a", "1"]
        );
        assert_eq!(
            attempt_payloads(IntruderMode::ClusterBomb, &sets, 3),
            ["b", "2"]
        );
    }
}
