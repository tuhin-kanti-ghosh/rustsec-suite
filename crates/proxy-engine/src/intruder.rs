use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use chrono::Utc;
use rustsec_common::{
    DirectRequest, IntruderResultSummary, IntruderRun, IntruderRunId, ProjectId, ScopePolicy,
    TrafficSource,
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

/// Placeholder substituted with each payload before sending.
pub const MARKER: &str = "{{payload}}";
/// Maximum payloads in one run.
pub const MAX_PAYLOADS: usize = 5000;
const MAX_IN_FLIGHT: usize = 10;

#[derive(Debug, Clone)]
pub struct IntruderSpec {
    pub template: DirectRequest,
    pub payloads: Vec<String>,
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
    template.scheme.contains(MARKER)
        || template.host.contains(MARKER)
        || template.method.contains(MARKER)
        || template.origin_form.contains(MARKER)
        || template
            .headers
            .iter()
            .any(|header| header.name.contains(MARKER) || contains_marker(&header.value))
        || contains_marker(&template.body)
}

fn contains_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(MARKER.len())
        .any(|window| window == MARKER.as_bytes())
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
            .map(|header| rustsec_common::HeaderField {
                name: replace(&header.name),
                value: replace_bytes(&header.value, MARKER.as_bytes(), payload.as_bytes()),
            })
            .collect(),
        body: replace_bytes(&template.body, MARKER.as_bytes(), payload.as_bytes()),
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
        if spec.payloads.is_empty() {
            return Err(ProxyError::Runtime("payload list is empty".into()));
        }
        if spec.payloads.len() > MAX_PAYLOADS {
            return Err(ProxyError::Runtime(format!(
                "payload list exceeds the maximum of {MAX_PAYLOADS}"
            )));
        }
        if !template_has_marker(&spec.template) {
            return Err(ProxyError::Runtime(format!(
                "template contains no {MARKER} marker"
            )));
        }
        let run_id = IntruderRunId::generate();
        let total = u32::try_from(spec.payloads.len()).unwrap_or(u32::MAX);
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
    let total = u32::try_from(spec.payloads.len()).unwrap_or(u32::MAX);
    let run_row = IntruderRun {
        id: run_id,
        started_at: Utc::now(),
        total,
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

    'spawn: for payload in &spec.payloads {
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
        let policy = spec.policy.clone();
        let settings = spec.settings.clone();
        let payload = payload.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let substituted = substitute(&template, &payload);
            let result = match send_direct(&substituted, &policy, &settings).await {
                Ok(mut exchange) => {
                    exchange.source = TrafficSource::Intruder;
                    let response_length = exchange
                        .response
                        .as_ref()
                        .map_or(0, |response| response.body.observed_len);
                    let summary = IntruderResultSummary {
                        exchange_id: Some(exchange.id),
                        payload: payload.clone(),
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
                            payload: payload.clone(),
                            status: summary.status,
                            response_length: summary.response_length,
                            duration_ms: summary.duration_ms,
                            error: Some(format!("storage failed: {error}")),
                        },
                    }
                }
                Err(message) => IntruderResultSummary {
                    exchange_id: None,
                    payload: payload.clone(),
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
