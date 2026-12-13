use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use chrono::Utc;
use rustsec_common::{
    CapturedExchange, DirectRequest, Finding, FindingId, FindingStatus, HeaderField, ProjectId,
    ScanMode, ScanRun, ScanRunId, ScanRunStatus, ScopePolicy, Severity, TrafficSource,
};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_storage::ProjectStore;
use tokio::sync::watch;

use crate::{
    ProxyError,
    client::{DirectSettings, send_direct},
};

/// Everything the active scanner needs: GET templates captured by core plus
/// the probe token derived from the run id.
#[derive(Debug, Clone)]
pub struct ScannerSpec {
    pub templates: Vec<DirectRequest>,
    pub token: String,
    pub policy: ScopePolicy,
    pub settings: DirectSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Reflected,
    Cors,
    Trace,
}

fn probe_request(template: &DirectRequest, probe: Probe, token: &str) -> DirectRequest {
    let mut request = template.clone();
    match probe {
        Probe::Reflected => {
            let separator = if request.origin_form.contains('?') {
                "&"
            } else {
                "?"
            };
            request.origin_form = format!("{}{separator}rsecprobe={token}", request.origin_form);
        }
        Probe::Cors => {
            request
                .headers
                .retain(|header| !header.name.eq_ignore_ascii_case("origin"));
            request.headers.push(HeaderField {
                name: "Origin".into(),
                value: b"https://probe.invalid".to_vec(),
            });
        }
        Probe::Trace => {
            request.method = "TRACE".into();
            request.body = Vec::new();
            request
                .headers
                .retain(|header| !header.name.eq_ignore_ascii_case("x-rsec-probe"));
            request.headers.push(HeaderField {
                name: "X-Rsec-Probe".into(),
                value: token.as_bytes().to_vec(),
            });
        }
    }
    request
}

fn contains_token(bytes: &[u8], token: &str) -> bool {
    bytes
        .windows(token.len())
        .any(|window| window == token.as_bytes())
}

fn evaluate(
    probe: Probe,
    exchange: &CapturedExchange,
    token: &str,
) -> Option<(&'static str, &'static str, Severity, String)> {
    let response = exchange.response.as_ref()?;
    match probe {
        Probe::Reflected => {
            if contains_token(&response.body.captured, token) {
                Some((
                    "reflected-probe",
                    "Probe token reflected in response",
                    Severity::Medium,
                    format!("Query probe token {token} reflected in the response body."),
                ))
            } else {
                None
            }
        }
        Probe::Cors => {
            let acao = response
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("access-control-allow-origin"))
                .map(|h| String::from_utf8_lossy(&h.value).trim().to_owned());
            let credentials_allowed = response
                .headers
                .iter()
                .find(|h| {
                    h.name
                        .eq_ignore_ascii_case("access-control-allow-credentials")
                })
                .is_some_and(|h| {
                    String::from_utf8_lossy(&h.value)
                        .trim()
                        .eq_ignore_ascii_case("true")
                });
            match acao.as_deref() {
                Some("https://probe.invalid") => Some((
                    "cors-reflection",
                    "CORS origin reflection",
                    Severity::Medium,
                    "Origin https://probe.invalid was reflected in Access-Control-Allow-Origin."
                        .into(),
                )),
                Some("*") if credentials_allowed => Some((
                    "cors-reflection",
                    "Wildcard CORS with credentials",
                    Severity::Medium,
                    "Access-Control-Allow-Origin is * while credentials are allowed.".into(),
                )),
                _ => None,
            }
        }
        Probe::Trace => {
            let reflected = contains_token(&response.body.captured, token)
                || response
                    .headers
                    .iter()
                    .any(|h| contains_token(&h.value, token));
            if response.status == Some(200) && reflected {
                Some((
                    "trace-enabled",
                    "TRACE method reflects probe",
                    Severity::Low,
                    "TRACE returned 200 reflecting the probe token/header.".into(),
                ))
            } else {
                None
            }
        }
    }
}

/// Handle to a running active scan on its own thread. Dropping (or
/// `cancel`) stops between probes and finalizes the run as cancelled.
pub struct ScannerHandle {
    status: Arc<Mutex<ScanRunStatus>>,
    cancel_tx: watch::Sender<bool>,
    thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for ScannerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannerHandle")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl ScannerHandle {
    pub fn start(
        spec: ScannerSpec,
        project_id: ProjectId,
        project_db: PathBuf,
        run_id: ScanRunId,
        events: &EventBus,
    ) -> Result<Self, ProxyError> {
        let total = u32::try_from(spec.templates.len()).unwrap_or(u32::MAX);
        let status = Arc::new(Mutex::new(ScanRunStatus {
            run_id,
            checked: 0,
            total,
            running: true,
        }));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let thread_status = Arc::clone(&status);
        let thread_events = events.clone();
        let thread = std::thread::Builder::new()
            .name("rustsec-scanner".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        tracing::warn!(%error, "scanner runtime failed to start");
                        if let Ok(mut guard) = thread_status.lock() {
                            guard.running = false;
                        }
                        thread_events.emit(AppEvent::ScanFinished {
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
        Ok(Self {
            status,
            cancel_tx,
            thread: std::sync::Mutex::new(Some(thread)),
        })
    }

    #[must_use]
    pub fn status(&self) -> ScanRunStatus {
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

impl Drop for ScannerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_lines)]
async fn run_engine(
    spec: ScannerSpec,
    project_id: ProjectId,
    project_db: PathBuf,
    events: EventBus,
    run_id: ScanRunId,
    status: Arc<Mutex<ScanRunStatus>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let finish = |events: &EventBus, error: Option<String>| {
        if let Ok(mut guard) = status.lock() {
            guard.running = false;
        }
        events.emit(AppEvent::ScanFinished {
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
    let (first_scheme, first_host, first_port) = spec.templates.first().map_or_else(
        || (String::new(), String::new(), 0),
        |template| {
            (
                template.scheme.clone(),
                template.host.clone(),
                template.port,
            )
        },
    );
    let run_row = ScanRun {
        id: run_id,
        started_at: Utc::now(),
        mode: ScanMode::Active,
    };
    let _ = (first_scheme, first_host, first_port);
    if let Err(error) = store.insert_scan_run(&run_row).await {
        finish(&events, Some(format!("failed to record scan run: {error}")));
        store.close().await;
        return;
    }

    let total = u32::try_from(spec.templates.len()).unwrap_or(u32::MAX);
    let mut checked = 0u32;
    let mut created = 0u32;
    let mut cancelled = false;

    'templates: for template in &spec.templates {
        for probe in [Probe::Reflected, Probe::Cors, Probe::Trace] {
            if *cancel_rx.borrow() {
                cancelled = true;
                break 'templates;
            }
            let request = probe_request(template, probe, &spec.token);
            let send_fut = send_direct(&request, &spec.policy, &spec.settings);
            tokio::pin!(send_fut);
            let outcome = tokio::select! {
                biased;
                () = async {
                    loop {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        if cancel_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => {
                    cancelled = true;
                    break 'templates;
                }
                result = &mut send_fut => result,
            };
            let Ok(mut exchange) = outcome else {
                continue;
            };
            exchange.source = TrafficSource::Scanner;
            if let Err(_e) = store.insert_exchange(&exchange).await {
                continue;
            }
            if let Some((check_id, title, severity, evidence)) =
                evaluate(probe, &exchange, &spec.token)
            {
                let finding = Finding {
                    id: FindingId::generate(),
                    check_id: check_id.to_owned(),
                    title: title.to_owned(),
                    severity,
                    status: FindingStatus::Open,
                    scheme: exchange.scheme.clone(),
                    host: exchange.host.clone(),
                    port: exchange.port,
                    path: template
                        .origin_form
                        .split('?')
                        .next()
                        .unwrap_or(&template.origin_form)
                        .to_owned(),
                    exchange_id: Some(exchange.id),
                    evidence,
                    created_at: Utc::now(),
                };
                if let Ok(true) = store.insert_finding(&finding).await {
                    created += 1;
                }
            }
        }
        checked += 1;
        if let Ok(mut guard) = status.lock() {
            guard.checked = checked;
        }
        events.emit(AppEvent::ScanProgress {
            project_id,
            run_id,
            checked,
            total,
        });
    }

    let final_status = if cancelled { "cancelled" } else { "complete" };
    if let Err(error) = store
        .finish_scan_run(run_id, final_status, checked, created, None)
        .await
    {
        tracing::warn!(%error, "failed to finalize scan run");
    }
    finish(&events, None);
    store.close().await;
}
