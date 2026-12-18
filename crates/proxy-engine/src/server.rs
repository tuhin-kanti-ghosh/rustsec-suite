use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustsec_common::{
    CapturedExchange, InterceptConfig, ProjectId, ProxyMetrics, ProxyState, ScopePolicy,
};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_storage::{ProjectStore, StorageError};
use rustsec_tls::InterceptionAuthority;
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
};

use crate::{ProxyError, forward, intercept::InterceptControl};

#[derive(Debug, Clone)]
pub struct ProxySettings {
    pub listen: SocketAddr,
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub capture_limit: u64,
    pub capture_slots: usize,
    pub writer_queue: usize,
    pub intercept: InterceptConfig,
}

#[derive(Debug, Default)]
pub struct ProxyCounters {
    active_connections: AtomicU64,
    accepted_connections: AtomicU64,
    completed_exchanges: AtomicU64,
    blocked_requests: AtomicU64,
    rejected_malformed: AtomicU64,
    storage_errors: AtomicU64,
    errors: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl ProxyCounters {
    #[must_use]
    pub fn snapshot(&self) -> ProxyMetrics {
        let load = |value: &AtomicU64| value.load(Ordering::Relaxed);
        ProxyMetrics {
            active_connections: load(&self.active_connections),
            accepted_connections: load(&self.accepted_connections),
            completed_exchanges: load(&self.completed_exchanges),
            blocked_requests: load(&self.blocked_requests),
            rejected_malformed: load(&self.rejected_malformed),
            storage_errors: load(&self.storage_errors),
            errors: load(&self.errors),
            bytes_up: load(&self.bytes_up),
            bytes_down: load(&self.bytes_down),
        }
    }

    pub(crate) fn active_inc(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn active_dec(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
    pub(crate) fn accepted_inc(&self) {
        self.accepted_connections.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn completed_inc(&self) {
        self.completed_exchanges.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn blocked_inc(&self) {
        self.blocked_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn rejected_inc(&self) {
        self.rejected_malformed.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn storage_error_inc(&self) {
        self.storage_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn error_inc(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn add_bytes_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }
    pub(crate) fn add_bytes_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }
}

pub(crate) struct QueuedExchange {
    pub(crate) exchange: CapturedExchange,
    // Held only for its Drop: releases the capture slot after insert commits or fails.
    #[allow(dead_code)]
    pub(crate) permit: Option<OwnedSemaphorePermit>,
}

pub struct ProxyHandle {
    state: Arc<Mutex<ProxyState>>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    fallback_addr: SocketAddr,
    counters: Arc<ProxyCounters>,
    intercept: Arc<InterceptControl>,
    stop_tx: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for ProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyHandle")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl ProxyHandle {
    pub fn start(
        settings: ProxySettings,
        project_id: ProjectId,
        project_db: PathBuf,
        policy: Arc<std::sync::RwLock<ScopePolicy>>,
        tls: Arc<std::sync::RwLock<Option<Arc<InterceptionAuthority>>>>,
        events: &EventBus,
    ) -> Result<Self, ProxyError> {
        let fallback_addr = settings.listen;
        let state = Arc::new(Mutex::new(ProxyState::Stopped));
        let bound_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let counters = Arc::new(ProxyCounters::default());
        let intercept =
            InterceptControl::new(settings.intercept.clone(), events.clone(), project_id);
        let thread_intercept = Arc::clone(&intercept);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();

        let thread_state = Arc::clone(&state);
        let thread_counters = Arc::clone(&counters);
        let thread_events = events.clone();
        let run_state = Arc::clone(&state);
        let run_events = events.clone();
        let thread = std::thread::Builder::new()
            .name("rustsec-proxy".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let message = error.to_string();
                        let _ = ready_tx.send(Err(ProxyError::Runtime(message)));
                        return;
                    }
                };
                let result = runtime.block_on(run(
                    settings,
                    project_id,
                    project_db,
                    policy,
                    tls,
                    thread_events.clone(),
                    thread_counters,
                    run_state,
                    run_events,
                    thread_intercept,
                    ready_tx,
                    stop_rx,
                ));
                if let Err(error) = result {
                    let failed = ProxyState::Failed {
                        message: error.to_string(),
                    };
                    if let Ok(mut guard) = thread_state.lock() {
                        *guard = failed.clone();
                    }
                    thread_events.emit(AppEvent::ProxyStateChanged {
                        project_id,
                        state: failed,
                    });
                }
            })
            .map_err(|error| ProxyError::Runtime(error.to_string()))?;

        let handle = Self {
            state: Arc::clone(&state),
            bound_addr: Arc::clone(&bound_addr),
            fallback_addr,
            counters: Arc::clone(&counters),
            intercept,
            stop_tx: Mutex::new(Some(stop_tx)),
            thread: Mutex::new(Some(thread)),
        };

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(addr)) => {
                if let Ok(mut guard) = bound_addr.lock() {
                    *guard = Some(addr);
                }
                let running = ProxyState::Running { addr };
                if let Ok(mut guard) = state.lock() {
                    *guard = running.clone();
                }
                events.emit(AppEvent::ProxyStateChanged {
                    project_id,
                    state: running,
                });
                Ok(handle)
            }
            Ok(Err(error)) => {
                handle.shutdown();
                Err(error)
            }
            Err(_) => {
                handle.shutdown();
                Err(ProxyError::Runtime(
                    "proxy thread did not become ready".into(),
                ))
            }
        }
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.bound_addr
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .unwrap_or(self.fallback_addr)
    }

    #[must_use]
    pub fn state(&self) -> ProxyState {
        self.state.lock().map_or_else(
            |poisoned| poisoned.into_inner().clone(),
            |guard| guard.clone(),
        )
    }

    #[must_use]
    pub fn counters(&self) -> Arc<ProxyCounters> {
        Arc::clone(&self.counters)
    }

    /// Shared queue used by the core to list and resolve paused messages.
    #[must_use]
    pub fn intercept(&self) -> Arc<InterceptControl> {
        Arc::clone(&self.intercept)
    }

    pub fn stop(self) {
        self.shutdown();
    }

    fn shutdown(&self) {
        if let Ok(mut guard) = self.stop_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(thread) = guard.take()
        {
            let _ = thread.join();
        }
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn writer_loop<F, Fut>(
    mut rx: mpsc::Receiver<QueuedExchange>,
    mut insert: F,
    events: EventBus,
    counters: Arc<ProxyCounters>,
    project_id: ProjectId,
) where
    F: FnMut(CapturedExchange) -> Fut,
    Fut: std::future::Future<Output = Result<(), StorageError>>,
{
    while let Some(message) = rx.recv().await {
        let summary = message.exchange.summary();
        match insert(message.exchange).await {
            Ok(()) => {
                events.emit(AppEvent::ExchangeCaptured {
                    project_id,
                    summary,
                });
            }
            Err(error) => {
                counters.storage_error_inc();
                tracing::warn!(storage_error = %error, "proxy failed to store exchange");
                events.emit(AppEvent::ProxyWarning {
                    project_id,
                    message: format!("failed to store exchange: {error}"),
                });
            }
        }
        // The capture permit drops here, after the insert committed or failed.
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run(
    settings: ProxySettings,
    project_id: ProjectId,
    project_db: PathBuf,
    policy: Arc<std::sync::RwLock<ScopePolicy>>,
    tls: Arc<std::sync::RwLock<Option<Arc<InterceptionAuthority>>>>,
    events: EventBus,
    counters: Arc<ProxyCounters>,
    state: Arc<Mutex<ProxyState>>,
    run_events: EventBus,
    intercept: Arc<InterceptControl>,
    ready_tx: std::sync::mpsc::SyncSender<Result<SocketAddr, ProxyError>>,
    mut stop_rx: oneshot::Receiver<()>,
) -> Result<(), ProxyError> {
    let store = match ProjectStore::open(&project_db).await {
        Ok(store) => store,
        Err(error) => {
            let _ = ready_tx.send(Err(ProxyError::Storage(error)));
            return Ok(());
        }
    };
    let listener = match TcpListener::bind(settings.listen).await {
        Ok(listener) => listener,
        Err(source) => {
            let _ = ready_tx.send(Err(ProxyError::Bind {
                addr: settings.listen,
                source,
            }));
            return Ok(());
        }
    };
    let addr = listener
        .local_addr()
        .map_err(|error| ProxyError::Runtime(error.to_string()))?;
    if ready_tx.send(Ok(addr)).is_err() {
        return Ok(());
    }

    let settings = Arc::new(settings);
    let conn_sem = Arc::new(Semaphore::new(settings.max_connections.max(1)));
    let capture_sem = Arc::new(Semaphore::new(settings.capture_slots.max(1)));
    let upstream_pool = Arc::new(crate::pool::UpstreamPool::new());
    let (writer_tx, writer_rx) = mpsc::channel::<QueuedExchange>(settings.writer_queue.max(1));
    let (cancel_tx, cancel_rx) = watch::channel(false);

    let writer_store = store.clone();
    let insert_store = store.clone();
    let writer_events = events.clone();
    let writer_counters = Arc::clone(&counters);
    let writer_task = tokio::spawn(async move {
        let insert = move |exchange: CapturedExchange| {
            let store = insert_store.clone();
            async move { store.insert_exchange(&exchange).await }
        };
        writer_loop(
            writer_rx,
            insert,
            writer_events,
            writer_counters,
            project_id,
        )
        .await;
        writer_store.close().await;
    });

    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut stop_pin = Box::pin(&mut stop_rx);
    'accept: loop {
        let permit = tokio::select! {
            biased;
            _ = &mut stop_pin => break 'accept,
            acquired = conn_sem.clone().acquire_owned() => match acquired {
                Ok(permit) => permit,
                Err(_) => break 'accept,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = &mut stop_pin => {
                drop(permit);
                break 'accept;
            }
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, _)) => {
                counters.accepted_inc();
                counters.active_inc();
                let shared = forward::Shared {
                    settings: Arc::clone(&settings),
                    policy: Arc::clone(&policy),
                    counters: Arc::clone(&counters),
                    writer: writer_tx.clone(),
                    capture_sem: Arc::clone(&capture_sem),
                    tls: Arc::clone(&tls),
                    store: store.clone(),
                    events: events.clone(),
                    intercept: Arc::clone(&intercept),
                    upstream_pool: Arc::clone(&upstream_pool),
                    project_id,
                };
                let task_counters = Arc::clone(&counters);
                let task_cancel = cancel_rx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    forward::handle_connection(stream, shared, task_cancel).await;
                    task_counters.active_dec();
                });
            }
            Err(error) => {
                counters.error_inc();
                tracing::warn!(%error, "proxy accept failed");
            }
        }
    }

    // Listener drops with `listener` at end of scope; cancel in-flight work now.
    let _ = cancel_tx.send(true);
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .is_err()
    {
        let remaining = tasks.len();
        counters.error_inc();
        tracing::warn!(
            remaining,
            "aborting straggler proxy connections on shutdown"
        );
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    drop(writer_tx);
    if tokio::time::timeout(Duration::from_secs(2), writer_task)
        .await
        .is_err()
    {
        tracing::warn!("proxy writer did not drain in time");
    }
    if let Ok(mut guard) = state.lock() {
        *guard = ProxyState::Stopped;
    }
    run_events.emit(AppEvent::ProxyStateChanged {
        project_id,
        state: ProxyState::Stopped,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsec_common::{
        BodyRef, CapturedRequest, ExchangeTiming, HeaderField, HttpVersion, RequestId, ScopeStatus,
        TrafficSource,
    };

    fn exchange_fixture() -> CapturedExchange {
        let empty = || BodyRef {
            captured: Vec::new(),
            observed_len: 0,
            truncated: false,
            sha256: [0; 32],
        };
        CapturedExchange {
            id: RequestId::generate(),
            started_at: chrono::Utc::now(),
            source: TrafficSource::Proxy,
            scope: ScopeStatus::InScope,
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            request: CapturedRequest {
                raw_head: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                method: "GET".into(),
                target: "/".into(),
                version: HttpVersion::Http11,
                headers: vec![HeaderField {
                    name: "Host".into(),
                    value: b"example.com".to_vec(),
                }],
                body: empty(),
            },
            response: None,
            timing: ExchangeTiming {
                duration: Duration::from_millis(1),
                connect: None,
                ttfb: None,
            },
            bytes_sent: 0,
            bytes_received: 0,
            error: None,
        }
    }

    #[tokio::test]
    async fn writer_releases_permit_after_storage_failure() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let (tx, rx) = mpsc::channel(4);
        let events = EventBus::new(16);
        let counters = Arc::new(ProxyCounters::default());
        let attempts = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let insert_attempts = Arc::clone(&attempts);
        let project_id = ProjectId::generate();
        let writer = tokio::spawn(writer_loop(
            rx,
            move |_exchange: CapturedExchange| {
                let attempts = Arc::clone(&insert_attempts);
                async move {
                    if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                        Err(StorageError::CorruptData {
                            context: "test",
                            detail: "forced failure".into(),
                        })
                    } else {
                        Ok(())
                    }
                }
            },
            events,
            Arc::clone(&counters),
            project_id,
        ));

        tx.send(QueuedExchange {
            exchange: exchange_fixture(),
            permit: Some(permit),
        })
        .await
        .unwrap();

        // The permit must come back even though the insert failed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while semaphore.available_permits() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(semaphore.available_permits(), 1);
        assert_eq!(counters.snapshot().storage_errors, 1);

        let permit = semaphore.clone().acquire_owned().await.unwrap();
        tx.send(QueuedExchange {
            exchange: exchange_fixture(),
            permit: Some(permit),
        })
        .await
        .unwrap();
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }
}
