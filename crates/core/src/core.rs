use std::{
    fs,
    net::SocketAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use chrono::Utc;
use rustsec_common::{
    AuthProfile, AuthProfileId, BodyRef, CaInfo, CapturedExchange, DirectRequest, ExchangeDetail,
    ExchangeSummary, Finding, FindingId, FindingStatus, HeaderField, HistoryFilter,
    InterceptAction, IntruderAttack, IntruderAttackId, IntruderMode, MAX_AUTH_PROFILES,
    MAX_INTRUDER_ATTACKS, MAX_REPORT_TEMPLATES, MAX_SAVED_REQUESTS, NewProject, Note, NoteId,
    NoteParent, PendingIntercept, PluginHook, PluginId, PluginInfo, ProjectId, ProjectSummary,
    ProxyMetrics, ProxyState, ReportTemplate, ReportTemplateId, RequestId, SavedRequest,
    SavedRequestId, ScanMode, ScanRun, ScanRunId, ScanRunStatus, ScopeKind, ScopePolicy, ScopeRule,
    ScopeSpec, Severity, SiteMapNode, apply_auth_headers, create_private_dir, ensure_private_dir,
    normalize_auth_profile_name, normalize_description, normalize_project_name,
    normalize_report_template_name, normalize_saved_item_name, slugify,
    validate_auth_profile_headers, validate_intruder_attack, validate_report_template_body,
    validate_saved_request,
};
use rustsec_configuration::{AppConfig, AppPaths};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_proxy::{
    IntruderHandle, IntruderRunStatus, IntruderSpec, ProxyHandle, ProxySettings, ScannerHandle,
    ScannerSpec, validate_intruder_request,
};
use rustsec_storage::{GlobalStore, ProjectMetadata, ProjectStore};
use rustsec_tls::InterceptionAuthority;

use crate::CoreError;

pub const PROJECT_DB_FILE: &str = "project.db";

/// Maximum body bytes returned to the UI in an exchange preview.
pub const BODY_PREVIEW_LIMIT: usize = 256 * 1024;
const HISTORY_PAGE_SIZE: u32 = 50;

#[derive(Debug)]
struct ActiveProject {
    id: ProjectId,
    summary: ProjectSummary,
    store: ProjectStore,
}

#[derive(Debug)]
struct RunningProxy {
    project_id: ProjectId,
    handle: ProxyHandle,
    policy: Arc<RwLock<ScopePolicy>>,
    tls: Arc<RwLock<Option<Arc<InterceptionAuthority>>>>,
}

/// Owns the project registry and the in-memory configuration. All methods are
/// safe to call from a worker thread; none of them touch the UI.
#[derive(Debug)]
pub struct SuiteCore {
    paths: AppPaths,
    config: RwLock<AppConfig>,
    global: GlobalStore,
    events: EventBus,
    active: RwLock<Option<ActiveProject>>,
    proxy: RwLock<Option<RunningProxy>>,
    intruder: RwLock<Option<IntruderHandle>>,
    scan: RwLock<Option<ScannerHandle>>,
}

impl SuiteCore {
    pub async fn initialize(
        paths: AppPaths,
        config: AppConfig,
        events: EventBus,
    ) -> Result<Self, CoreError> {
        config.validate()?;
        paths.ensure()?;
        let global = GlobalStore::open(&paths.global_db()).await?;
        Ok(Self {
            paths,
            config: RwLock::new(config),
            global,
            events,
            active: RwLock::new(None),
            proxy: RwLock::new(None),
            intruder: RwLock::new(None),
            scan: RwLock::new(None),
        })
    }

    #[must_use]
    pub fn config(&self) -> AppConfig {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn config_path(&self) -> std::path::PathBuf {
        self.paths.config_file()
    }

    pub fn save_config(&self, config: AppConfig) -> Result<(), CoreError> {
        config.validate()?;
        rustsec_configuration::save(&self.paths.config_file(), &config)?;
        let intercept = config.proxy.intercept.clone();
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = config;
        // Apply interception settings to the running proxy without a restart.
        if let Some(running) = self
            .proxy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            running.handle.intercept().set_config(intercept);
        }
        self.events.emit(AppEvent::ConfigurationSaved);
        Ok(())
    }

    pub async fn list_projects(&self) -> Result<Vec<ProjectSummary>, CoreError> {
        let limit = self.config().ui.projects_list_limit;
        Ok(self.global.list_recent(limit).await?)
    }

    pub async fn create_project(&self, new: NewProject) -> Result<ProjectSummary, CoreError> {
        let name = normalize_project_name(&new.name)?;
        let description = normalize_description(&new.description)?;
        ensure_private_dir(&self.paths.projects_dir())?;

        let id = ProjectId::generate();
        let directory =
            self.paths
                .projects_dir()
                .join(format!("{}-{}", slugify(&name), id.short()));
        create_private_dir(&directory)?;
        let path = directory.join(PROJECT_DB_FILE);

        let now = Utc::now();
        let metadata = ProjectMetadata {
            id,
            name: name.clone(),
            description: description.clone(),
            created_at: now,
            updated_at: now,
            allow_private_targets: false,
        };
        let store = match ProjectStore::create(&path, &metadata).await {
            Ok(store) => store,
            Err(error) => {
                let _ = fs::remove_dir_all(&directory);
                return Err(error.into());
            }
        };
        store.close().await;

        let summary = ProjectSummary {
            id,
            name,
            description,
            path,
            created_at: now,
            last_opened_at: None,
        };
        if let Err(error) = self.global.upsert(&summary).await {
            let _ = fs::remove_dir_all(&directory);
            return Err(error.into());
        }

        self.events.emit(AppEvent::ProjectCreated {
            project_id: id,
            name: summary.name.clone(),
        });
        Ok(summary)
    }

    pub async fn open_project(&self, id: ProjectId) -> Result<ProjectSummary, CoreError> {
        // Switching projects stops the old proxy and closes its store first.
        self.stop_proxy();
        self.stop_intruder();
        self.stop_scan();
        self.close_active_store().await;

        let summary = self
            .global
            .find(id)
            .await?
            .ok_or(CoreError::ProjectNotFound(id))?;
        let (store, metadata) = self.open_verified(id, &summary).await?;
        let retention_days = i64::from(self.config().storage.retention_days);
        let cutoff = Utc::now() - chrono::Duration::days(retention_days);
        if let Err(error) = store.purge_history_before(cutoff).await {
            store.close().await;
            return Err(error.into());
        }

        let now = Utc::now();
        if !self.global.touch(id, now).await? {
            store.close().await;
            return Err(CoreError::ProjectNotFound(id));
        }

        let opened = ProjectSummary {
            name: metadata.name,
            description: metadata.description,
            last_opened_at: Some(now),
            ..summary.clone()
        };
        *self.active.write().unwrap_or_else(PoisonError::into_inner) = Some(ActiveProject {
            id,
            summary: opened.clone(),
            store,
        });
        self.events.emit(AppEvent::ProjectOpened {
            project_id: id,
            name: opened.name.clone(),
        });
        Ok(opened)
    }

    pub async fn rename_project(
        &self,
        id: ProjectId,
        new_name: &str,
    ) -> Result<ProjectSummary, CoreError> {
        let name = normalize_project_name(new_name)?;
        let summary = self
            .global
            .find(id)
            .await?
            .ok_or(CoreError::ProjectNotFound(id))?;
        let (store, _metadata) = self.open_verified(id, &summary).await?;

        if let Err(error) = store.rename(&name, Utc::now()).await {
            store.close().await;
            return Err(error.into());
        }
        store.close().await;

        if !self.global.rename(id, &name).await? {
            return Err(CoreError::ProjectNotFound(id));
        }

        let renamed = ProjectSummary { name, ..summary };
        self.events.emit(AppEvent::ProjectRenamed {
            project_id: id,
            name: renamed.name.clone(),
        });
        Ok(renamed)
    }

    pub async fn close_project(&self, id: ProjectId) {
        let belongs = self
            .proxy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|running| running.project_id == id);
        if belongs {
            self.stop_proxy();
        }
        let is_active = self
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|active| active.id == id);
        if is_active {
            self.stop_intruder();
            self.close_active_store().await;
        }
        self.events.emit(AppEvent::ProjectClosed { project_id: id });
    }

    async fn close_active_store(&self) {
        let previous = self
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(active) = previous {
            active.store.close().await;
        }
    }

    fn active_store(&self, project_id: ProjectId) -> Result<ProjectStore, CoreError> {
        let guard = self.active.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|active| active.id == project_id)
            .map(|active| active.store.clone())
            .ok_or(CoreError::ProjectNotOpen)
    }

    fn active_summary(&self, project_id: ProjectId) -> Result<ProjectSummary, CoreError> {
        let guard = self.active.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|active| active.id == project_id)
            .map(|active| active.summary.clone())
            .ok_or(CoreError::ProjectNotOpen)
    }

    pub fn ca_status(&self) -> Result<(Option<CaInfo>, bool, Option<String>), CoreError> {
        let enabled = self.config().security.tls_interception_enabled;
        match rustsec_tls::ca_status(self.paths.data_dir())
            .map_err(|error| ca_error("failed to read local CA status", &error))?
        {
            None => Ok((None, enabled, None)),
            Some(info) => {
                let material = rustsec_tls::load_ca(self.paths.data_dir())
                    .map_err(|error| ca_error("failed to load local CA", &error))?;
                Ok((
                    Some(info),
                    enabled,
                    Some(rustsec_tls::certificate_pem(&material)),
                ))
            }
        }
    }

    pub fn generate_ca(&self, replace: bool) -> Result<CaInfo, CoreError> {
        let material = rustsec_tls::generate_ca(self.paths.data_dir(), replace)
            .map_err(|error| ca_error("failed to generate local CA", &error))?;
        if self.config().security.tls_interception_enabled {
            let authority = InterceptionAuthority::new(&material)
                .map_err(|error| ca_error("failed to build TLS interception authority", &error))?;
            self.swap_live_tls(Some(Arc::new(authority)));
        }
        Ok(material.info().clone())
    }

    pub fn set_tls_interception(&self, enabled: bool) -> Result<(), CoreError> {
        let authority = if enabled {
            let material = rustsec_tls::load_ca(self.paths.data_dir()).map_err(|error| {
                ca_error(
                    "cannot enable TLS interception without a generated local CA",
                    &error,
                )
            })?;
            Some(Arc::new(InterceptionAuthority::new(&material).map_err(
                |error| ca_error("failed to build TLS interception authority", &error),
            )?))
        } else {
            None
        };
        let mut config = self.config();
        config.security.tls_interception_enabled = enabled;
        self.save_config(config)?;
        self.swap_live_tls(authority);
        Ok(())
    }

    fn swap_live_tls(&self, authority: Option<Arc<InterceptionAuthority>>) {
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = guard.as_ref() {
            *running.tls.write().unwrap_or_else(PoisonError::into_inner) = authority;
        }
    }

    pub async fn start_proxy(&self, project_id: ProjectId) -> Result<SocketAddr, CoreError> {
        let summary = self.active_summary(project_id)?;
        {
            let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
            if guard.is_some() {
                return Err(CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(
                    "proxy is already running".into(),
                )));
            }
        }
        let store = self.active_store(project_id)?;
        let rules = store.list_scope_rules().await?;
        let allow_private_targets = store.metadata().await?.allow_private_targets;
        let policy = Arc::new(RwLock::new(ScopePolicy {
            rules,
            allow_private_targets,
        }));
        let config = self.config();
        let tls_slot: Arc<RwLock<Option<Arc<InterceptionAuthority>>>> =
            Arc::new(RwLock::new(if config.security.tls_interception_enabled {
                let material = rustsec_tls::load_ca(self.paths.data_dir()).map_err(|error| {
                    ca_error(
                        "TLS interception is enabled but the local CA is not available",
                        &error,
                    )
                })?;
                let authority = InterceptionAuthority::new(&material).map_err(|error| {
                    ca_error("failed to build the TLS interception authority", &error)
                })?;
                Some(Arc::new(authority))
            } else {
                None
            }));
        let settings = ProxySettings {
            listen: SocketAddr::new(config.proxy.listen_host, config.proxy.listen_port),
            max_connections: config.proxy.max_connections,
            connect_timeout: Duration::from_secs(config.proxy.connection_timeout_secs),
            request_timeout: Duration::from_secs(config.proxy.request_timeout_secs),
            capture_limit: config.storage.max_body_bytes,
            capture_slots: 16,
            writer_queue: 64,
            intercept: config.proxy.intercept.clone(),
        };
        let handle_tls_slot = Arc::clone(&tls_slot);
        let handle = ProxyHandle::start(
            settings,
            project_id,
            summary.path.clone(),
            Arc::clone(&policy),
            handle_tls_slot,
            &self.events,
        )?;
        let addr = handle.addr();
        *self.proxy.write().unwrap_or_else(PoisonError::into_inner) = Some(RunningProxy {
            project_id,
            handle,
            policy,
            tls: tls_slot,
        });
        Ok(addr)
    }

    pub async fn send_repeater(
        &self,
        project_id: ProjectId,
        request: &DirectRequest,
        auth_profile_id: Option<AuthProfileId>,
    ) -> Result<CapturedExchange, CoreError> {
        let store = self.active_store(project_id)?;
        let rules = store.list_scope_rules().await?;
        let allow_private_targets = store.metadata().await?.allow_private_targets;
        let policy = ScopePolicy {
            rules,
            allow_private_targets,
        };
        let config = self.config();
        let settings = rustsec_proxy::DirectSettings {
            connect_timeout: Duration::from_secs(config.proxy.connection_timeout_secs),
            request_timeout: Duration::from_secs(config.proxy.request_timeout_secs),
            capture_limit: config.storage.max_body_bytes,
            tls_client_config: None,
        };
        let mut request = request.clone();
        self.apply_header_plugins(project_id, &mut request).await?;
        if let Some(profile_id) = auth_profile_id {
            self.apply_auth_profile(project_id, &mut request, profile_id)
                .await?;
        }
        let exchange = rustsec_proxy::send_direct(&request, &policy, &settings)
            .await
            .map_err(CoreError::InvalidRequest)?;
        store.insert_exchange(&exchange).await?;
        self.events.emit(AppEvent::ExchangeCaptured {
            project_id,
            summary: exchange.summary(),
        });
        Ok(exchange)
    }

    pub async fn start_intruder(
        &self,
        project_id: ProjectId,
        template: &DirectRequest,
        mode: IntruderMode,
        payload_sets: Vec<Vec<String>>,
        auth_profile_id: Option<AuthProfileId>,
    ) -> Result<(rustsec_common::IntruderRunId, u32), CoreError> {
        let summary = self.active_summary(project_id)?;
        {
            let guard = self.intruder.read().unwrap_or_else(PoisonError::into_inner);
            if guard.as_ref().is_some_and(|handle| handle.status().running) {
                return Err(CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(
                    "an intruder run is already in progress".into(),
                )));
            }
        }
        let store = self.active_store(project_id)?;
        let mut template = template.clone();
        if let Some(profile_id) = auth_profile_id {
            let profile = store
                .auth_profile(profile_id)
                .await?
                .ok_or_else(|| CoreError::InvalidRequest("auth profile not found".into()))?;
            apply_auth_headers(&mut template.headers, &profile.headers);
        }
        let rules = store.list_scope_rules().await?;
        let allow_private_targets = store.metadata().await?.allow_private_targets;
        let config = self.config();
        let spec = IntruderSpec {
            template,
            mode,
            payload_sets,
            policy: ScopePolicy {
                rules,
                allow_private_targets,
            },
            settings: rustsec_proxy::DirectSettings {
                connect_timeout: Duration::from_secs(config.proxy.connection_timeout_secs),
                request_timeout: Duration::from_secs(config.proxy.request_timeout_secs),
                capture_limit: config.storage.max_body_bytes,
                tls_client_config: None,
            },
        };
        let (handle, run_id) =
            IntruderHandle::start(spec, project_id, summary.path.clone(), &self.events)?;
        let total = handle.status().total;
        *self
            .intruder
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(handle);
        Ok((run_id, total))
    }

    pub fn intruder_status(&self) -> Option<IntruderRunStatus> {
        self.intruder
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(IntruderHandle::status)
    }

    pub fn cancel_intruder(&self) {
        let guard = self.intruder.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref() {
            handle.cancel();
        }
    }

    fn stop_intruder(&self) {
        let handle = self
            .intruder
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle.cancel();
            drop(handle);
        }
    }

    pub async fn list_intruder_results(
        &self,
        project_id: ProjectId,
        run_id: rustsec_common::IntruderRunId,
    ) -> Result<Vec<rustsec_common::IntruderResultSummary>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_intruder_results(run_id).await?)
    }

    pub async fn site_map(&self, project_id: ProjectId) -> Result<Vec<SiteMapNode>, CoreError> {
        let store = self.active_store(project_id)?;
        let summaries = store
            .list_exchanges(&HistoryFilter::default(), 5000, 0)
            .await?;
        let mut grouped: std::collections::BTreeMap<(String, String, u16, String), SiteMapNode> =
            std::collections::BTreeMap::new();
        for summary in summaries {
            let path = summary
                .target
                .split('?')
                .next()
                .unwrap_or(&summary.target)
                .to_owned();
            let key = (
                summary.scheme.clone(),
                summary.host.clone(),
                summary.port,
                path.clone(),
            );
            let node = grouped.entry(key).or_insert_with(|| SiteMapNode {
                scheme: summary.scheme.clone(),
                host: summary.host.clone(),
                port: summary.port,
                path: path.clone(),
                exchange_count: 0,
                last_seen: summary.started_at,
                last_status: summary.status,
            });
            node.exchange_count += 1;
            if summary.started_at > node.last_seen {
                node.last_seen = summary.started_at;
                node.last_status = summary.status;
            }
        }
        Ok(grouped.into_values().collect())
    }

    pub async fn start_passive_scan(
        &self,
        project_id: ProjectId,
    ) -> Result<(ScanRunId, u32, u32), CoreError> {
        let store = self.active_store(project_id)?;
        let run_id = ScanRunId::generate();
        let run = ScanRun {
            id: run_id,
            started_at: Utc::now(),
            mode: ScanMode::Passive,
        };
        store.insert_scan_run(&run).await?;
        let summaries = store
            .list_exchanges(&HistoryFilter::default(), 5000, 0)
            .await?;
        let mut seen: std::collections::HashSet<(String, String, u16, String)> =
            std::collections::HashSet::new();
        let mut latest_ids = Vec::new();
        for summary in &summaries {
            let path = summary
                .target
                .split('?')
                .next()
                .unwrap_or(&summary.target)
                .to_owned();
            let key = (
                summary.scheme.clone(),
                summary.host.clone(),
                summary.port,
                path,
            );
            if seen.insert(key) {
                latest_ids.push(summary.id);
                if latest_ids.len() >= 1000 {
                    break;
                }
            }
        }
        let mut checked = 0u32;
        let mut created = 0u32;
        for id in latest_ids {
            if let Some(exchange) = store.exchange(id).await? {
                checked += 1;
                for finding in rustsec_proxy::analyze_exchange(&exchange) {
                    if store.insert_finding(&finding).await? {
                        created += 1;
                    }
                }
            }
        }
        store
            .finish_scan_run(run_id, "complete", checked, created, None)
            .await?;
        Ok((run_id, created, checked))
    }

    pub async fn list_findings(
        &self,
        project_id: ProjectId,
        severity: Option<Severity>,
        status: Option<FindingStatus>,
    ) -> Result<Vec<Finding>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_findings(severity, status).await?)
    }

    pub async fn set_finding_status(
        &self,
        project_id: ProjectId,
        finding_id: FindingId,
        status: FindingStatus,
    ) -> Result<Finding, CoreError> {
        let store = self.active_store(project_id)?;
        store
            .set_finding_status(finding_id, status)
            .await?
            .ok_or_else(|| CoreError::InvalidRequest("finding not found".into()))
    }

    pub async fn start_active_scan(&self, project_id: ProjectId) -> Result<ScanRunId, CoreError> {
        let summary = self.active_summary(project_id)?;
        {
            let guard = self.scan.read().unwrap_or_else(PoisonError::into_inner);
            if guard.as_ref().is_some_and(|handle| handle.status().running) {
                return Err(CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(
                    "a scan is already in progress".into(),
                )));
            }
        }
        let store = self.active_store(project_id)?;
        let summaries = store
            .list_exchanges(&HistoryFilter::default(), 5000, 0)
            .await?;
        let mut seen: std::collections::HashSet<(String, String, u16, String)> =
            std::collections::HashSet::new();
        let mut templates = Vec::new();
        for summary in &summaries {
            if summary.method != "GET" {
                continue;
            }
            let path = summary
                .target
                .split('?')
                .next()
                .unwrap_or(&summary.target)
                .to_owned();
            let key = (
                summary.scheme.clone(),
                summary.host.clone(),
                summary.port,
                path,
            );
            if !seen.insert(key) {
                continue;
            }
            if let Some(detail) = store.exchange(summary.id).await? {
                templates.push(DirectRequest {
                    scheme: detail.scheme.clone(),
                    host: detail.host.clone(),
                    port: detail.port,
                    method: detail.request.method.clone(),
                    origin_form: detail.request.target.clone(),
                    headers: detail.request.headers.clone(),
                    body: detail.request.body.captured.clone(),
                });
                if templates.len() >= 50 {
                    break;
                }
            }
        }
        let rules = store.list_scope_rules().await?;
        let allow_private_targets = store.metadata().await?.allow_private_targets;
        let config = self.config();
        let run_id = ScanRunId::generate();
        let token: String = run_id
            .to_string()
            .replace('-', "")
            .chars()
            .take(12)
            .collect();
        let spec = ScannerSpec {
            templates,
            token,
            policy: ScopePolicy {
                rules,
                allow_private_targets,
            },
            settings: rustsec_proxy::DirectSettings {
                connect_timeout: Duration::from_secs(config.proxy.connection_timeout_secs),
                request_timeout: Duration::from_secs(config.proxy.request_timeout_secs),
                capture_limit: config.storage.max_body_bytes,
                tls_client_config: None,
            },
        };
        let handle =
            ScannerHandle::start(spec, project_id, summary.path.clone(), run_id, &self.events)?;
        *self.scan.write().unwrap_or_else(PoisonError::into_inner) = Some(handle);
        Ok(run_id)
    }

    pub fn scan_status(&self) -> Option<ScanRunStatus> {
        self.scan
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(ScannerHandle::status)
    }

    pub fn cancel_scan(&self) {
        let guard = self.scan.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref() {
            handle.cancel();
        }
    }

    fn stop_scan(&self) {
        let handle = self
            .scan
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle.cancel();
            drop(handle);
        }
    }

    pub async fn list_notes(
        &self,
        project_id: ProjectId,
        parent: NoteParent,
    ) -> Result<Vec<Note>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_notes(parent).await?)
    }

    pub async fn add_note(
        &self,
        project_id: ProjectId,
        parent: NoteParent,
        body: &str,
    ) -> Result<Note, CoreError> {
        let store = self.active_store(project_id)?;
        let body = body.trim();
        if body.is_empty() {
            return Err(CoreError::InvalidRequest("note body is empty".into()));
        }
        if body.chars().count() > 10_000 {
            return Err(CoreError::InvalidRequest(
                "note body exceeds 10000 characters".into(),
            ));
        }
        let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let note = Note {
            id: NoteId::generate(),
            parent,
            body: body.to_owned(),
            created_at: now,
            updated_at: now,
        };
        store.insert_note(&note).await?;
        Ok(note)
    }

    pub async fn delete_note(
        &self,
        project_id: ProjectId,
        note_id: NoteId,
    ) -> Result<bool, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.delete_note(note_id).await?)
    }

    pub async fn generate_report(
        &self,
        project_id: ProjectId,
        include_false_positives: bool,
        template_id: Option<ReportTemplateId>,
    ) -> Result<(std::path::PathBuf, usize), CoreError> {
        let summary = self.active_summary(project_id)?;
        let store = self.active_store(project_id)?;
        let template = match template_id {
            Some(id) => Some(
                store
                    .report_template(id)
                    .await?
                    .ok_or_else(|| CoreError::InvalidRequest("report template not found".into()))?
                    .body,
            ),
            None => None,
        };
        let scope_rules = store.list_scope_rules().await?;
        let findings = store.list_findings(None, None).await?;
        let runs = store.list_scan_runs(20).await?;
        let included = findings
            .iter()
            .filter(|f| include_false_positives || f.status != FindingStatus::FalsePositive)
            .count();
        let generated_at = Utc::now();
        let html = crate::report::render_report(
            &summary.name,
            generated_at,
            &scope_rules,
            &findings,
            &runs,
            include_false_positives,
            template.as_deref(),
        );
        let project_dir = summary
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidRequest("project path has no directory".into()))?;
        let reports_dir = project_dir.join("reports");
        rustsec_common::ensure_private_dir(&reports_dir)?;
        let filename = format!("report-{}.html", generated_at.format("%Y%m%d-%H%M%S"));
        let path = reports_dir.join(filename);
        rustsec_common::write_private_file_atomic(&path, html.as_bytes())?;
        Ok((path, included))
    }

    pub async fn list_ws_frames(
        &self,
        project_id: ProjectId,
        exchange_id: rustsec_common::RequestId,
    ) -> Result<Vec<rustsec_common::WsFrameSummary>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_ws_frames(exchange_id).await?)
    }

    pub async fn list_report_templates(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<ReportTemplate>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_report_templates().await?)
    }

    pub async fn add_report_template(
        &self,
        project_id: ProjectId,
        name: &str,
        body: String,
    ) -> Result<ReportTemplate, CoreError> {
        let name = normalize_report_template_name(name)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        validate_report_template_body(&body)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        let store = self.active_store(project_id)?;
        if store.list_report_templates().await?.len() >= MAX_REPORT_TEMPLATES {
            return Err(CoreError::InvalidRequest(format!(
                "report template limit reached (maximum {MAX_REPORT_TEMPLATES})"
            )));
        }
        let created_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let template = ReportTemplate {
            id: ReportTemplateId::generate(),
            name,
            body,
            created_at,
        };
        store
            .insert_report_template(&template)
            .await
            .map_err(|error| match error {
                rustsec_storage::StorageError::Duplicate { .. } => CoreError::InvalidRequest(
                    "a report template with that name already exists".into(),
                ),
                other => other.into(),
            })?;
        Ok(template)
    }

    pub async fn delete_report_template(
        &self,
        project_id: ProjectId,
        template_id: ReportTemplateId,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        if !store.delete_report_template(template_id).await? {
            return Err(CoreError::InvalidRequest(
                "report template not found".into(),
            ));
        }
        Ok(())
    }

    pub async fn list_plugins(&self, project_id: ProjectId) -> Result<Vec<PluginInfo>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_plugins().await?)
    }

    pub async fn import_plugin(
        &self,
        project_id: ProjectId,
        source_path: &str,
        hook: PluginHook,
    ) -> Result<PluginInfo, CoreError> {
        let summary = self.active_summary(project_id)?;
        let store = self.active_store(project_id)?;
        let source = std::path::Path::new(source_path);
        let bytes = fs::read(source)
            .map_err(|e| CoreError::InvalidRequest(format!("cannot read plugin file: {e}")))?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(CoreError::InvalidRequest(
                "plugin file exceeds the 16 MiB limit".into(),
            ));
        }
        if !bytes.starts_with(b"\0asm") {
            return Err(CoreError::InvalidRequest(
                "plugin file is not a wasm module".into(),
            ));
        }
        let filename = source
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| {
                !name.is_empty()
                    && *name != ".."
                    && !name.contains('/')
                    && !name.contains('\\')
                    && name.to_ascii_lowercase().ends_with(".wasm")
            })
            .ok_or_else(|| {
                CoreError::InvalidRequest("plugin filename must be a plain .wasm file".into())
            })?
            .to_owned();
        let name = filename
            .strip_suffix(".wasm")
            .unwrap_or(&filename)
            .to_owned();
        let project_dir = summary
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidRequest("project path has no directory".into()))?;
        let plugins_dir = project_dir.join("plugins");
        ensure_private_dir(&plugins_dir)?;
        rustsec_common::write_private_file_atomic(&plugins_dir.join(&filename), &bytes)?;
        let created_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let info = PluginInfo {
            id: PluginId::generate(),
            name,
            hook,
            filename,
            enabled: true,
            created_at,
        };
        store.insert_plugin(&info).await?;
        Ok(info)
    }

    pub async fn set_plugin_enabled(
        &self,
        project_id: ProjectId,
        plugin_id: PluginId,
        enabled: bool,
    ) -> Result<PluginInfo, CoreError> {
        let store = self.active_store(project_id)?;
        store
            .set_plugin_enabled(plugin_id, enabled)
            .await?
            .ok_or_else(|| CoreError::InvalidRequest("plugin not found".into()))
    }

    pub async fn delete_plugin(
        &self,
        project_id: ProjectId,
        plugin_id: PluginId,
    ) -> Result<PluginId, CoreError> {
        let summary = self.active_summary(project_id)?;
        let store = self.active_store(project_id)?;
        let info = store
            .delete_plugin(plugin_id)
            .await?
            .ok_or_else(|| CoreError::InvalidRequest("plugin not found".into()))?;
        if let Some(project_dir) = summary.path.parent() {
            let _ = fs::remove_file(project_dir.join("plugins").join(&info.filename));
        }
        Ok(plugin_id)
    }

    pub async fn list_auth_profiles(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<AuthProfile>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_auth_profiles().await?)
    }

    pub async fn add_auth_profile(
        &self,
        project_id: ProjectId,
        name: &str,
        headers: Vec<HeaderField>,
    ) -> Result<AuthProfile, CoreError> {
        let name = normalize_auth_profile_name(name)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        validate_auth_profile_headers(&headers)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        let store = self.active_store(project_id)?;
        if store.list_auth_profiles().await?.len() >= MAX_AUTH_PROFILES {
            return Err(CoreError::InvalidRequest(format!(
                "auth profile limit reached (maximum {MAX_AUTH_PROFILES})"
            )));
        }
        let created_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let profile = AuthProfile {
            id: AuthProfileId::generate(),
            name,
            headers,
            created_at,
        };
        store
            .insert_auth_profile(&profile)
            .await
            .map_err(|error| match error {
                rustsec_storage::StorageError::Duplicate { .. } => CoreError::InvalidRequest(
                    "an auth profile with that name already exists".into(),
                ),
                other => other.into(),
            })?;
        Ok(profile)
    }

    pub async fn delete_auth_profile(
        &self,
        project_id: ProjectId,
        profile_id: AuthProfileId,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        if !store.delete_auth_profile(profile_id).await? {
            return Err(CoreError::InvalidRequest("auth profile not found".into()));
        }
        Ok(())
    }

    pub async fn list_saved_requests(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<SavedRequest>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_saved_requests().await?)
    }

    pub async fn add_saved_request(
        &self,
        project_id: ProjectId,
        name: &str,
        request: DirectRequest,
        auth_profile_id: Option<AuthProfileId>,
    ) -> Result<SavedRequest, CoreError> {
        let name = normalize_saved_item_name(name)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        validate_saved_request(&request)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        let store = self.active_store(project_id)?;
        ensure_saved_auth_profile_exists(&store, auth_profile_id).await?;
        if store.list_saved_requests().await?.len() >= MAX_SAVED_REQUESTS {
            return Err(CoreError::InvalidRequest(format!(
                "saved request limit reached (maximum {MAX_SAVED_REQUESTS})"
            )));
        }
        let created_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let saved = SavedRequest {
            id: SavedRequestId::generate(),
            name,
            request,
            auth_profile_id,
            created_at,
        };
        store
            .insert_saved_request(&saved)
            .await
            .map_err(|error| match error {
                rustsec_storage::StorageError::Duplicate { .. } => CoreError::InvalidRequest(
                    "a saved request with that name already exists".into(),
                ),
                other => other.into(),
            })?;
        Ok(saved)
    }

    pub async fn delete_saved_request(
        &self,
        project_id: ProjectId,
        saved_request_id: SavedRequestId,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        if !store.delete_saved_request(saved_request_id).await? {
            return Err(CoreError::InvalidRequest("saved request not found".into()));
        }
        Ok(())
    }

    pub async fn list_intruder_attacks(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<IntruderAttack>, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.list_intruder_attacks().await?)
    }

    pub async fn add_intruder_attack(
        &self,
        project_id: ProjectId,
        name: &str,
        template: DirectRequest,
        mode: IntruderMode,
        payload_sets: Vec<Vec<String>>,
        auth_profile_id: Option<AuthProfileId>,
    ) -> Result<IntruderAttack, CoreError> {
        let name = normalize_saved_item_name(name)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        validate_intruder_attack(&template, &payload_sets)
            .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        validate_intruder_request(mode, &template, &payload_sets)
            .map_err(CoreError::InvalidRequest)?;
        let store = self.active_store(project_id)?;
        ensure_saved_auth_profile_exists(&store, auth_profile_id).await?;
        if store.list_intruder_attacks().await?.len() >= MAX_INTRUDER_ATTACKS {
            return Err(CoreError::InvalidRequest(format!(
                "intruder attack limit reached (maximum {MAX_INTRUDER_ATTACKS})"
            )));
        }
        let created_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now);
        let attack = IntruderAttack {
            id: IntruderAttackId::generate(),
            name,
            template,
            mode,
            payload_sets,
            auth_profile_id,
            created_at,
        };
        store
            .insert_intruder_attack(&attack)
            .await
            .map_err(|error| match error {
                rustsec_storage::StorageError::Duplicate { .. } => CoreError::InvalidRequest(
                    "an intruder attack with that name already exists".into(),
                ),
                other => other.into(),
            })?;
        Ok(attack)
    }

    pub async fn delete_intruder_attack(
        &self,
        project_id: ProjectId,
        attack_id: IntruderAttackId,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        if !store.delete_intruder_attack(attack_id).await? {
            return Err(CoreError::InvalidRequest(
                "intruder attack not found".into(),
            ));
        }
        Ok(())
    }

    async fn apply_auth_profile(
        &self,
        project_id: ProjectId,
        request: &mut DirectRequest,
        profile_id: AuthProfileId,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        let profile = store
            .auth_profile(profile_id)
            .await?
            .ok_or_else(|| CoreError::InvalidRequest("auth profile not found".into()))?;
        apply_auth_headers(&mut request.headers, &profile.headers);
        Ok(())
    }

    async fn apply_header_plugins(
        &self,
        project_id: ProjectId,
        request: &mut DirectRequest,
    ) -> Result<(), CoreError> {
        let summary = self.active_summary(project_id)?;
        let store = self.active_store(project_id)?;
        let plugins = store.list_plugins().await?;
        let project_dir = summary
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidRequest("project path has no directory".into()))?;
        for plugin in plugins
            .iter()
            .filter(|p| p.enabled && p.hook == PluginHook::TransformRequestHeaders)
        {
            let wasm_path = project_dir.join("plugins").join(&plugin.filename);
            let wasm = fs::read(&wasm_path).map_err(|e| {
                CoreError::InvalidRequest(format!("plugin {} file is missing: {e}", plugin.name))
            })?;
            let input = serde_json::json!({
                "hook": plugin.hook.as_str(),
                "method": request.method,
                "scheme": request.scheme,
                "host": request.host,
                "port": request.port,
                "path": request.origin_form,
                "headers": request
                    .headers
                    .iter()
                    .map(|h| [h.name.clone(), String::from_utf8_lossy(&h.value).into_owned()])
                    .collect::<Vec<_>>(),
            })
            .to_string();
            let output = rustsec_plugins::run_transform_headers(&wasm, &input).map_err(|e| {
                CoreError::InvalidRequest(format!("plugin {} failed: {e}", plugin.name))
            })?;
            let parsed: serde_json::Value = serde_json::from_str(&output).map_err(|_| {
                CoreError::InvalidRequest(format!("plugin {} returned invalid output", plugin.name))
            })?;
            let pairs = parsed
                .get("headers")
                .and_then(|value| value.as_array())
                .ok_or_else(|| {
                    CoreError::InvalidRequest(format!(
                        "plugin {} returned invalid output",
                        plugin.name
                    ))
                })?;
            if pairs.len() > 200 {
                return Err(CoreError::InvalidRequest(format!(
                    "plugin {} returned too many headers",
                    plugin.name
                )));
            }
            let mut total_bytes = 0usize;
            let mut new_headers = Vec::with_capacity(pairs.len());
            for pair in pairs {
                let items = pair.as_array().ok_or_else(|| {
                    CoreError::InvalidRequest(format!(
                        "plugin {} returned an invalid header pair",
                        plugin.name
                    ))
                })?;
                if items.len() != 2 {
                    return Err(CoreError::InvalidRequest(format!(
                        "plugin {} returned an invalid header pair",
                        plugin.name
                    )));
                }
                let name = items[0].as_str().ok_or_else(|| {
                    CoreError::InvalidRequest(format!(
                        "plugin {} returned an invalid header name",
                        plugin.name
                    ))
                })?;
                let value = items[1].as_str().ok_or_else(|| {
                    CoreError::InvalidRequest(format!(
                        "plugin {} returned an invalid header value",
                        plugin.name
                    ))
                })?;
                total_bytes += name.len() + value.len();
                if total_bytes > 64 * 1024 {
                    return Err(CoreError::InvalidRequest(format!(
                        "plugin {} returned oversized headers",
                        plugin.name
                    )));
                }
                new_headers.push(rustsec_common::HeaderField {
                    name: name.trim().to_owned(),
                    value: value.as_bytes().to_vec(),
                });
            }
            request.headers = new_headers;
        }
        Ok(())
    }

    pub fn stop_proxy(&self) -> Option<ProjectId> {
        let running = self
            .proxy
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        running.map(|running| {
            let project_id = running.project_id;
            running.handle.stop();
            project_id
        })
    }

    #[must_use]
    pub fn proxy_status(&self) -> (ProxyState, ProxyMetrics) {
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map_or_else(
            || (ProxyState::Stopped, ProxyMetrics::default()),
            |running| (running.handle.state(), running.handle.counters().snapshot()),
        )
    }

    #[must_use]
    pub fn list_intercepts(&self, project_id: ProjectId) -> Vec<PendingIntercept> {
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|running| running.project_id == project_id)
            .map_or_else(Vec::new, |running| running.handle.intercept().list())
    }

    pub fn resolve_all_intercepts(
        &self,
        project_id: ProjectId,
        drop: bool,
    ) -> Result<usize, CoreError> {
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        let Some(running) = guard
            .as_ref()
            .filter(|running| running.project_id == project_id)
        else {
            return Err(CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(
                "the proxy is not running for this project".into(),
            )));
        };
        Ok(running.handle.intercept().resolve_all(drop))
    }

    pub fn resolve_intercept(
        &self,
        project_id: ProjectId,
        request_id: RequestId,
        action: InterceptAction,
    ) -> Result<bool, CoreError> {
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        let Some(running) = guard
            .as_ref()
            .filter(|running| running.project_id == project_id)
        else {
            return Err(CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(
                "the proxy is not running for this project".into(),
            )));
        };
        running
            .handle
            .intercept()
            .resolve(request_id, action)
            .map_err(|error| CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(error)))
    }

    pub async fn list_scope(
        &self,
        project_id: ProjectId,
    ) -> Result<(Vec<ScopeRule>, bool), CoreError> {
        let store = self.active_store(project_id)?;
        let rules = store.list_scope_rules().await?;
        let allow = store.metadata().await?.allow_private_targets;
        Ok((rules, allow))
    }

    pub async fn add_scope_rule(
        &self,
        project_id: ProjectId,
        pattern: &str,
        kind: ScopeKind,
    ) -> Result<Vec<ScopeRule>, CoreError> {
        let spec = ScopeSpec::parse(pattern, kind)?;
        let store = self.active_store(project_id)?;
        store.add_scope_rule(spec).await?;
        self.reload_live_policy(&store).await?;
        Ok(store.list_scope_rules().await?)
    }

    pub async fn delete_scope_rule(
        &self,
        project_id: ProjectId,
        rule_id: rustsec_common::ScopeRuleId,
    ) -> Result<Vec<ScopeRule>, CoreError> {
        let store = self.active_store(project_id)?;
        store.delete_scope_rule(rule_id).await?;
        self.reload_live_policy(&store).await?;
        Ok(store.list_scope_rules().await?)
    }

    pub async fn set_allow_private_targets(
        &self,
        project_id: ProjectId,
        allow: bool,
    ) -> Result<(), CoreError> {
        let store = self.active_store(project_id)?;
        store.set_allow_private_targets(allow).await?;
        self.reload_live_policy(&store).await
    }

    async fn reload_live_policy(&self, store: &ProjectStore) -> Result<(), CoreError> {
        let rules = store.list_scope_rules().await?;
        let allow = store.metadata().await?.allow_private_targets;
        let guard = self.proxy.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = guard.as_ref() {
            *running
                .policy
                .write()
                .unwrap_or_else(PoisonError::into_inner) = ScopePolicy {
                rules,
                allow_private_targets: allow,
            };
        }
        Ok(())
    }

    pub async fn list_exchanges(
        &self,
        project_id: ProjectId,
        filter: &HistoryFilter,
        offset: u32,
    ) -> Result<(Vec<ExchangeSummary>, bool), CoreError> {
        let store = self.active_store(project_id)?;
        let mut rows = store
            .list_exchanges(filter, HISTORY_PAGE_SIZE + 1, offset)
            .await?;
        let has_more = rows.len() > HISTORY_PAGE_SIZE as usize;
        rows.truncate(HISTORY_PAGE_SIZE as usize);
        Ok((rows, has_more))
    }

    pub async fn get_exchange(
        &self,
        project_id: ProjectId,
        request_id: RequestId,
    ) -> Result<ExchangeDetail, CoreError> {
        let store = self.active_store(project_id)?;
        let mut exchange = store
            .exchange(request_id)
            .await?
            .ok_or(CoreError::ExchangeNotFound(request_id))?;
        let request_preview_truncated = cap_body(&mut exchange.request.body);
        let response_preview_truncated = exchange
            .response
            .as_mut()
            .is_some_and(|response| cap_body(&mut response.body));
        Ok(ExchangeDetail {
            exchange,
            request_preview_truncated,
            response_preview_truncated,
        })
    }

    pub async fn clear_history(&self, project_id: ProjectId) -> Result<u64, CoreError> {
        let store = self.active_store(project_id)?;
        Ok(store.clear_history().await?)
    }

    async fn open_verified(
        &self,
        id: ProjectId,
        summary: &ProjectSummary,
    ) -> Result<(ProjectStore, ProjectMetadata), CoreError> {
        let store = ProjectStore::open(&summary.path).await?;
        match store.metadata().await {
            Ok(metadata) if metadata.id == id => Ok((store, metadata)),
            Ok(metadata) => {
                store.close().await;
                Err(CoreError::ProjectMismatch {
                    expected: id,
                    actual: metadata.id,
                })
            }
            Err(error) => {
                store.close().await;
                Err(error.into())
            }
        }
    }
}

async fn ensure_saved_auth_profile_exists(
    store: &ProjectStore,
    auth_profile_id: Option<AuthProfileId>,
) -> Result<(), CoreError> {
    if let Some(profile_id) = auth_profile_id
        && store.auth_profile(profile_id).await?.is_none()
    {
        return Err(CoreError::InvalidRequest("auth profile not found".into()));
    }
    Ok(())
}

fn cap_body(body: &mut BodyRef) -> bool {
    if body.captured.len() > BODY_PREVIEW_LIMIT {
        body.captured.truncate(BODY_PREVIEW_LIMIT);
        true
    } else {
        false
    }
}

fn ca_error(context: &str, error: &rustsec_tls::TlsError) -> CoreError {
    CoreError::Proxy(rustsec_proxy::ProxyError::Runtime(format!(
        "{context}: {error}"
    )))
}
