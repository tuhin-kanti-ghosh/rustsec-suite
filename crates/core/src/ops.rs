use std::{
    error::Error,
    sync::mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel},
    thread::{self, JoinHandle},
};

use std::net::SocketAddr;

use rustsec_common::{
    AuthProfile, AuthProfileId, CaInfo, CapturedExchange, DirectRequest, ExchangeDetail,
    ExchangeSummary, Finding, FindingId, FindingStatus, HeaderField, HistoryFilter,
    InterceptAction, IntruderAttack, IntruderAttackId, IntruderMode, IntruderResultSummary,
    IntruderRunId, NewProject, Note, NoteId, NoteParent, PendingIntercept, PluginHook, PluginId,
    PluginInfo, ProjectId, ProjectSummary, ProxyMetrics, ProxyState, ReportTemplate,
    ReportTemplateId, RequestId, SavedRequest, SavedRequestId, ScanMode, ScanRunId, ScanRunStatus,
    ScopeKind, ScopeRule, ScopeRuleId, Severity, SiteMapNode,
};
use rustsec_configuration::{AppConfig, AppPaths};
use rustsec_event_system::EventBus;

use crate::{CoreError, SuiteCore};

const COMMAND_CAPACITY: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpRequest {
    ListProjects,
    CreateProject {
        name: String,
        description: String,
    },
    OpenProject {
        id: ProjectId,
    },
    RenameProject {
        id: ProjectId,
        name: String,
    },
    CloseProject {
        id: ProjectId,
    },
    SaveConfig {
        config: AppConfig,
    },
    StartProxy {
        project_id: ProjectId,
    },
    StopProxy,
    ProxyStatus,
    ListIntercepts {
        project_id: ProjectId,
    },
    ResolveIntercept {
        project_id: ProjectId,
        request_id: RequestId,
        action: InterceptAction,
    },
    ResolveAllIntercepts {
        project_id: ProjectId,
        drop: bool,
    },
    ListScope {
        project_id: ProjectId,
    },
    AddScopeRule {
        project_id: ProjectId,
        pattern: String,
        kind: ScopeKind,
    },
    DeleteScopeRule {
        project_id: ProjectId,
        rule_id: ScopeRuleId,
    },
    SetAllowPrivateTargets {
        project_id: ProjectId,
        allow: bool,
    },
    ListExchanges {
        project_id: ProjectId,
        offset: u32,
        filter: HistoryFilter,
    },
    GetExchange {
        project_id: ProjectId,
        request_id: RequestId,
    },
    ClearHistory {
        project_id: ProjectId,
    },
    CaStatus,
    GenerateCa {
        replace: bool,
    },
    SetTlsInterception {
        enabled: bool,
    },
    SendRepeater {
        project_id: ProjectId,
        request: DirectRequest,
        auth_profile_id: Option<AuthProfileId>,
    },
    StartIntruder {
        project_id: ProjectId,
        template: DirectRequest,
        mode: IntruderMode,
        payload_sets: Vec<Vec<String>>,
        auth_profile_id: Option<AuthProfileId>,
    },
    IntruderStatus,
    CancelIntruder,
    ListIntruderResults {
        project_id: ProjectId,
        run_id: IntruderRunId,
    },
    SiteMap {
        project_id: ProjectId,
    },
    StartScan {
        project_id: ProjectId,
        mode: ScanMode,
    },
    ScanStatus,
    CancelScan,
    ListFindings {
        project_id: ProjectId,
        severity: Option<Severity>,
        status: Option<FindingStatus>,
    },
    SetFindingStatus {
        project_id: ProjectId,
        finding_id: FindingId,
        status: FindingStatus,
    },
    ListNotes {
        project_id: ProjectId,
        parent: NoteParent,
    },
    AddNote {
        project_id: ProjectId,
        parent: NoteParent,
        body: String,
    },
    DeleteNote {
        project_id: ProjectId,
        note_id: NoteId,
    },
    ListReportTemplates {
        project_id: ProjectId,
    },
    AddReportTemplate {
        project_id: ProjectId,
        name: String,
        body: String,
    },
    DeleteReportTemplate {
        project_id: ProjectId,
        template_id: ReportTemplateId,
    },
    GenerateReport {
        project_id: ProjectId,
        include_false_positives: bool,
        template_id: Option<ReportTemplateId>,
    },
    ListWsFrames {
        project_id: ProjectId,
        exchange_id: RequestId,
    },
    ListPlugins {
        project_id: ProjectId,
    },
    ImportPlugin {
        project_id: ProjectId,
        source_path: String,
        hook: PluginHook,
    },
    SetPluginEnabled {
        project_id: ProjectId,
        plugin_id: PluginId,
        enabled: bool,
    },
    DeletePlugin {
        project_id: ProjectId,
        plugin_id: PluginId,
    },
    ListAuthProfiles {
        project_id: ProjectId,
    },
    AddAuthProfile {
        project_id: ProjectId,
        name: String,
        headers: Vec<HeaderField>,
    },
    DeleteAuthProfile {
        project_id: ProjectId,
        profile_id: AuthProfileId,
    },
    ListSavedRequests {
        project_id: ProjectId,
    },
    AddSavedRequest {
        project_id: ProjectId,
        name: String,
        request: DirectRequest,
        auth_profile_id: Option<AuthProfileId>,
    },
    DeleteSavedRequest {
        project_id: ProjectId,
        saved_request_id: SavedRequestId,
    },
    ListIntruderAttacks {
        project_id: ProjectId,
    },
    AddIntruderAttack {
        project_id: ProjectId,
        name: String,
        template: DirectRequest,
        mode: IntruderMode,
        payload_sets: Vec<Vec<String>>,
        auth_profile_id: Option<AuthProfileId>,
    },
    DeleteIntruderAttack {
        project_id: ProjectId,
        attack_id: IntruderAttackId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpOutcome {
    Ready {
        projects: Vec<ProjectSummary>,
    },
    Projects {
        projects: Vec<ProjectSummary>,
    },
    Created {
        project: ProjectSummary,
    },
    Opened {
        project: ProjectSummary,
    },
    Renamed {
        project: ProjectSummary,
    },
    Closed {
        project_id: ProjectId,
    },
    ConfigSaved {
        config: AppConfig,
    },
    ProxyStarted {
        project_id: ProjectId,
        addr: SocketAddr,
    },
    ProxyStopped {
        project_id: ProjectId,
    },
    ProxyStatus {
        state: ProxyState,
        counters: ProxyMetrics,
    },
    Intercepts {
        project_id: ProjectId,
        rows: Vec<PendingIntercept>,
    },
    InterceptResolved {
        project_id: ProjectId,
        request_id: RequestId,
        delivered: bool,
    },
    InterceptsResolved {
        project_id: ProjectId,
        dropped: bool,
        count: usize,
    },
    Scope {
        project_id: ProjectId,
        rules: Vec<ScopeRule>,
        allow_private_targets: bool,
    },
    ScopeRuleAdded {
        project_id: ProjectId,
        rules: Vec<ScopeRule>,
    },
    ScopeRuleDeleted {
        project_id: ProjectId,
        rules: Vec<ScopeRule>,
    },
    PrivateTargetsChanged {
        project_id: ProjectId,
        allow: bool,
    },
    Exchanges {
        project_id: ProjectId,
        rows: Vec<ExchangeSummary>,
        offset: u32,
        has_more: bool,
    },
    Exchange {
        project_id: ProjectId,
        detail: Box<ExchangeDetail>,
    },
    HistoryCleared {
        project_id: ProjectId,
        removed: u64,
    },
    CaStatus {
        info: Option<CaInfo>,
        interception_enabled: bool,
        certificate_pem: Option<String>,
    },
    CaGenerated {
        info: CaInfo,
    },
    TlsInterceptionChanged {
        enabled: bool,
    },
    RepeaterSent {
        project_id: ProjectId,
        exchange: Box<CapturedExchange>,
    },
    IntruderStarted {
        project_id: ProjectId,
        run_id: IntruderRunId,
        total: u32,
    },
    IntruderStatus {
        status: Option<rustsec_proxy::IntruderRunStatus>,
    },
    IntruderResults {
        project_id: ProjectId,
        run_id: IntruderRunId,
        rows: Vec<IntruderResultSummary>,
    },
    SiteMapNodes {
        project_id: ProjectId,
        rows: Vec<SiteMapNode>,
    },
    ScanComplete {
        project_id: ProjectId,
        run_id: ScanRunId,
        findings_created: u32,
        targets_checked: u32,
    },
    ScanStarted {
        project_id: ProjectId,
        run_id: ScanRunId,
    },
    ScanStatus {
        status: Option<ScanRunStatus>,
    },
    Findings {
        project_id: ProjectId,
        rows: Vec<Finding>,
    },
    FindingUpdated {
        project_id: ProjectId,
        finding: Finding,
    },
    Notes {
        project_id: ProjectId,
        parent: NoteParent,
        notes: Vec<Note>,
    },
    NoteAdded {
        project_id: ProjectId,
        note: Note,
    },
    NoteDeleted {
        project_id: ProjectId,
        note_id: NoteId,
    },
    ReportTemplates {
        project_id: ProjectId,
        rows: Vec<ReportTemplate>,
    },
    ReportTemplateAdded {
        project_id: ProjectId,
        template: ReportTemplate,
    },
    ReportTemplateDeleted {
        project_id: ProjectId,
        template_id: ReportTemplateId,
    },
    ReportGenerated {
        project_id: ProjectId,
        path: std::path::PathBuf,
        findings_included: usize,
    },
    WsFrames {
        project_id: ProjectId,
        exchange_id: RequestId,
        frames: Vec<rustsec_common::WsFrameSummary>,
    },
    Plugins {
        project_id: ProjectId,
        rows: Vec<PluginInfo>,
    },
    PluginImported {
        project_id: ProjectId,
        info: PluginInfo,
    },
    PluginEnabledChanged {
        project_id: ProjectId,
        info: PluginInfo,
    },
    PluginDeleted {
        project_id: ProjectId,
        plugin_id: PluginId,
    },
    AuthProfiles {
        project_id: ProjectId,
        rows: Vec<AuthProfile>,
    },
    AuthProfileAdded {
        project_id: ProjectId,
        profile: AuthProfile,
    },
    AuthProfileDeleted {
        project_id: ProjectId,
        profile_id: AuthProfileId,
    },
    SavedRequests {
        project_id: ProjectId,
        rows: Vec<SavedRequest>,
    },
    SavedRequestAdded {
        project_id: ProjectId,
        saved_request: SavedRequest,
    },
    SavedRequestDeleted {
        project_id: ProjectId,
        saved_request_id: SavedRequestId,
    },
    IntruderAttacks {
        project_id: ProjectId,
        rows: Vec<IntruderAttack>,
    },
    IntruderAttackAdded {
        project_id: ProjectId,
        attack: IntruderAttack,
    },
    IntruderAttackDeleted {
        project_id: ProjectId,
        attack_id: IntruderAttackId,
    },
    Failed {
        message: String,
    },
    Fatal {
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    #[error("the core is busy; try again")]
    Busy,
    #[error("the core worker is not running")]
    Closed,
}

/// Serializes commands onto one worker thread and returns outcomes to the UI.
/// The UI never blocks on SQLite and never touches a database handle.
#[derive(Debug)]
pub struct CoreOps {
    sender: Option<SyncSender<OpRequest>>,
    receiver: Receiver<OpOutcome>,
    worker: Option<JoinHandle<()>>,
}

impl CoreOps {
    pub fn start(paths: AppPaths, config: AppConfig, events: EventBus) -> Result<Self, CoreError> {
        let (command_tx, command_rx) = sync_channel(COMMAND_CAPACITY);
        let (outcome_tx, outcome_rx) = channel();
        let worker = thread::Builder::new()
            .name("rustsec-core".into())
            .spawn(move || run_worker(paths, config, events, command_rx, outcome_tx))?;
        Ok(Self {
            sender: Some(command_tx),
            receiver: outcome_rx,
            worker: Some(worker),
        })
    }

    pub fn submit(&self, request: OpRequest) -> Result<(), SubmitError> {
        let sender = self.sender.as_ref().ok_or(SubmitError::Closed)?;
        match sender.try_send(request) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(SubmitError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(SubmitError::Closed),
        }
    }

    /// Non-blocking drain of completed outcomes for the current UI frame.
    pub fn drain(&self) -> Vec<OpOutcome> {
        self.receiver.try_iter().collect()
    }
}

impl Drop for CoreOps {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Owned channel handles keep the worker thread self-contained; borrowing them
// would require scoped threads for no gain.
#[allow(clippy::needless_pass_by_value)]
fn run_worker(
    paths: AppPaths,
    config: AppConfig,
    events: EventBus,
    commands: Receiver<OpRequest>,
    outcomes: Sender<OpOutcome>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            send(
                &outcomes,
                OpOutcome::Fatal {
                    message: format!("failed to start the core runtime: {error}"),
                },
            );
            return;
        }
    };

    let core = match runtime.block_on(SuiteCore::initialize(paths, config, events)) {
        Ok(core) => core,
        Err(error) => {
            send(
                &outcomes,
                OpOutcome::Fatal {
                    message: describe(&error),
                },
            );
            return;
        }
    };

    match runtime.block_on(core.list_projects()) {
        Ok(projects) => {
            if !send(&outcomes, OpOutcome::Ready { projects }) {
                return;
            }
        }
        Err(error) => {
            send(
                &outcomes,
                OpOutcome::Fatal {
                    message: describe(&error),
                },
            );
            return;
        }
    }

    while let Ok(request) = commands.recv() {
        let outcome = runtime.block_on(handle(&core, request));
        if !send(&outcomes, outcome) {
            break;
        }
    }
}

fn send(outcomes: &Sender<OpOutcome>, outcome: OpOutcome) -> bool {
    outcomes.send(outcome).is_ok()
}

async fn handle(core: &SuiteCore, request: OpRequest) -> OpOutcome {
    match request {
        OpRequest::ListProjects => match core.list_projects().await {
            Ok(projects) => OpOutcome::Projects { projects },
            Err(error) => failed(&error),
        },
        OpRequest::CreateProject { name, description } => {
            match core.create_project(NewProject { name, description }).await {
                Ok(project) => OpOutcome::Created { project },
                Err(error) => failed(&error),
            }
        }
        OpRequest::OpenProject { id } => match core.open_project(id).await {
            Ok(project) => OpOutcome::Opened { project },
            Err(error) => failed(&error),
        },
        OpRequest::RenameProject { id, name } => match core.rename_project(id, &name).await {
            Ok(project) => OpOutcome::Renamed { project },
            Err(error) => failed(&error),
        },
        OpRequest::CloseProject { id } => {
            core.close_project(id).await;
            OpOutcome::Closed { project_id: id }
        }
        OpRequest::SaveConfig { config } => match core.save_config(config.clone()) {
            Ok(()) => OpOutcome::ConfigSaved { config },
            Err(error) => failed(&error),
        },
        other => handle_network(core, other).await,
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_network(core: &SuiteCore, request: OpRequest) -> OpOutcome {
    match request {
        OpRequest::StartProxy { project_id } => match core.start_proxy(project_id).await {
            Ok(addr) => OpOutcome::ProxyStarted { project_id, addr },
            Err(error) => failed(&error),
        },
        OpRequest::StopProxy => match core.stop_proxy() {
            Some(project_id) => OpOutcome::ProxyStopped { project_id },
            None => OpOutcome::ProxyStatus {
                state: ProxyState::Stopped,
                counters: ProxyMetrics::default(),
            },
        },
        OpRequest::ProxyStatus => {
            let (state, counters) = core.proxy_status();
            OpOutcome::ProxyStatus { state, counters }
        }
        OpRequest::ListIntercepts { project_id } => OpOutcome::Intercepts {
            project_id,
            rows: core.list_intercepts(project_id),
        },
        OpRequest::ResolveIntercept {
            project_id,
            request_id,
            action,
        } => match core.resolve_intercept(project_id, request_id, action) {
            Ok(delivered) => OpOutcome::InterceptResolved {
                project_id,
                request_id,
                delivered,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ResolveAllIntercepts { project_id, drop } => {
            match core.resolve_all_intercepts(project_id, drop) {
                Ok(count) => OpOutcome::InterceptsResolved {
                    project_id,
                    dropped: drop,
                    count,
                },
                Err(error) => failed(&error),
            }
        }
        OpRequest::ListScope { project_id } => match core.list_scope(project_id).await {
            Ok((rules, allow_private_targets)) => OpOutcome::Scope {
                project_id,
                rules,
                allow_private_targets,
            },
            Err(error) => failed(&error),
        },
        OpRequest::AddScopeRule {
            project_id,
            pattern,
            kind,
        } => match core.add_scope_rule(project_id, &pattern, kind).await {
            Ok(rules) => OpOutcome::ScopeRuleAdded { project_id, rules },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteScopeRule {
            project_id,
            rule_id,
        } => match core.delete_scope_rule(project_id, rule_id).await {
            Ok(rules) => OpOutcome::ScopeRuleDeleted { project_id, rules },
            Err(error) => failed(&error),
        },
        OpRequest::SetAllowPrivateTargets { project_id, allow } => {
            match core.set_allow_private_targets(project_id, allow).await {
                Ok(()) => OpOutcome::PrivateTargetsChanged { project_id, allow },
                Err(error) => failed(&error),
            }
        }
        OpRequest::ListExchanges {
            project_id,
            offset,
            filter,
        } => match core.list_exchanges(project_id, &filter, offset).await {
            Ok((rows, has_more)) => OpOutcome::Exchanges {
                project_id,
                rows,
                offset,
                has_more,
            },
            Err(error) => failed(&error),
        },
        OpRequest::GetExchange {
            project_id,
            request_id,
        } => match core.get_exchange(project_id, request_id).await {
            Ok(detail) => OpOutcome::Exchange {
                project_id,
                detail: Box::new(detail),
            },
            Err(error) => failed(&error),
        },
        OpRequest::ClearHistory { project_id } => match core.clear_history(project_id).await {
            Ok(removed) => OpOutcome::HistoryCleared {
                project_id,
                removed,
            },
            Err(error) => failed(&error),
        },
        OpRequest::CaStatus => match core.ca_status() {
            Ok((info, interception_enabled, certificate_pem)) => OpOutcome::CaStatus {
                info,
                interception_enabled,
                certificate_pem,
            },
            Err(error) => failed(&error),
        },
        OpRequest::GenerateCa { replace } => match core.generate_ca(replace) {
            Ok(info) => OpOutcome::CaGenerated { info },
            Err(error) => failed(&error),
        },
        OpRequest::SetTlsInterception { enabled } => match core.set_tls_interception(enabled) {
            Ok(()) => OpOutcome::TlsInterceptionChanged { enabled },
            Err(error) => failed(&error),
        },
        OpRequest::SendRepeater {
            project_id,
            request,
            auth_profile_id,
        } => match core
            .send_repeater(project_id, &request, auth_profile_id)
            .await
        {
            Ok(exchange) => OpOutcome::RepeaterSent {
                project_id,
                exchange: Box::new(exchange),
            },
            Err(error) => failed(&error),
        },
        OpRequest::StartIntruder {
            project_id,
            template,
            mode,
            payload_sets,
            auth_profile_id,
        } => match core
            .start_intruder(project_id, &template, mode, payload_sets, auth_profile_id)
            .await
        {
            Ok((run_id, total)) => OpOutcome::IntruderStarted {
                project_id,
                run_id,
                total,
            },
            Err(error) => failed(&error),
        },
        OpRequest::IntruderStatus => OpOutcome::IntruderStatus {
            status: core.intruder_status(),
        },
        OpRequest::CancelIntruder => {
            core.cancel_intruder();
            OpOutcome::IntruderStatus {
                status: core.intruder_status(),
            }
        }
        OpRequest::ListIntruderResults { project_id, run_id } => {
            match core.list_intruder_results(project_id, run_id).await {
                Ok(rows) => OpOutcome::IntruderResults {
                    project_id,
                    run_id,
                    rows,
                },
                Err(error) => failed(&error),
            }
        }
        OpRequest::SiteMap { project_id } => match core.site_map(project_id).await {
            Ok(rows) => OpOutcome::SiteMapNodes { project_id, rows },
            Err(error) => failed(&error),
        },
        OpRequest::StartScan { project_id, mode } => match mode {
            ScanMode::Passive => match core.start_passive_scan(project_id).await {
                Ok((run_id, findings_created, targets_checked)) => OpOutcome::ScanComplete {
                    project_id,
                    run_id,
                    findings_created,
                    targets_checked,
                },
                Err(error) => failed(&error),
            },
            ScanMode::Active => match core.start_active_scan(project_id).await {
                Ok(run_id) => OpOutcome::ScanStarted { project_id, run_id },
                Err(error) => failed(&error),
            },
        },
        OpRequest::ScanStatus => OpOutcome::ScanStatus {
            status: core.scan_status(),
        },
        OpRequest::CancelScan => {
            core.cancel_scan();
            OpOutcome::ScanStatus {
                status: core.scan_status(),
            }
        }
        OpRequest::ListFindings {
            project_id,
            severity,
            status,
        } => match core.list_findings(project_id, severity, status).await {
            Ok(rows) => OpOutcome::Findings { project_id, rows },
            Err(error) => failed(&error),
        },
        OpRequest::SetFindingStatus {
            project_id,
            finding_id,
            status,
        } => match core
            .set_finding_status(project_id, finding_id, status)
            .await
        {
            Ok(finding) => OpOutcome::FindingUpdated {
                project_id,
                finding,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListNotes { project_id, parent } => {
            match core.list_notes(project_id, parent).await {
                Ok(notes) => OpOutcome::Notes {
                    project_id,
                    parent,
                    notes,
                },
                Err(error) => failed(&error),
            }
        }
        OpRequest::AddNote {
            project_id,
            parent,
            body,
        } => match core.add_note(project_id, parent, &body).await {
            Ok(note) => OpOutcome::NoteAdded { project_id, note },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteNote {
            project_id,
            note_id,
        } => match core.delete_note(project_id, note_id).await {
            Ok(_) => OpOutcome::NoteDeleted {
                project_id,
                note_id,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListReportTemplates { project_id } => {
            match core.list_report_templates(project_id).await {
                Ok(rows) => OpOutcome::ReportTemplates { project_id, rows },
                Err(error) => failed(&error),
            }
        }
        OpRequest::AddReportTemplate {
            project_id,
            name,
            body,
        } => match core.add_report_template(project_id, &name, body).await {
            Ok(template) => OpOutcome::ReportTemplateAdded {
                project_id,
                template,
            },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteReportTemplate {
            project_id,
            template_id,
        } => match core.delete_report_template(project_id, template_id).await {
            Ok(()) => OpOutcome::ReportTemplateDeleted {
                project_id,
                template_id,
            },
            Err(error) => failed(&error),
        },
        OpRequest::GenerateReport {
            project_id,
            include_false_positives,
            template_id,
        } => match core
            .generate_report(project_id, include_false_positives, template_id)
            .await
        {
            Ok((path, findings_included)) => OpOutcome::ReportGenerated {
                project_id,
                path,
                findings_included,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListWsFrames {
            project_id,
            exchange_id,
        } => match core.list_ws_frames(project_id, exchange_id).await {
            Ok(frames) => OpOutcome::WsFrames {
                project_id,
                exchange_id,
                frames,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListPlugins { project_id } => match core.list_plugins(project_id).await {
            Ok(rows) => OpOutcome::Plugins { project_id, rows },
            Err(error) => failed(&error),
        },
        OpRequest::ImportPlugin {
            project_id,
            source_path,
            hook,
        } => match core.import_plugin(project_id, &source_path, hook).await {
            Ok(info) => OpOutcome::PluginImported { project_id, info },
            Err(error) => failed(&error),
        },
        OpRequest::SetPluginEnabled {
            project_id,
            plugin_id,
            enabled,
        } => match core
            .set_plugin_enabled(project_id, plugin_id, enabled)
            .await
        {
            Ok(info) => OpOutcome::PluginEnabledChanged { project_id, info },
            Err(error) => failed(&error),
        },
        OpRequest::DeletePlugin {
            project_id,
            plugin_id,
        } => match core.delete_plugin(project_id, plugin_id).await {
            Ok(plugin_id) => OpOutcome::PluginDeleted {
                project_id,
                plugin_id,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListAuthProfiles { project_id } => {
            match core.list_auth_profiles(project_id).await {
                Ok(rows) => OpOutcome::AuthProfiles { project_id, rows },
                Err(error) => failed(&error),
            }
        }
        OpRequest::AddAuthProfile {
            project_id,
            name,
            headers,
        } => match core.add_auth_profile(project_id, &name, headers).await {
            Ok(profile) => OpOutcome::AuthProfileAdded {
                project_id,
                profile,
            },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteAuthProfile {
            project_id,
            profile_id,
        } => match core.delete_auth_profile(project_id, profile_id).await {
            Ok(()) => OpOutcome::AuthProfileDeleted {
                project_id,
                profile_id,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListSavedRequests { project_id } => {
            match core.list_saved_requests(project_id).await {
                Ok(rows) => OpOutcome::SavedRequests { project_id, rows },
                Err(error) => failed(&error),
            }
        }
        OpRequest::AddSavedRequest {
            project_id,
            name,
            request,
            auth_profile_id,
        } => match core
            .add_saved_request(project_id, &name, request, auth_profile_id)
            .await
        {
            Ok(saved_request) => OpOutcome::SavedRequestAdded {
                project_id,
                saved_request,
            },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteSavedRequest {
            project_id,
            saved_request_id,
        } => match core
            .delete_saved_request(project_id, saved_request_id)
            .await
        {
            Ok(()) => OpOutcome::SavedRequestDeleted {
                project_id,
                saved_request_id,
            },
            Err(error) => failed(&error),
        },
        OpRequest::ListIntruderAttacks { project_id } => {
            match core.list_intruder_attacks(project_id).await {
                Ok(rows) => OpOutcome::IntruderAttacks { project_id, rows },
                Err(error) => failed(&error),
            }
        }
        OpRequest::AddIntruderAttack {
            project_id,
            name,
            template,
            mode,
            payload_sets,
            auth_profile_id,
        } => match core
            .add_intruder_attack(
                project_id,
                &name,
                template,
                mode,
                payload_sets,
                auth_profile_id,
            )
            .await
        {
            Ok(attack) => OpOutcome::IntruderAttackAdded { project_id, attack },
            Err(error) => failed(&error),
        },
        OpRequest::DeleteIntruderAttack {
            project_id,
            attack_id,
        } => match core.delete_intruder_attack(project_id, attack_id).await {
            Ok(()) => OpOutcome::IntruderAttackDeleted {
                project_id,
                attack_id,
            },
            Err(error) => failed(&error),
        },
        _ => OpOutcome::Failed {
            message: "unhandled operation".into(),
        },
    }
}

fn failed(error: &CoreError) -> OpOutcome {
    tracing::error!(error = %error, "core operation failed");
    OpOutcome::Failed {
        message: describe(error),
    }
}

fn describe(error: &CoreError) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}
