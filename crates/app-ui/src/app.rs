//! Application shell: state machine, worker bridge, and window chrome.

use std::time::{Duration, Instant};

use eframe::App;
use egui::{Align, Align2, Key, Layout, RichText};
use rustsec_common::{
    AuthProfile, AuthProfileId, CaInfo, CapturedExchange, ExchangeDetail, ExchangeSummary, Finding,
    FindingStatus, HistoryFilter, IntruderAttack, IntruderAttackId, IntruderMode,
    IntruderResultSummary, IntruderRunId, Note, NoteParent, PendingIntercept, PluginInfo,
    ProjectSummary, ProxyMetrics, ProxyState, ReportTemplate, ReportTemplateId, RequestId,
    SavedRequest, SavedRequestId, ScanRunId, ScopeKind, ScopeRule, Severity, SiteMapNode,
    WsFrameSummary,
};
use rustsec_configuration::{AppConfig, AppPaths, Theme};
use rustsec_core::{CoreOps, OpOutcome, OpRequest, SubmitError};
use rustsec_event_system::{AppEvent, EventBus, EventSubscription, SubscriptionError};

use crate::{theme, widgets};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Screen {
    Launcher,
    Project,
    Settings,
    History,
    Scope,
    Auth,
    Exchange,
    Repeater,
    Intruder,
    Intercept,
    Target,
    Findings,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HistoryState {
    pub(crate) rows: Vec<ExchangeSummary>,
    pub(crate) filter: HistoryFilter,
    pub(crate) offset: u32,
    pub(crate) has_more: bool,
    pub(crate) dirty: bool,
    pub(crate) last_refresh: Option<Instant>,
    pub(crate) host_input: String,
    pub(crate) method_input: String,
    pub(crate) status_input: String,
    pub(crate) status_error: Option<String>,
    pub(crate) confirm_clear: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScopeState {
    pub(crate) rules: Vec<ScopeRule>,
    pub(crate) allow_private_targets: bool,
    pub(crate) pattern: String,
    pub(crate) kind: ScopeKind,
    pub(crate) error: Option<String>,
}

impl Default for ScopeState {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            allow_private_targets: false,
            pattern: String::new(),
            kind: ScopeKind::Include,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AuthState {
    pub(crate) profiles: Vec<AuthProfile>,
    pub(crate) name_input: String,
    pub(crate) headers_input: String,
    pub(crate) error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialog {
    None,
    NewProject,
    Rename,
}

/// Pending messages plus the editor buffer for the selected one.
#[derive(Debug, Clone, Default)]
pub(crate) struct InterceptState {
    pub(crate) pending: Vec<PendingIntercept>,
    pub(crate) editing: Option<PendingIntercept>,
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) status: String,
    pub(crate) headers: String,
    pub(crate) body: String,
    pub(crate) body_editable: bool,
    pub(crate) error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusKind {
    Info,
    Success,
    Error,
}

#[derive(Debug, Clone)]
pub(crate) struct Status {
    pub(crate) kind: StatusKind,
    pub(crate) message: String,
}

impl Status {
    fn info(message: impl Into<String>) -> Self {
        Self {
            kind: StatusKind::Info,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Activity {
    pub(crate) project_id: Option<rustsec_common::ProjectId>,
    pub(crate) text: String,
}

#[derive(Debug, Default)]
pub(crate) struct NewProjectForm {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) error: Option<String>,
    pub(crate) focused: bool,
}

#[derive(Debug, Default)]
pub(crate) struct RenameForm {
    pub(crate) name: String,
    pub(crate) error: Option<String>,
    pub(crate) focused: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RepeaterState {
    pub(crate) scheme_https: bool,
    pub(crate) host: String,
    pub(crate) port_text: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers_text: String,
    pub(crate) body_text: String,
    /// Verbatim captured bytes for a binary body that has not been edited.
    pub(crate) captured_body: Option<Vec<u8>>,
    pub(crate) source_body_truncated: bool,
    pub(crate) source_exchange_id: Option<rustsec_common::RequestId>,
    pub(crate) auth_profile_id: Option<AuthProfileId>,
    pub(crate) result: Option<Box<CapturedExchange>>,
    pub(crate) saved_id: Option<SavedRequestId>,
    pub(crate) save_name: String,
    pub(crate) error: Option<String>,
}

impl Default for RepeaterState {
    fn default() -> Self {
        Self {
            scheme_https: false,
            host: "example.com".into(),
            port_text: "80".into(),
            method: "GET".into(),
            path: "/".into(),
            headers_text: "User-Agent: RustSec Suite Repeater\nAccept: */*".into(),
            body_text: String::new(),
            captured_body: None,
            source_body_truncated: false,
            source_exchange_id: None,
            auth_profile_id: None,
            result: None,
            saved_id: None,
            save_name: String::new(),
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct IntruderState {
    pub(crate) scheme_https: bool,
    pub(crate) host: String,
    pub(crate) port_text: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers_text: String,
    pub(crate) body_text: String,
    pub(crate) mode: IntruderMode,
    /// Raw payload lines per set; single-set modes use the first set.
    pub(crate) payload_sets: Vec<String>,
    pub(crate) auth_profile_id: Option<AuthProfileId>,
    pub(crate) run_id: Option<IntruderRunId>,
    pub(crate) completed: u32,
    pub(crate) total: u32,
    pub(crate) running: bool,
    pub(crate) rows: Vec<IntruderResultSummary>,
    pub(crate) status_filter: String,
    pub(crate) results_loaded_for: Option<IntruderRunId>,
    pub(crate) last_poll: Option<Instant>,
    pub(crate) saved_id: Option<IntruderAttackId>,
    pub(crate) save_name: String,
    pub(crate) error: Option<String>,
}

impl Default for IntruderState {
    fn default() -> Self {
        let repeater = RepeaterState::default();
        Self {
            scheme_https: repeater.scheme_https,
            host: repeater.host,
            port_text: repeater.port_text,
            method: repeater.method,
            path: repeater.path,
            headers_text: repeater.headers_text,
            body_text: repeater.body_text,
            mode: IntruderMode::Sniper,
            payload_sets: vec![String::new()],
            auth_profile_id: None,
            run_id: None,
            completed: 0,
            total: 0,
            running: false,
            rows: Vec::new(),
            status_filter: String::new(),
            results_loaded_for: None,
            last_poll: None,
            saved_id: None,
            save_name: String::new(),
            error: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TargetState {
    pub(crate) nodes: Vec<SiteMapNode>,
    pub(crate) scan_running: bool,
    pub(crate) scan_checked: u32,
    pub(crate) scan_total: u32,
    pub(crate) run_id: Option<ScanRunId>,
    pub(crate) last_poll: Option<Instant>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FindingsState {
    pub(crate) rows: Vec<Finding>,
    pub(crate) severity_filter: Option<Severity>,
    pub(crate) status_filter: Option<FindingStatus>,
    pub(crate) selected: Option<Finding>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReportTemplatesState {
    pub(crate) rows: Vec<ReportTemplate>,
    pub(crate) selected_id: Option<ReportTemplateId>,
    pub(crate) name_input: String,
    pub(crate) body_input: String,
    pub(crate) error: Option<String>,
}

#[derive(Debug)]
pub(crate) struct SettingsDraft {
    pub(crate) config: AppConfig,
    pub(crate) error: Option<String>,
}

/// The eframe application. It owns the worker handle so closing the window also
/// stops the core thread.
// SuiteApp legitimately holds several independent UI toggles (core readiness,
// secret reveal, CA replacement confirmation, interception); grouping them
// into nested state structs would churn every screen for no behavior gain.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
pub struct SuiteApp {
    pub(crate) ops: Option<CoreOps>,
    pub(crate) paths: AppPaths,
    pub(crate) config: AppConfig,
    pub(crate) events: EventSubscription,
    pub(crate) projects: Vec<ProjectSummary>,
    pub(crate) open_project: Option<ProjectSummary>,
    pub(crate) screen: Screen,
    pub(crate) dialog: Dialog,
    pub(crate) new_project: NewProjectForm,
    pub(crate) rename: RenameForm,
    pub(crate) settings: Option<SettingsDraft>,
    pub(crate) status: Status,
    pub(crate) activities: Vec<Activity>,
    pub(crate) core_ready: bool,
    pub(crate) fatal: Option<String>,
    pub(crate) pending: usize,
    pub(crate) proxy_state: ProxyState,
    pub(crate) proxy_metrics: ProxyMetrics,
    pub(crate) history: HistoryState,
    pub(crate) scope: ScopeState,
    pub(crate) auth: AuthState,
    pub(crate) intercept: InterceptState,
    pub(crate) selected_exchange: Option<Box<ExchangeDetail>>,
    pub(crate) reveal_secrets: bool,
    pub(crate) ca_info: Option<CaInfo>,
    pub(crate) ca_cert_pem: Option<String>,
    pub(crate) tls_interception_enabled: bool,
    pub(crate) confirm_ca_replace: bool,
    pub(crate) repeater: RepeaterState,
    pub(crate) intruder: IntruderState,
    pub(crate) target: TargetState,
    pub(crate) findings: FindingsState,
    pub(crate) report_templates: ReportTemplatesState,
    pub(crate) saved_requests: Vec<SavedRequest>,
    pub(crate) intruder_attacks: Vec<IntruderAttack>,
    pub(crate) exchange_notes: Vec<Note>,
    pub(crate) finding_notes: Vec<Note>,
    pub(crate) notes_loaded_for: Option<NoteParent>,
    pub(crate) note_draft: String,
    pub(crate) include_false_positives: bool,
    pub(crate) ws_frames: Vec<WsFrameSummary>,
    pub(crate) ws_loaded_for: Option<rustsec_common::RequestId>,
    pub(crate) plugins: Vec<PluginInfo>,
    pub(crate) plugin_path_input: String,
    pub(crate) proxy_warnings: usize,
    last_status_poll: Option<Instant>,
    applied_theme: Option<Theme>,
}

impl SuiteApp {
    #[must_use]
    pub fn new(config: AppConfig, paths: AppPaths, ops: CoreOps, events: &EventBus) -> Self {
        let tls_interception_enabled = config.security.tls_interception_enabled;
        Self {
            ops: Some(ops),
            paths,
            config,
            events: events.subscription(),
            projects: Vec::new(),
            open_project: None,
            screen: Screen::Launcher,
            dialog: Dialog::None,
            new_project: NewProjectForm::default(),
            rename: RenameForm::default(),
            settings: None,
            status: Status::info("Starting core engine..."),
            activities: Vec::new(),
            core_ready: false,
            fatal: None,
            pending: 1,
            proxy_state: ProxyState::Stopped,
            proxy_metrics: ProxyMetrics::default(),
            history: HistoryState::default(),
            scope: ScopeState::default(),
            auth: AuthState::default(),
            intercept: InterceptState::default(),
            selected_exchange: None,
            reveal_secrets: false,
            ca_info: None,
            ca_cert_pem: None,
            tls_interception_enabled,
            confirm_ca_replace: false,
            repeater: RepeaterState::default(),
            intruder: IntruderState::default(),
            target: TargetState::default(),
            findings: FindingsState::default(),
            report_templates: ReportTemplatesState::default(),
            saved_requests: Vec::new(),
            intruder_attacks: Vec::new(),
            exchange_notes: Vec::new(),
            finding_notes: Vec::new(),
            notes_loaded_for: None,
            note_draft: String::new(),
            include_false_positives: false,
            ws_frames: Vec::new(),
            ws_loaded_for: None,
            plugins: Vec::new(),
            plugin_path_input: String::new(),
            proxy_warnings: 0,
            last_status_poll: None,
            applied_theme: None,
        }
    }

    pub(crate) fn submit(&mut self, request: OpRequest) {
        let result = self
            .ops
            .as_ref()
            .ok_or(SubmitError::Closed)
            .and_then(|ops| ops.submit(request));
        match result {
            Ok(()) => self.pending += 1,
            Err(error) => self.set_error(error.to_string()),
        }
    }

    pub(crate) fn set_success(&mut self, message: impl Into<String>) {
        self.status = Status {
            kind: StatusKind::Success,
            message: message.into(),
        };
    }

    pub(crate) fn set_error(&mut self, message: impl Into<String>) {
        self.status = Status {
            kind: StatusKind::Error,
            message: message.into(),
        };
    }

    pub(crate) fn refresh_projects(&mut self) {
        if self.core_ready {
            self.submit(OpRequest::ListProjects);
        }
    }

    pub(crate) fn go_projects(&mut self) {
        self.screen = Screen::Launcher;
        self.dialog = Dialog::None;
        self.settings = None;
    }

    pub(crate) fn go_project(&mut self) {
        self.screen = Screen::Project;
        self.dialog = Dialog::None;
    }

    pub(crate) fn go_history(&mut self) {
        self.screen = Screen::History;
    }

    pub(crate) fn open_history(&mut self) {
        self.screen = Screen::History;
        if let Some(project) = self.open_project.clone() {
            self.history.offset = 0;
            self.submit(OpRequest::ListExchanges {
                project_id: project.id,
                offset: 0,
                filter: self.history.filter.clone(),
            });
        }
    }

    pub(crate) fn open_scope(&mut self) {
        self.screen = Screen::Scope;
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListScope {
                project_id: project.id,
            });
        }
    }

    pub(crate) fn open_auth(&mut self) {
        self.screen = Screen::Auth;
        self.auth.error = None;
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListAuthProfiles {
                project_id: project.id,
            });
        }
    }

    pub(crate) fn open_intercept(&mut self) {
        self.screen = Screen::Intercept;
        self.intercept.error = None;
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListIntercepts {
                project_id: project.id,
            });
        }
    }

    pub(crate) fn open_exchange(&mut self, request_id: RequestId) {
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::GetExchange {
                project_id: project.id,
                request_id,
            });
        }
    }

    fn is_active_project(&self, project_id: rustsec_common::ProjectId) -> bool {
        self.open_project
            .as_ref()
            .is_some_and(|project| project.id == project_id)
    }

    fn reset_network_state(&mut self) {
        self.proxy_state = ProxyState::Stopped;
        self.proxy_metrics = ProxyMetrics::default();
        self.history = HistoryState::default();
        self.scope = ScopeState::default();
        self.auth = AuthState::default();
        self.intercept = InterceptState::default();
        self.selected_exchange = None;
        self.reveal_secrets = false;
        self.proxy_warnings = 0;
        self.last_status_poll = None;
        self.repeater = RepeaterState::default();
        self.intruder = IntruderState::default();
        self.target = TargetState::default();
        self.findings = FindingsState::default();
        self.report_templates = ReportTemplatesState::default();
        self.saved_requests.clear();
        self.intruder_attacks.clear();
        self.exchange_notes.clear();
        self.finding_notes.clear();
        self.notes_loaded_for = None;
        self.note_draft.clear();
        self.include_false_positives = false;
        self.ws_frames.clear();
        self.ws_loaded_for = None;
        self.plugins.clear();
        self.plugin_path_input.clear();
    }

    pub(crate) fn open_intruder(&mut self) {
        self.screen = Screen::Intruder;
        self.intruder.error = None;
        self.refresh_intruder_attacks();
    }

    fn refresh_saved_requests(&mut self) {
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListSavedRequests {
                project_id: project.id,
            });
        }
    }

    fn refresh_intruder_attacks(&mut self) {
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListIntruderAttacks {
                project_id: project.id,
            });
        }
    }

    fn known_auth_profile(&self, id: Option<AuthProfileId>) -> Option<AuthProfileId> {
        id.filter(|id| self.auth.profiles.iter().any(|profile| profile.id == *id))
    }

    pub(crate) fn open_repeater_blank(&mut self) {
        self.repeater = RepeaterState::default();
        self.screen = Screen::Repeater;
        self.refresh_saved_requests();
    }

    pub(crate) fn load_saved_request(&mut self, saved: &SavedRequest) {
        let request = &saved.request;
        let (body_text, captured_body) = body_form_fields(&request.body);
        self.repeater = RepeaterState {
            scheme_https: request.scheme.eq_ignore_ascii_case("https"),
            host: request.host.clone(),
            port_text: request.port.to_string(),
            method: request.method.clone(),
            path: request.origin_form.clone(),
            headers_text: headers_form_text(&request.headers),
            body_text,
            captured_body,
            source_body_truncated: false,
            source_exchange_id: None,
            auth_profile_id: self.known_auth_profile(saved.auth_profile_id),
            result: None,
            saved_id: Some(saved.id),
            save_name: String::new(),
            error: None,
        };
        self.screen = Screen::Repeater;
    }

    pub(crate) fn load_repeater_from_exchange(&mut self, detail: &ExchangeDetail) {
        let exchange = &detail.exchange;
        let (body_text, captured_body) = body_form_fields(&exchange.request.body.captured);
        self.repeater = RepeaterState {
            scheme_https: exchange.scheme == "https",
            host: exchange.host.clone(),
            port_text: exchange.port.to_string(),
            method: exchange.request.method.clone(),
            path: exchange.request.target.clone(),
            headers_text: headers_form_text(&exchange.request.headers),
            body_text,
            captured_body,
            source_body_truncated: exchange.request.body.truncated,
            source_exchange_id: Some(exchange.id),
            auth_profile_id: None,
            result: None,
            saved_id: None,
            save_name: String::new(),
            error: None,
        };
        self.screen = Screen::Repeater;
        self.refresh_saved_requests();
    }

    pub(crate) fn load_intruder_attack(&mut self, attack: &IntruderAttack) {
        let Ok(body_text) = String::from_utf8(attack.template.body.clone()) else {
            self.intruder.error =
                Some("Saved attack template body is not valid UTF-8 text.".into());
            return;
        };
        let mut payload_sets: Vec<String> = attack
            .payload_sets
            .iter()
            .map(|set| set.join("\n"))
            .collect();
        if payload_sets.is_empty() {
            payload_sets.push(String::new());
        }
        self.intruder.scheme_https = attack.template.scheme.eq_ignore_ascii_case("https");
        self.intruder.host.clone_from(&attack.template.host);
        self.intruder.port_text = attack.template.port.to_string();
        self.intruder.method.clone_from(&attack.template.method);
        self.intruder.path.clone_from(&attack.template.origin_form);
        self.intruder.headers_text = headers_form_text(&attack.template.headers);
        self.intruder.body_text = body_text;
        self.intruder.mode = attack.mode;
        self.intruder.payload_sets = payload_sets;
        self.intruder.auth_profile_id = self.known_auth_profile(attack.auth_profile_id);
        self.intruder.saved_id = Some(attack.id);
        self.intruder.error = None;
    }

    fn prune_auth_selections(&mut self) {
        let known = |id: AuthProfileId| self.auth.profiles.iter().any(|profile| profile.id == id);
        if self.repeater.auth_profile_id.is_some_and(|id| !known(id)) {
            self.repeater.auth_profile_id = None;
        }
        if self.intruder.auth_profile_id.is_some_and(|id| !known(id)) {
            self.intruder.auth_profile_id = None;
        }
    }

    fn prune_report_template_selection(&mut self) {
        if self
            .report_templates
            .selected_id
            .is_some_and(|id| !self.report_templates.rows.iter().any(|row| row.id == id))
        {
            self.report_templates.selected_id = None;
        }
    }

    fn prune_saved_item_selections(&mut self) {
        if self
            .repeater
            .saved_id
            .is_some_and(|id| !self.saved_requests.iter().any(|saved| saved.id == id))
        {
            self.repeater.saved_id = None;
        }
        if self
            .intruder
            .saved_id
            .is_some_and(|id| !self.intruder_attacks.iter().any(|attack| attack.id == id))
        {
            self.intruder.saved_id = None;
        }
    }

    pub(crate) fn copy_repeater_to_intruder(&mut self) {
        self.intruder.scheme_https = self.repeater.scheme_https;
        self.intruder.host.clone_from(&self.repeater.host);
        self.intruder.port_text.clone_from(&self.repeater.port_text);
        self.intruder.method.clone_from(&self.repeater.method);
        self.intruder.path.clone_from(&self.repeater.path);
        self.intruder
            .headers_text
            .clone_from(&self.repeater.headers_text);
        self.intruder.body_text.clone_from(&self.repeater.body_text);
        self.intruder.auth_profile_id = self.repeater.auth_profile_id;
    }

    pub(crate) fn open_target(&mut self) {
        self.screen = Screen::Target;
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::SiteMap {
                project_id: project.id,
            });
        }
    }

    pub(crate) fn open_findings(&mut self) {
        self.screen = Screen::Findings;
        self.report_templates.error = None;
        if let Some(project) = self.open_project.clone() {
            self.submit(OpRequest::ListFindings {
                project_id: project.id,
                severity: self.findings.severity_filter,
                status: self.findings.status_filter,
            });
            self.submit(OpRequest::ListReportTemplates {
                project_id: project.id,
            });
        }
    }

    /// Submits a frame-metadata load once per WebSocket exchange.
    pub(crate) fn ensure_ws_frames_loaded(&mut self, exchange_id: rustsec_common::RequestId) {
        if self.ws_loaded_for != Some(exchange_id)
            && let Some(project) = self.open_project.clone()
        {
            self.ws_loaded_for = Some(exchange_id);
            self.submit(OpRequest::ListWsFrames {
                project_id: project.id,
                exchange_id,
            });
        }
    }

    pub(crate) fn open_settings(&mut self) {
        self.settings = Some(SettingsDraft {
            config: self.config.clone(),
            error: None,
        });
        self.screen = Screen::Settings;
        self.dialog = Dialog::None;
        self.submit(OpRequest::CaStatus);
    }

    pub(crate) fn open_new_project_dialog(&mut self) {
        self.new_project = NewProjectForm::default();
        self.dialog = Dialog::NewProject;
    }

    pub(crate) fn open_rename_dialog(&mut self, project: &ProjectSummary) {
        self.rename = RenameForm {
            name: project.name.clone(),
            error: None,
            focused: false,
        };
        self.dialog = Dialog::Rename;
    }

    fn process(&mut self) {
        self.drain_events();
        let outcomes = self.ops.as_ref().map(CoreOps::drain).unwrap_or_default();
        for outcome in outcomes {
            self.handle_outcome(outcome);
        }
    }

    fn drain_events(&mut self) {
        loop {
            match self.events.try_recv() {
                Ok(event) => self.record_event(event),
                Err(SubscriptionError::Empty | SubscriptionError::Closed) => break,
                Err(SubscriptionError::Lagged(count)) => {
                    self.push_activity(None, format!("(missed {count} events)"));
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn record_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::ProjectCreated { project_id, name } => {
                self.push_activity(Some(project_id), format!("Project \"{name}\" created"));
            }
            AppEvent::ProjectOpened { project_id, name } => {
                self.push_activity(Some(project_id), format!("Project \"{name}\" opened"));
            }
            AppEvent::ProjectRenamed { project_id, name } => {
                self.push_activity(Some(project_id), format!("Renamed to \"{name}\""));
            }
            AppEvent::ProjectClosed { project_id } => {
                self.push_activity(Some(project_id), "Project closed".to_owned());
            }
            AppEvent::ConfigurationSaved => {
                self.push_activity(None, "Configuration saved".to_owned());
            }
            AppEvent::ProxyStateChanged { project_id, state } => {
                if self.is_active_project(project_id) {
                    self.proxy_state = state;
                }
            }
            AppEvent::ExchangeCaptured {
                project_id,
                summary,
            } => {
                if self.is_active_project(project_id) {
                    self.history.dirty = true;
                    if self.history.offset == 0 && filter_matches(&self.history.filter, &summary) {
                        self.history.rows.insert(0, summary);
                        self.history.rows.truncate(50);
                    }
                }
            }
            AppEvent::ScanProgress {
                project_id,
                run_id,
                checked,
                total,
            } => {
                if self.is_active_project(project_id) && self.target.run_id == Some(run_id) {
                    self.target.scan_checked = checked;
                    self.target.scan_total = total;
                    self.target.scan_running = true;
                }
            }
            AppEvent::ScanFinished {
                project_id,
                run_id,
                error,
            } => {
                if self.is_active_project(project_id) {
                    self.push_activity(Some(project_id), "Scan finished".to_owned());
                    if self.target.run_id == Some(run_id) {
                        self.target.scan_running = false;
                    }
                    if let Some(error) = error {
                        self.set_error(error);
                    }
                }
            }
            AppEvent::IntruderProgress {
                project_id,
                run_id,
                completed,
                total,
            } => {
                if self.is_active_project(project_id) && self.intruder.run_id == Some(run_id) {
                    self.intruder.completed = completed;
                    self.intruder.total = total;
                    self.intruder.running = true;
                }
            }
            AppEvent::IntruderFinished {
                project_id,
                run_id,
                error,
            } => {
                if self.is_active_project(project_id) {
                    self.push_activity(Some(project_id), "Intruder run finished".to_owned());
                    if self.intruder.run_id == Some(run_id) {
                        self.intruder.running = false;
                    }
                    if let Some(error) = error {
                        self.set_error(error);
                    }
                }
            }
            AppEvent::ProxyWarning {
                project_id,
                message,
            } => {
                if self.is_active_project(project_id) {
                    self.proxy_warnings += 1;
                    self.set_error(message);
                }
            }
            AppEvent::InterceptPending {
                project_id,
                request_id: _,
                stage,
            } => {
                if self.is_active_project(project_id) {
                    self.push_activity(
                        Some(project_id),
                        format!("{} paused for review", stage.label()),
                    );
                    self.submit(OpRequest::ListIntercepts { project_id });
                    if self.screen != Screen::Intercept {
                        self.set_success("Live interception is holding a message");
                    }
                }
            }
            AppEvent::InterceptResolved {
                project_id,
                request_id,
            } => {
                if self.is_active_project(project_id) {
                    self.intercept.pending.retain(|row| row.id != request_id);
                    self.refresh_intercept_editor();
                }
            }
            AppEvent::InterceptExpired {
                project_id,
                request_id: _,
                stage,
            } => {
                if self.is_active_project(project_id) {
                    self.push_activity(
                        Some(project_id),
                        format!("{} timed out; forwarded unchanged", stage.label()),
                    );
                }
            }
        }
    }

    fn push_activity(&mut self, project_id: Option<rustsec_common::ProjectId>, text: String) {
        self.activities.push(Activity { project_id, text });
        if self.activities.len() > 100 {
            self.activities.remove(0);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle_outcome(&mut self, outcome: OpOutcome) {
        self.pending = self.pending.saturating_sub(1);
        match outcome {
            OpOutcome::Ready { projects } => {
                self.core_ready = true;
                self.fatal = None;
                self.projects = projects;
                Self::sort_projects(&mut self.projects);
                self.set_success(format!(
                    "Core ready - {} project(s) in the workspace",
                    self.projects.len()
                ));
            }
            OpOutcome::Projects { projects } => {
                self.projects = projects;
                Self::sort_projects(&mut self.projects);
                self.set_success(format!("Loaded {} project(s)", self.projects.len()));
            }
            OpOutcome::Created { project } => {
                Self::upsert_project(&mut self.projects, project.clone());
                self.dialog = Dialog::None;
                self.new_project = NewProjectForm::default();
                self.set_success(format!("Project \"{}\" created", project.name));
            }
            OpOutcome::Opened { project } => {
                self.reset_network_state();
                Self::upsert_project(&mut self.projects, project.clone());
                self.set_success(format!("Opened \"{}\"", project.name));
                let opened_id = project.id;
                self.open_project = Some(project);
                self.screen = Screen::Project;
                self.submit(OpRequest::ListPlugins {
                    project_id: opened_id,
                });
                self.submit(OpRequest::ListAuthProfiles {
                    project_id: opened_id,
                });
                self.submit(OpRequest::ListSavedRequests {
                    project_id: opened_id,
                });
                self.submit(OpRequest::ListIntruderAttacks {
                    project_id: opened_id,
                });
                self.dialog = Dialog::None;
            }
            OpOutcome::Renamed { project } => {
                Self::upsert_project(&mut self.projects, project.clone());
                if let Some(open) = self.open_project.as_mut()
                    && open.id == project.id
                {
                    *open = project.clone();
                }
                self.dialog = Dialog::None;
                self.set_success(format!("Renamed to \"{}\"", project.name));
            }
            OpOutcome::Closed { project_id } => {
                if self
                    .open_project
                    .as_ref()
                    .is_some_and(|project| project.id == project_id)
                {
                    self.open_project = None;
                    self.reset_network_state();
                }
                self.screen = Screen::Launcher;
                self.set_success("Project closed");
            }
            OpOutcome::ConfigSaved { config } => {
                self.config = config.clone();
                if let Some(draft) = self.settings.as_mut() {
                    draft.config = config;
                    draft.error = None;
                }
                self.set_success("Settings saved. Log level changes apply after restart.");
            }
            OpOutcome::ProxyStarted { project_id, addr } => {
                if self.is_active_project(project_id) {
                    self.proxy_state = ProxyState::Running { addr };
                    self.set_success(format!("Proxy listening on {addr}"));
                }
            }
            OpOutcome::ProxyStopped { project_id } => {
                if self.is_active_project(project_id) {
                    self.proxy_state = ProxyState::Stopped;
                    self.proxy_metrics = ProxyMetrics::default();
                    self.set_success("Proxy stopped");
                }
            }
            OpOutcome::ProxyStatus { state, counters } => {
                self.proxy_state = state;
                self.proxy_metrics = counters;
            }
            OpOutcome::Intercepts { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.sync_intercept_pending(rows);
                }
            }
            OpOutcome::InterceptResolved {
                project_id,
                request_id,
                delivered,
            } => {
                if self.is_active_project(project_id) {
                    self.intercept.pending.retain(|row| row.id != request_id);
                    self.refresh_intercept_editor();
                    if delivered {
                        self.set_success("Message released");
                    } else {
                        self.set_error("The connection was already closed; nothing was forwarded");
                    }
                }
            }
            OpOutcome::InterceptsResolved {
                project_id,
                dropped,
                count,
            } => {
                if self.is_active_project(project_id) {
                    if count > 0 {
                        self.intercept.pending.clear();
                        self.intercept.editing = None;
                        self.intercept.body.clear();
                        self.intercept.headers.clear();
                        self.intercept.error = None;
                    }
                    let action = if dropped { "Dropped" } else { "Forwarded" };
                    self.set_success(format!(
                        "{action} {count} paused {}",
                        if count == 1 { "message" } else { "messages" }
                    ));
                }
            }
            OpOutcome::Scope {
                project_id,
                rules,
                allow_private_targets,
            } => {
                if self.is_active_project(project_id) {
                    self.scope.rules = rules;
                    self.scope.allow_private_targets = allow_private_targets;
                }
            }
            OpOutcome::ScopeRuleAdded { project_id, rules } => {
                if self.is_active_project(project_id) {
                    self.scope.rules = rules;
                    self.scope.pattern.clear();
                    self.scope.error = None;
                }
            }
            OpOutcome::ScopeRuleDeleted { project_id, rules } => {
                if self.is_active_project(project_id) {
                    self.scope.rules = rules;
                }
            }
            OpOutcome::PrivateTargetsChanged { project_id, allow } => {
                if self.is_active_project(project_id) {
                    self.scope.allow_private_targets = allow;
                }
            }
            OpOutcome::Exchanges {
                project_id,
                rows,
                offset,
                has_more,
            } => {
                if self.is_active_project(project_id) {
                    self.history.rows = rows;
                    self.history.offset = offset;
                    self.history.has_more = has_more;
                    self.history.dirty = false;
                    self.history.last_refresh = Some(Instant::now());
                }
            }
            OpOutcome::Exchange { project_id, detail } => {
                if self.is_active_project(project_id) {
                    self.selected_exchange = Some(detail);
                    self.screen = Screen::Exchange;
                }
            }
            OpOutcome::CaStatus {
                info,
                interception_enabled,
                certificate_pem,
            } => {
                self.ca_info = info;
                self.ca_cert_pem = certificate_pem;
                self.tls_interception_enabled = interception_enabled;
            }
            OpOutcome::CaGenerated { info } => {
                self.confirm_ca_replace = false;
                self.ca_info = Some(info);
                self.set_success("Local CA generated");
            }
            OpOutcome::TlsInterceptionChanged { enabled } => {
                self.tls_interception_enabled = enabled;
                self.config.security.tls_interception_enabled = enabled;
                self.set_success(if enabled {
                    "TLS interception enabled"
                } else {
                    "TLS interception disabled"
                });
            }
            OpOutcome::IntruderStarted {
                project_id,
                run_id,
                total,
            } => {
                if self.is_active_project(project_id) {
                    self.intruder.run_id = Some(run_id);
                    self.intruder.total = total;
                    self.intruder.completed = 0;
                    self.intruder.running = true;
                    self.intruder.rows.clear();
                    self.intruder.results_loaded_for = None;
                    self.intruder.error = None;
                    self.set_success(format!("Intruder run started ({total} attempts)"));
                }
            }
            OpOutcome::IntruderStatus { status } => {
                if let Some(status) = status {
                    self.intruder.run_id = Some(status.run_id);
                    self.intruder.completed = status.completed;
                    self.intruder.total = status.total;
                    self.intruder.running = status.running;
                }
            }
            OpOutcome::IntruderResults { rows, .. } => {
                self.intruder.rows = rows;
            }
            OpOutcome::SiteMapNodes { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.target.nodes = rows;
                }
            }
            OpOutcome::ScanComplete {
                project_id,
                findings_created,
                ..
            } => {
                if self.is_active_project(project_id) {
                    self.target.scan_running = false;
                    self.set_success(format!(
                        "Passive scan complete: {findings_created} new finding(s)"
                    ));
                }
            }
            OpOutcome::ScanStarted { project_id, run_id } => {
                if self.is_active_project(project_id) {
                    self.target.run_id = Some(run_id);
                    self.target.scan_running = true;
                    self.target.scan_checked = 0;
                    self.target.scan_total = 0;
                }
            }
            OpOutcome::ScanStatus { status } => {
                if let Some(status) = status {
                    self.target.run_id = Some(status.run_id);
                    self.target.scan_checked = status.checked;
                    self.target.scan_total = status.total;
                    self.target.scan_running = status.running;
                }
            }
            OpOutcome::Findings { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.findings.rows = rows;
                }
            }
            OpOutcome::FindingUpdated {
                project_id,
                finding,
            } => {
                if self.is_active_project(project_id) {
                    if let Some(row) = self
                        .findings
                        .rows
                        .iter_mut()
                        .find(|row| row.id == finding.id)
                    {
                        *row = finding.clone();
                    }
                    if self
                        .findings
                        .selected
                        .as_ref()
                        .is_some_and(|s| s.id == finding.id)
                    {
                        self.findings.selected = Some(finding);
                    }
                }
            }
            OpOutcome::Notes { parent, notes, .. } => {
                match parent {
                    NoteParent::Exchange(_) => self.exchange_notes = notes,
                    NoteParent::Finding(_) => self.finding_notes = notes,
                }
                self.notes_loaded_for = Some(parent);
            }
            OpOutcome::NoteAdded {
                project_id, note, ..
            } => {
                if self.is_active_project(project_id) {
                    match note.parent {
                        NoteParent::Exchange(_) => self.exchange_notes.insert(0, note.clone()),
                        NoteParent::Finding(_) => self.finding_notes.insert(0, note.clone()),
                    }
                    self.notes_loaded_for = Some(note.parent);
                    self.note_draft.clear();
                }
            }
            OpOutcome::NoteDeleted {
                project_id,
                note_id,
            } => {
                if self.is_active_project(project_id) {
                    self.exchange_notes.retain(|note| note.id != note_id);
                    self.finding_notes.retain(|note| note.id != note_id);
                }
            }
            OpOutcome::Plugins { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.plugins = rows;
                }
            }
            OpOutcome::PluginImported { project_id, info } => {
                if self.is_active_project(project_id) {
                    self.plugin_path_input.clear();
                    self.plugins.push(info);
                }
            }
            OpOutcome::PluginEnabledChanged { project_id, info } => {
                if self.is_active_project(project_id)
                    && let Some(row) = self.plugins.iter_mut().find(|row| row.id == info.id)
                {
                    *row = info;
                }
            }
            OpOutcome::PluginDeleted {
                project_id,
                plugin_id,
            } => {
                if self.is_active_project(project_id) {
                    self.plugins.retain(|info| info.id != plugin_id);
                }
            }
            OpOutcome::AuthProfiles { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.auth.profiles = rows;
                    self.prune_auth_selections();
                }
            }
            OpOutcome::AuthProfileAdded {
                project_id,
                profile,
            } => {
                if self.is_active_project(project_id) {
                    self.auth.profiles.push(profile);
                    self.auth.name_input.clear();
                    self.auth.headers_input.clear();
                    self.auth.error = None;
                    self.set_success("Auth profile added");
                }
            }
            OpOutcome::AuthProfileDeleted {
                project_id,
                profile_id,
            } => {
                if self.is_active_project(project_id) {
                    self.auth
                        .profiles
                        .retain(|profile| profile.id != profile_id);
                    for saved in &mut self.saved_requests {
                        if saved.auth_profile_id == Some(profile_id) {
                            saved.auth_profile_id = None;
                        }
                    }
                    for attack in &mut self.intruder_attacks {
                        if attack.auth_profile_id == Some(profile_id) {
                            attack.auth_profile_id = None;
                        }
                    }
                    self.prune_auth_selections();
                    self.set_success("Auth profile deleted");
                }
            }
            OpOutcome::SavedRequests { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.saved_requests = rows;
                    self.prune_saved_item_selections();
                }
            }
            OpOutcome::SavedRequestAdded {
                project_id,
                saved_request,
            } => {
                if self.is_active_project(project_id) {
                    self.repeater.saved_id = Some(saved_request.id);
                    self.saved_requests.push(saved_request);
                    self.repeater.save_name.clear();
                    self.repeater.error = None;
                    self.set_success("Saved request added");
                }
            }
            OpOutcome::SavedRequestDeleted {
                project_id,
                saved_request_id,
            } => {
                if self.is_active_project(project_id) {
                    self.saved_requests
                        .retain(|saved| saved.id != saved_request_id);
                    self.prune_saved_item_selections();
                    self.repeater.error = None;
                    self.set_success("Saved request deleted");
                }
            }
            OpOutcome::IntruderAttacks { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.intruder_attacks = rows;
                    self.prune_saved_item_selections();
                }
            }
            OpOutcome::IntruderAttackAdded { project_id, attack } => {
                if self.is_active_project(project_id) {
                    self.intruder.saved_id = Some(attack.id);
                    self.intruder_attacks.push(attack);
                    self.intruder.save_name.clear();
                    self.intruder.error = None;
                    self.set_success("Intruder attack preset added");
                }
            }
            OpOutcome::IntruderAttackDeleted {
                project_id,
                attack_id,
            } => {
                if self.is_active_project(project_id) {
                    self.intruder_attacks
                        .retain(|attack| attack.id != attack_id);
                    self.prune_saved_item_selections();
                    self.intruder.error = None;
                    self.set_success("Intruder attack preset deleted");
                }
            }
            OpOutcome::WsFrames {
                project_id,
                exchange_id,
                frames,
            } => {
                if self.is_active_project(project_id) {
                    self.ws_frames = frames;
                    self.ws_loaded_for = Some(exchange_id);
                }
            }
            OpOutcome::ReportTemplates { project_id, rows } => {
                if self.is_active_project(project_id) {
                    self.report_templates.rows = rows;
                    self.prune_report_template_selection();
                }
            }
            OpOutcome::ReportTemplateAdded {
                project_id,
                template,
            } => {
                if self.is_active_project(project_id) {
                    self.report_templates.selected_id = Some(template.id);
                    self.report_templates.rows.push(template);
                    self.report_templates.name_input.clear();
                    self.report_templates.body_input.clear();
                    self.report_templates.error = None;
                    self.set_success("Report template added");
                }
            }
            OpOutcome::ReportTemplateDeleted {
                project_id,
                template_id,
            } => {
                if self.is_active_project(project_id) {
                    self.report_templates
                        .rows
                        .retain(|template| template.id != template_id);
                    self.prune_report_template_selection();
                    self.set_success("Report template deleted");
                }
            }
            OpOutcome::ReportGenerated {
                project_id,
                path,
                findings_included,
            } => {
                if self.is_active_project(project_id) {
                    self.set_success(format!(
                        "Report written to {} ({findings_included} findings)",
                        path.display()
                    ));
                }
            }
            OpOutcome::RepeaterSent { exchange, .. } => {
                self.repeater.result = Some(exchange);
                self.repeater.error = None;
                self.set_success("Repeater request sent");
            }
            OpOutcome::HistoryCleared {
                project_id,
                removed,
            } => {
                if self.is_active_project(project_id) {
                    self.history.rows.clear();
                    self.history.has_more = false;
                    self.history.offset = 0;
                    self.history.confirm_clear = false;
                    self.set_success(format!("Cleared {removed} exchange(s)"));
                }
            }
            OpOutcome::Failed { message } => {
                if self.dialog == Dialog::NewProject {
                    self.new_project.error = Some(message.clone());
                }
                if self.dialog == Dialog::Rename {
                    self.rename.error = Some(message.clone());
                }
                if let Some(draft) = self.settings.as_mut() {
                    draft.error = Some(message.clone());
                }
                if self.screen == Screen::Auth {
                    self.auth.error = Some(message.clone());
                }
                if self.screen == Screen::Findings {
                    self.report_templates.error = Some(message.clone());
                }
                if self.screen == Screen::Repeater {
                    self.repeater.error = Some(message.clone());
                }
                if self.screen == Screen::Intruder {
                    self.intruder.error = Some(message.clone());
                }
                self.set_error(message);
            }
            OpOutcome::Fatal { message } => {
                self.core_ready = false;
                self.set_error(format!("Core engine failed: {message}"));
                self.fatal = Some(message);
            }
        }
    }

    fn upsert_project(projects: &mut Vec<ProjectSummary>, project: ProjectSummary) {
        projects.retain(|existing| existing.id != project.id);
        projects.push(project);
        Self::sort_projects(projects);
    }

    fn sort_projects(projects: &mut [ProjectSummary]) {
        projects.sort_by(|a, b| {
            let a_time = a.last_opened_at.unwrap_or(a.created_at);
            let b_time = b.last_opened_at.unwrap_or(b.created_at);
            b_time.cmp(&a_time)
        });
    }

    fn sync_theme(&mut self, ctx: &egui::Context) {
        let wanted = self
            .settings
            .as_ref()
            .map_or(self.config.ui.theme, |draft| draft.config.ui.theme);
        if self.applied_theme != Some(wanted) {
            theme::apply_theme(ctx, wanted);
            self.applied_theme = Some(wanted);
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("RUSTSEC")
                    .strong()
                    .size(16.0)
                    .color(theme::ACCENT),
            );
            ui.label(
                RichText::new("SUITE")
                    .small()
                    .color(ui.visuals().weak_text_color()),
            );
            ui.add_space(18.0);
            let projects_active = matches!(self.screen, Screen::Launcher | Screen::Project);
            if ui.selectable_label(projects_active, "Projects").clicked() {
                self.go_projects();
            }
            if ui
                .selectable_label(self.screen == Screen::Settings, "Settings")
                .clicked()
            {
                self.open_settings();
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (color, label) = if self.fatal.is_some() {
                    (theme::ERROR, "CORE OFFLINE")
                } else if self.core_ready {
                    (theme::SUCCESS, "CORE READY")
                } else {
                    (theme::WARNING, "STARTING")
                };
                ui.label(RichText::new(label).small().strong().color(color));
                ui.label(RichText::new("*").size(18.0).color(color));
            });
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let color = match self.status.kind {
                StatusKind::Info => theme::accent(ui),
                StatusKind::Success => theme::SUCCESS,
                StatusKind::Error => theme::ERROR,
            };
            ui.label(RichText::new("*").color(color));
            ui.label(RichText::new(&self.status.message).small());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("LOCAL ONLY - NO TELEMETRY")
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        match self.dialog {
            Dialog::None => {}
            Dialog::NewProject => {
                let mut open = true;
                let window = egui::Window::new("New project")
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, egui::Vec2::ZERO);
                window.show(ctx, |ui| self.new_project_dialog(ui));
                if !open {
                    self.dialog = Dialog::None;
                    self.new_project = NewProjectForm::default();
                }
            }
            Dialog::Rename => {
                let mut open = true;
                let window = egui::Window::new("Rename project")
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, egui::Vec2::ZERO);
                window.show(ctx, |ui| self.rename_dialog(ui));
                if !open {
                    self.dialog = Dialog::None;
                    self.rename = RenameForm::default();
                }
            }
        }
    }

    fn new_project_dialog(&mut self, ui: &mut egui::Ui) {
        if ui.input(|input| input.key_pressed(Key::Escape)) {
            self.dialog = Dialog::None;
            self.new_project = NewProjectForm::default();
            return;
        }
        ui.set_width(420.0);
        widgets::muted(
            ui,
            "Create a local workspace. Nothing leaves this machine in Phase 1.",
        );
        ui.add_space(6.0);
        ui.label("Name");
        let name = ui.add(
            egui::TextEdit::singleline(&mut self.new_project.name)
                .hint_text("e.g. Acme staging")
                .desired_width(f32::INFINITY),
        );
        if !self.new_project.focused {
            name.request_focus();
            self.new_project.focused = true;
        }
        ui.add_space(4.0);
        ui.label("Description");
        ui.add(
            egui::TextEdit::multiline(&mut self.new_project.description)
                .hint_text("Optional notes about scope and authorization")
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        if let Some(error) = &self.new_project.error {
            ui.add_space(4.0);
            ui.colored_label(theme::ERROR, error);
        }
        ui.add_space(12.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let enabled = self.pending == 0 && !self.new_project.name.trim().is_empty();
            let widget = widgets::primary_button_widget(ui, "Create project");
            if ui.add_enabled(enabled, widget).clicked() {
                self.submit_new_project();
            }
            if ui.button("Cancel").clicked() {
                self.dialog = Dialog::None;
                self.new_project = NewProjectForm::default();
            }
        });
        if name.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
            self.submit_new_project();
        }
    }

    fn submit_new_project(&mut self) {
        if self.pending > 0 {
            return;
        }
        let name = self.new_project.name.trim().to_owned();
        let description = self.new_project.description.trim().to_owned();
        if let Err(error) = rustsec_common::normalize_project_name(&name) {
            self.new_project.error = Some(error.to_string());
            return;
        }
        if let Err(error) = rustsec_common::normalize_description(&description) {
            self.new_project.error = Some(error.to_string());
            return;
        }
        self.new_project.error = None;
        self.submit(OpRequest::CreateProject { name, description });
    }

    fn rename_dialog(&mut self, ui: &mut egui::Ui) {
        if ui.input(|input| input.key_pressed(Key::Escape)) {
            self.dialog = Dialog::None;
            self.rename = RenameForm::default();
            return;
        }
        ui.set_width(420.0);
        widgets::muted(ui, "Renaming updates the project database and registry.");
        ui.add_space(6.0);
        ui.label("Name");
        let name =
            ui.add(egui::TextEdit::singleline(&mut self.rename.name).desired_width(f32::INFINITY));
        if !self.rename.focused {
            name.request_focus();
            self.rename.focused = true;
        }
        if let Some(error) = &self.rename.error {
            ui.add_space(4.0);
            ui.colored_label(theme::ERROR, error);
        }
        ui.add_space(12.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let enabled = self.pending == 0 && !self.rename.name.trim().is_empty();
            let widget = widgets::primary_button_widget(ui, "Rename");
            if ui.add_enabled(enabled, widget).clicked() {
                self.submit_rename();
            }
            if ui.button("Cancel").clicked() {
                self.dialog = Dialog::None;
                self.rename = RenameForm::default();
            }
        });
        if name.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
            self.submit_rename();
        }
    }

    fn submit_rename(&mut self) {
        if self.pending > 0 {
            return;
        }
        let Some(project) = self.open_project.as_ref() else {
            self.dialog = Dialog::None;
            return;
        };
        let id = project.id;
        let name = self.rename.name.trim().to_owned();
        if let Err(error) = rustsec_common::normalize_project_name(&name) {
            self.rename.error = Some(error.to_string());
            return;
        }
        self.rename.error = None;
        self.submit(OpRequest::RenameProject { id, name });
    }
}

impl App for SuiteApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.process();
        self.sync_theme(ui.ctx());
        let ctx = ui.ctx().clone();

        let panel_fill = ui.visuals().panel_fill;
        let bar_frame = egui::Frame::NONE
            .fill(panel_fill)
            .inner_margin(egui::Margin {
                left: 18,
                right: 18,
                top: 8,
                bottom: 8,
            });
        egui::Panel::top("top_bar")
            .frame(bar_frame)
            .show(ui, |ui| self.top_bar(ui));

        let status_fill = ui.visuals().extreme_bg_color;
        let status_frame = egui::Frame::NONE
            .fill(status_fill)
            .inner_margin(egui::Margin {
                left: 18,
                right: 18,
                top: 6,
                bottom: 6,
            });
        egui::Panel::bottom("status_bar")
            .frame(status_frame)
            .show(ui, |ui| self.status_bar(ui));

        let central = egui::Frame::NONE
            .fill(panel_fill)
            .inner_margin(egui::Margin {
                left: 28,
                right: 28,
                top: 18,
                bottom: 18,
            });
        egui::CentralPanel::default_margins()
            .frame(central)
            .show(ui, |ui| match self.screen {
                Screen::Launcher => self.launcher(ui),
                Screen::Project => self.project_screen(ui),
                Screen::Settings => self.settings_screen(ui),
                Screen::History => self.history_screen(ui),
                Screen::Scope => self.scope_screen(ui),
                Screen::Auth => self.auth_screen(ui),
                Screen::Exchange => self.exchange_screen(ui),
                Screen::Repeater => self.repeater_screen(ui),
                Screen::Intruder => self.intruder_screen(ui),
                Screen::Intercept => self.intercept_screen(ui),
                Screen::Target => self.target_screen(ui),
                Screen::Findings => self.findings_screen(ui),
            });

        self.dialogs(&ctx);

        if self.pending > 0 {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if self.screen == Screen::Project
            && matches!(self.proxy_state, ProxyState::Running { .. })
            && self.open_project.is_some()
        {
            let due = self
                .last_status_poll
                .is_none_or(|polled| polled.elapsed() >= Duration::from_secs(1));
            if due {
                self.last_status_poll = Some(Instant::now());
                self.submit(OpRequest::ProxyStatus);
                ctx.request_repaint_after(Duration::from_secs(1));
            } else if let Some(polled) = self.last_status_poll {
                // Wake up when the next poll becomes due even if the user is
                // idle (otherwise counters stall until the next input event).
                let remaining = Duration::from_secs(1)
                    .checked_sub(polled.elapsed())
                    .unwrap_or_default();
                ctx.request_repaint_after(remaining.max(Duration::from_millis(50)));
            }
        }
    }
}

fn headers_form_text(headers: &[rustsec_common::HeaderField]) -> String {
    headers
        .iter()
        .map(|header| {
            format!(
                "{}: {}",
                header.name,
                String::from_utf8_lossy(&header.value)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn body_form_fields(body: &[u8]) -> (String, Option<Vec<u8>>) {
    match std::str::from_utf8(body) {
        Ok(text) if !text.contains('\0') => (text.to_owned(), None),
        _ => (String::new(), Some(body.to_vec())),
    }
}

fn filter_matches(filter: &HistoryFilter, summary: &ExchangeSummary) -> bool {
    if let Some(host) = &filter.host
        && !summary
            .host
            .to_ascii_lowercase()
            .contains(&host.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(method) = &filter.method
        && !summary.method.eq_ignore_ascii_case(method)
    {
        return false;
    }
    if let Some(status) = filter.status
        && summary.status != Some(status)
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use rustsec_common::ProjectId;

    fn project(name: &str) -> ProjectSummary {
        ProjectSummary {
            id: ProjectId::generate(),
            name: name.to_owned(),
            description: String::new(),
            path: std::path::PathBuf::from("/tmp/not-used.db"),
            created_at: Utc::now(),
            last_opened_at: None,
        }
    }

    fn app() -> (tempfile::TempDir, SuiteApp) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("config"), dir.path().join("data"));
        let bus = EventBus::new(16);
        let ops = CoreOps::start(paths.clone(), AppConfig::default(), bus.clone()).unwrap();
        (dir, SuiteApp::new(AppConfig::default(), paths, ops, &bus))
    }

    #[test]
    fn outcomes_drive_screens_dialogs_and_status() {
        let (_dir, mut app) = app();
        let project = project("demo");

        app.handle_outcome(OpOutcome::Ready { projects: vec![] });
        assert!(app.core_ready);

        app.open_new_project_dialog();
        assert_eq!(app.dialog, Dialog::NewProject);

        app.handle_outcome(OpOutcome::Created {
            project: project.clone(),
        });
        assert_eq!(app.dialog, Dialog::None);
        assert_eq!(app.projects.len(), 1);
        assert_eq!(app.status.kind, StatusKind::Success);

        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        assert_eq!(app.screen, Screen::Project);
        assert_eq!(app.open_project.as_ref().map(|p| p.id), Some(project.id));

        app.handle_outcome(OpOutcome::Failed {
            message: "boom".to_owned(),
        });
        assert_eq!(app.status.kind, StatusKind::Error);

        app.handle_outcome(OpOutcome::Closed {
            project_id: project.id,
        });
        assert_eq!(app.screen, Screen::Launcher);
        assert!(app.open_project.is_none());
    }

    #[test]
    fn saved_configuration_replaces_live_and_draft_state() {
        let (_dir, mut app) = app();
        app.open_settings();
        let mut changed = app.config.clone();
        changed.ui.theme = Theme::Light;
        app.settings.as_mut().unwrap().config = changed.clone();

        app.handle_outcome(OpOutcome::ConfigSaved {
            config: changed.clone(),
        });

        assert_eq!(app.config, changed);
        assert_eq!(app.settings.as_ref().unwrap().config, changed);
        assert!(app.settings.as_ref().unwrap().error.is_none());
    }

    #[test]
    fn events_fill_the_project_activity_log() {
        let (_dir, mut app) = app();
        let project = project("demo");

        app.record_event(AppEvent::ProjectCreated {
            project_id: project.id,
            name: project.name.clone(),
        });
        app.record_event(AppEvent::ConfigurationSaved);

        assert_eq!(app.activities.len(), 2);
        assert_eq!(app.activities[0].project_id, Some(project.id));
        assert_eq!(app.activities[1].project_id, None);
    }

    #[test]
    fn pending_intercepts_fill_the_editor_and_clear_on_resolution() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let row = PendingIntercept {
            id: RequestId::generate(),
            stage: rustsec_common::InterceptStage::Request,
            scheme: "http".to_owned(),
            host: "example.com".to_owned(),
            port: 80,
            method: "POST".to_owned(),
            target: "/submit".to_owned(),
            status: None,
            headers: vec![rustsec_common::HeaderField {
                name: "X-Test".to_owned(),
                value: b"1".to_vec(),
            }],
            body: b"hello".to_vec(),
        };

        app.handle_outcome(OpOutcome::Intercepts {
            project_id: project.id,
            rows: vec![row.clone()],
        });
        assert_eq!(
            app.intercept.editing.as_ref().map(|row| row.id),
            Some(row.id)
        );
        assert_eq!(app.intercept.method, "POST");
        assert_eq!(app.intercept.target, "/submit");
        assert_eq!(app.intercept.headers, "X-Test: 1");
        assert_eq!(app.intercept.body, "hello");

        app.record_event(AppEvent::InterceptResolved {
            project_id: project.id,
            request_id: row.id,
        });
        assert_eq!(app.intercept.pending.len(), 0);
        assert!(app.intercept.editing.is_none());
    }

    fn rule(pattern: &str) -> ScopeRule {
        ScopeRule {
            id: rustsec_common::ScopeRuleId::generate(),
            spec: rustsec_common::ScopeSpec::parse(pattern, ScopeKind::Include).unwrap(),
            created_at: Utc::now(),
        }
    }

    fn summary(method: &str, status: u16) -> ExchangeSummary {
        ExchangeSummary {
            id: rustsec_common::RequestId::generate(),
            started_at: Utc::now(),
            method: method.to_owned(),
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            target: "/".into(),
            status: Some(status),
            duration: Duration::from_millis(3),
            bytes_sent: 10,
            bytes_received: 20,
            scope: rustsec_common::ScopeStatus::InScope,
            truncated: false,
            error: None,
        }
    }

    fn detail_fixture() -> ExchangeDetail {
        use rustsec_common::{
            BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming,
            HeaderField, HttpVersion,
        };
        let empty = || BodyRef {
            captured: Vec::new(),
            observed_len: 0,
            truncated: false,
            sha256: [0; 32],
        };
        ExchangeDetail {
            exchange: CapturedExchange {
                id: rustsec_common::RequestId::generate(),
                started_at: Utc::now(),
                source: rustsec_common::TrafficSource::Proxy,
                scope: rustsec_common::ScopeStatus::InScope,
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
                response: Some(CapturedResponse {
                    raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                    status: Some(200),
                    version: Some(HttpVersion::Http11),
                    headers: Vec::new(),
                    body: empty(),
                }),
                timing: ExchangeTiming {
                    duration: Duration::from_millis(3),
                    connect: None,
                    ttfb: None,
                },
                bytes_sent: 10,
                bytes_received: 20,
                error: None,
            },
            request_preview_truncated: false,
            response_preview_truncated: false,
        }
    }

    #[test]
    fn proxy_scope_and_history_outcomes_update_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.handle_outcome(OpOutcome::ProxyStarted {
            project_id: project.id,
            addr: "127.0.0.1:8080".parse().unwrap(),
        });
        assert!(matches!(app.proxy_state, ProxyState::Running { .. }));

        app.handle_outcome(OpOutcome::ScopeRuleAdded {
            project_id: project.id,
            rules: vec![rule("example.com")],
        });
        assert_eq!(app.scope.rules.len(), 1);

        app.handle_outcome(OpOutcome::Exchanges {
            project_id: project.id,
            rows: vec![summary("GET", 200)],
            offset: 0,
            has_more: true,
        });
        assert_eq!(app.history.rows.len(), 1);
        assert!(app.history.has_more);

        app.handle_outcome(OpOutcome::Exchange {
            project_id: project.id,
            detail: Box::new(detail_fixture()),
        });
        assert_eq!(app.screen, Screen::Exchange);
        assert!(app.selected_exchange.is_some());
    }

    #[test]
    fn closing_the_project_resets_network_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.handle_outcome(OpOutcome::ProxyStarted {
            project_id: project.id,
            addr: "127.0.0.1:8080".parse().unwrap(),
        });
        app.handle_outcome(OpOutcome::Closed {
            project_id: project.id,
        });
        assert_eq!(app.screen, Screen::Launcher);
        assert!(matches!(app.proxy_state, ProxyState::Stopped));
        assert!(app.history.rows.is_empty(), "history should be cleared");
        assert!(app.scope.rules.is_empty(), "scope should be cleared");
    }

    #[test]
    fn auth_profile_outcomes_update_list_and_prune_selections() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });

        let profile = AuthProfile {
            id: AuthProfileId::generate(),
            name: "staging".into(),
            headers: vec![rustsec_common::HeaderField {
                name: "Authorization".into(),
                value: b"Bearer t".to_vec(),
            }],
            created_at: Utc::now(),
        };
        app.handle_outcome(OpOutcome::AuthProfiles {
            project_id: project.id,
            rows: vec![profile.clone()],
        });
        assert_eq!(app.auth.profiles, vec![profile.clone()]);
        app.repeater.auth_profile_id = Some(profile.id);
        app.intruder.auth_profile_id = Some(profile.id);
        app.copy_repeater_to_intruder();
        assert_eq!(app.intruder.auth_profile_id, Some(profile.id));

        app.handle_outcome(OpOutcome::AuthProfileDeleted {
            project_id: project.id,
            profile_id: profile.id,
        });
        assert_eq!(app.auth.profiles, []);
        assert!(app.repeater.auth_profile_id.is_none());
        assert!(app.intruder.auth_profile_id.is_none());

        app.auth.name_input = "staging".into();
        app.auth.headers_input = "Authorization: Bearer t".into();
        app.handle_outcome(OpOutcome::AuthProfileAdded {
            project_id: project.id,
            profile: profile.clone(),
        });
        assert_eq!(app.auth.profiles, vec![profile]);
        assert_eq!(app.auth.name_input, "");
        assert_eq!(app.auth.headers_input, "");

        app.screen = Screen::Auth;
        app.handle_outcome(OpOutcome::Failed {
            message: "bad profile".into(),
        });
        assert_eq!(app.auth.error.as_deref(), Some("bad profile"));
    }

    #[test]
    fn exchange_events_mark_history_dirty_and_status() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.record_event(AppEvent::ExchangeCaptured {
            project_id: project.id,
            summary: summary("GET", 200),
        });
        assert!(app.history.dirty);
    }

    #[test]
    fn ca_outcomes_update_settings_state() {
        let (_dir, mut app) = app();
        let info = CaInfo {
            fingerprint: "ab".repeat(32),
            created_at: Utc::now(),
        };
        app.handle_outcome(OpOutcome::CaStatus {
            info: Some(info.clone()),
            interception_enabled: false,
            certificate_pem: Some("PEM".into()),
        });
        assert_eq!(app.ca_info, Some(info));
        assert_eq!(app.ca_cert_pem.as_deref(), Some("PEM"));
        assert!(!app.tls_interception_enabled);

        app.handle_outcome(OpOutcome::TlsInterceptionChanged { enabled: true });
        assert!(app.tls_interception_enabled);
        assert!(app.config.security.tls_interception_enabled);
    }

    #[test]
    fn loading_an_exchange_fills_the_repeater() {
        let (_dir, mut app) = app();
        let mut detail = detail_fixture();
        detail.exchange.request.body.captured = b"hello body".to_vec();
        detail.exchange.request.body.observed_len = 10;
        app.load_repeater_from_exchange(&detail);
        assert_eq!(app.screen, Screen::Repeater);
        assert_eq!(app.repeater.method, "GET");
        assert_eq!(app.repeater.host, "example.com");
        assert_eq!(app.repeater.port_text, "80");
        assert_eq!(app.repeater.path, "/");
        assert!(app.repeater.headers_text.contains("Host: example.com"));
        assert_eq!(app.repeater.body_text, "hello body");
    }

    #[test]
    fn intruder_events_and_copy_update_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.repeater.host = "api.example.com".into();
        app.repeater.path = "/x/{{payload}}".into();
        app.copy_repeater_to_intruder();
        assert_eq!(app.intruder.host, "api.example.com");
        assert_eq!(app.intruder.path, "/x/{{payload}}");

        let run_id = rustsec_common::IntruderRunId::generate();
        app.handle_outcome(OpOutcome::IntruderStarted {
            project_id: project.id,
            run_id,
            total: 3,
        });
        assert!(app.intruder.running);
        app.record_event(AppEvent::IntruderProgress {
            project_id: project.id,
            run_id,
            completed: 2,
            total: 3,
        });
        assert_eq!(app.intruder.completed, 2);

        app.handle_outcome(OpOutcome::IntruderResults {
            project_id: project.id,
            run_id,
            rows: vec![rustsec_common::IntruderResultSummary {
                exchange_id: None,
                payloads: vec!["a".into()],
                status: Some(200),
                response_length: 5,
                duration_ms: 3,
                error: None,
            }],
        });
        assert_eq!(app.intruder.rows.len(), 1);
    }

    #[test]
    fn scanner_outcomes_update_target_and_findings_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });

        app.handle_outcome(OpOutcome::SiteMapNodes {
            project_id: project.id,
            rows: vec![rustsec_common::SiteMapNode {
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                path: "/login".into(),
                exchange_count: 3,
                last_seen: Utc::now(),
                last_status: Some(200),
            }],
        });
        assert_eq!(app.target.nodes.len(), 1);
        assert_eq!(app.target.nodes[0].exchange_count, 3);

        let finding = rustsec_common::Finding {
            id: rustsec_common::FindingId::generate(),
            check_id: "missing-hsts".into(),
            title: "Missing HSTS".into(),
            severity: rustsec_common::Severity::Medium,
            status: rustsec_common::FindingStatus::Open,
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            path: "/login".into(),
            exchange_id: None,
            evidence: "absent".into(),
            created_at: Utc::now(),
        };
        app.handle_outcome(OpOutcome::Findings {
            project_id: project.id,
            rows: vec![finding.clone()],
        });
        assert_eq!(app.findings.rows.len(), 1);

        let mut acked = finding.clone();
        acked.status = rustsec_common::FindingStatus::Acknowledged;
        app.handle_outcome(OpOutcome::FindingUpdated {
            project_id: project.id,
            finding: acked,
        });
        assert_eq!(
            app.findings.rows[0].status,
            rustsec_common::FindingStatus::Acknowledged
        );
    }

    #[test]
    fn notes_outcomes_fill_and_trim_lists() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let parent = rustsec_common::NoteParent::Exchange(rustsec_common::RequestId::generate());
        let note = rustsec_common::Note {
            id: rustsec_common::NoteId::generate(),
            parent,
            body: "looks fine".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        app.handle_outcome(OpOutcome::Notes {
            project_id: project.id,
            parent,
            notes: vec![note.clone()],
        });
        assert_eq!(app.exchange_notes.len(), 1);
        assert_eq!(app.notes_loaded_for, Some(parent));

        app.handle_outcome(OpOutcome::NoteDeleted {
            project_id: project.id,
            note_id: note.id,
        });
        assert!(app.exchange_notes.is_empty(), "note should be removed");
    }

    #[test]
    fn ws_frames_outcome_fills_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.handle_outcome(OpOutcome::WsFrames {
            project_id: project.id,
            exchange_id: rustsec_common::RequestId::generate(),
            frames: vec![rustsec_common::WsFrameSummary {
                direction: rustsec_common::WsDirection::Client,
                opcode: 1,
                payload_len: 5,
                masked: true,
                fin: true,
                created_at: Utc::now(),
            }],
        });
        assert_eq!(app.ws_frames.len(), 1);
        assert_eq!(app.ws_frames[0].opcode, 1);
    }

    #[test]
    fn plugin_outcomes_update_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let info = rustsec_common::PluginInfo {
            id: rustsec_common::PluginId::generate(),
            name: "headers".into(),
            hook: rustsec_common::PluginHook::TransformRequestHeaders,
            filename: "headers.wasm".into(),
            enabled: true,
            created_at: Utc::now(),
        };
        app.handle_outcome(OpOutcome::Plugins {
            project_id: project.id,
            rows: vec![info.clone()],
        });
        assert_eq!(app.plugins.len(), 1);

        let mut disabled = info.clone();
        disabled.enabled = false;
        app.handle_outcome(OpOutcome::PluginEnabledChanged {
            project_id: project.id,
            info: disabled,
        });
        assert!(!app.plugins[0].enabled);

        app.handle_outcome(OpOutcome::PluginDeleted {
            project_id: project.id,
            plugin_id: info.id,
        });
        assert!(app.plugins.is_empty(), "plugin should be removed");
    }

    #[test]
    fn report_template_outcomes_update_list_selection_and_errors() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let first = rustsec_common::ReportTemplate {
            id: rustsec_common::ReportTemplateId::generate(),
            name: "Client".into(),
            body: "<p>{{findings}}</p>".into(),
            created_at: Utc::now(),
        };
        let second = rustsec_common::ReportTemplate {
            id: rustsec_common::ReportTemplateId::generate(),
            name: "Internal".into(),
            body: "<h1>{{project_name}}</h1>{{findings}}".into(),
            created_at: Utc::now(),
        };

        app.report_templates.selected_id = Some(first.id);
        app.handle_outcome(OpOutcome::ReportTemplates {
            project_id: project.id,
            rows: vec![first.clone()],
        });
        assert_eq!(app.report_templates.rows, vec![first.clone()]);
        assert_eq!(app.report_templates.selected_id, Some(first.id));

        app.report_templates.name_input = "Internal".into();
        app.report_templates.body_input = second.body.clone();
        app.handle_outcome(OpOutcome::ReportTemplateAdded {
            project_id: project.id,
            template: second.clone(),
        });
        assert_eq!(app.report_templates.rows.len(), 2);
        assert!(app.report_templates.rows.contains(&second));
        assert_eq!(app.report_templates.selected_id, Some(second.id));
        assert_eq!(app.report_templates.name_input, "");
        assert_eq!(app.report_templates.body_input, "");
        assert!(app.report_templates.error.is_none());

        app.screen = Screen::Findings;
        app.handle_outcome(OpOutcome::Failed {
            message: "bad template".into(),
        });
        assert_eq!(app.report_templates.error.as_deref(), Some("bad template"));

        app.handle_outcome(OpOutcome::ReportTemplateDeleted {
            project_id: project.id,
            template_id: second.id,
        });
        assert_eq!(app.report_templates.rows, vec![first]);
        assert_eq!(app.report_templates.selected_id, None);
    }

    #[test]
    fn project_close_clears_report_template_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        app.report_templates.rows = vec![rustsec_common::ReportTemplate {
            id: rustsec_common::ReportTemplateId::generate(),
            name: "Client".into(),
            body: "<p>{{findings}}</p>".into(),
            created_at: Utc::now(),
        }];
        app.report_templates.selected_id = Some(app.report_templates.rows[0].id);
        app.report_templates.name_input = "draft".into();
        app.report_templates.body_input = "draft".into();
        app.report_templates.error = Some("draft error".into());

        app.handle_outcome(OpOutcome::Closed {
            project_id: project.id,
        });

        assert!(
            app.report_templates.rows.is_empty(),
            "report templates should be cleared"
        );
        assert!(app.report_templates.selected_id.is_none());
        assert_eq!(app.report_templates.name_input, "");
        assert_eq!(app.report_templates.body_input, "");
        assert!(app.report_templates.error.is_none());
    }

    fn saved_request(
        name: &str,
        body: Vec<u8>,
        auth_profile_id: Option<AuthProfileId>,
    ) -> rustsec_common::SavedRequest {
        rustsec_common::SavedRequest {
            id: rustsec_common::SavedRequestId::generate(),
            name: name.into(),
            request: rustsec_common::DirectRequest {
                scheme: "https".into(),
                host: "api.example.com".into(),
                port: 8443,
                method: "POST".into(),
                origin_form: "/login".into(),
                headers: vec![rustsec_common::HeaderField {
                    name: "X-Test".into(),
                    value: b"one".to_vec(),
                }],
                body,
            },
            auth_profile_id,
            created_at: Utc::now(),
        }
    }

    fn intruder_attack(
        name: &str,
        auth_profile_id: Option<AuthProfileId>,
    ) -> rustsec_common::IntruderAttack {
        rustsec_common::IntruderAttack {
            id: rustsec_common::IntruderAttackId::generate(),
            name: name.into(),
            template: rustsec_common::DirectRequest {
                scheme: "https".into(),
                host: "api.example.com".into(),
                port: 8443,
                method: "POST".into(),
                origin_form: "/item/{{payload}}".into(),
                headers: vec![rustsec_common::HeaderField {
                    name: "X-Test".into(),
                    value: b"one".to_vec(),
                }],
                body: b"name={{payload}}".to_vec(),
            },
            mode: rustsec_common::IntruderMode::Sniper,
            payload_sets: vec![vec!["alice".into(), "bob".into()]],
            auth_profile_id,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn saved_request_outcomes_update_list_selection_and_errors() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let first = saved_request("login", b"hello".to_vec(), None);
        app.repeater.save_name = "draft".into();
        app.handle_outcome(OpOutcome::SavedRequests {
            project_id: project.id,
            rows: vec![first.clone()],
        });
        assert_eq!(app.saved_requests, vec![first.clone()]);

        let second = saved_request("search", b"world".to_vec(), None);
        app.repeater.save_name = "search".into();
        app.repeater.error = Some("old error".into());
        app.handle_outcome(OpOutcome::SavedRequestAdded {
            project_id: project.id,
            saved_request: second.clone(),
        });
        assert_eq!(app.saved_requests.len(), 2);
        assert!(app.saved_requests.contains(&second));
        assert_eq!(app.repeater.saved_id, Some(second.id));
        assert_eq!(app.repeater.save_name, "");
        assert!(app.repeater.error.is_none());
        assert_eq!(app.status.kind, StatusKind::Success);

        app.screen = Screen::Repeater;
        app.handle_outcome(OpOutcome::Failed {
            message: "a saved request with that name already exists".into(),
        });
        assert_eq!(
            app.repeater.error.as_deref(),
            Some("a saved request with that name already exists")
        );

        app.handle_outcome(OpOutcome::SavedRequestDeleted {
            project_id: project.id,
            saved_request_id: second.id,
        });
        assert_eq!(app.saved_requests, vec![first.clone()]);
        assert_eq!(app.repeater.saved_id, None);

        app.repeater.saved_id = Some(second.id);
        app.handle_outcome(OpOutcome::SavedRequests {
            project_id: project.id,
            rows: vec![first],
        });
        assert_eq!(app.repeater.saved_id, None);
    }

    #[test]
    fn intruder_attack_outcomes_update_list_selection_and_errors() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let first = intruder_attack("cors", None);
        app.intruder.save_name = "draft".into();
        app.handle_outcome(OpOutcome::IntruderAttacks {
            project_id: project.id,
            rows: vec![first.clone()],
        });
        assert_eq!(app.intruder_attacks, vec![first.clone()]);

        let second = intruder_attack("login", None);
        app.intruder.save_name = "login".into();
        app.intruder.error = Some("old error".into());
        app.handle_outcome(OpOutcome::IntruderAttackAdded {
            project_id: project.id,
            attack: second.clone(),
        });
        assert_eq!(app.intruder_attacks.len(), 2);
        assert!(app.intruder_attacks.contains(&second));
        assert_eq!(app.intruder.saved_id, Some(second.id));
        assert_eq!(app.intruder.save_name, "");
        assert!(app.intruder.error.is_none());
        assert_eq!(app.status.kind, StatusKind::Success);

        app.screen = Screen::Intruder;
        app.handle_outcome(OpOutcome::Failed {
            message: "an intruder attack with that name already exists".into(),
        });
        assert_eq!(
            app.intruder.error.as_deref(),
            Some("an intruder attack with that name already exists")
        );

        app.handle_outcome(OpOutcome::IntruderAttackDeleted {
            project_id: project.id,
            attack_id: second.id,
        });
        assert_eq!(app.intruder_attacks, vec![first.clone()]);
        assert_eq!(app.intruder.saved_id, None);

        app.intruder.saved_id = Some(second.id);
        app.handle_outcome(OpOutcome::IntruderAttacks {
            project_id: project.id,
            rows: vec![first],
        });
        assert_eq!(app.intruder.saved_id, None);
    }

    #[test]
    fn deleting_an_auth_profile_clears_saved_references() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let profile_id = AuthProfileId::generate();
        let mut saved = saved_request("login", b"hello".to_vec(), Some(profile_id));
        let saved_id = saved.id;
        saved.auth_profile_id = Some(profile_id);
        let attack = intruder_attack("fuzz", Some(profile_id));
        let attack_id = attack.id;
        app.saved_requests = vec![saved];
        app.intruder_attacks = vec![attack];
        app.repeater.auth_profile_id = Some(profile_id);
        app.intruder.auth_profile_id = Some(profile_id);
        app.repeater.saved_id = Some(saved_id);
        app.intruder.saved_id = Some(attack_id);

        app.handle_outcome(OpOutcome::AuthProfileDeleted {
            project_id: project.id,
            profile_id,
        });

        assert!(app.saved_requests[0].auth_profile_id.is_none());
        assert!(app.intruder_attacks[0].auth_profile_id.is_none());
        assert!(app.repeater.auth_profile_id.is_none());
        assert!(app.intruder.auth_profile_id.is_none());
    }

    #[test]
    fn project_close_clears_saved_item_state() {
        let (_dir, mut app) = app();
        let project = project("demo");
        app.handle_outcome(OpOutcome::Opened {
            project: project.clone(),
        });
        let saved = saved_request("login", b"hello".to_vec(), None);
        let attack = intruder_attack("fuzz", None);
        app.saved_requests = vec![saved];
        app.intruder_attacks = vec![attack];
        app.repeater.saved_id = Some(app.saved_requests[0].id);
        app.repeater.save_name = "draft".into();
        app.repeater.error = Some("error".into());
        app.intruder.saved_id = Some(app.intruder_attacks[0].id);
        app.intruder.save_name = "draft".into();
        app.intruder.error = Some("error".into());

        app.handle_outcome(OpOutcome::Closed {
            project_id: project.id,
        });

        assert_eq!(
            app.saved_requests,
            Vec::new(),
            "saved requests should be cleared"
        );
        assert_eq!(
            app.intruder_attacks,
            Vec::new(),
            "attack presets should be cleared"
        );
        assert!(app.repeater.saved_id.is_none());
        assert_eq!(app.repeater.save_name, "");
        assert!(app.repeater.error.is_none());
        assert!(app.intruder.saved_id.is_none());
        assert_eq!(app.intruder.save_name, "");
        assert!(app.intruder.error.is_none());
    }

    #[test]
    fn loading_saved_items_fills_the_forms() {
        let (_dir, mut app) = app();
        let profile = AuthProfile {
            id: AuthProfileId::generate(),
            name: "staging".into(),
            headers: Vec::new(),
            created_at: Utc::now(),
        };
        app.auth.profiles = vec![profile.clone()];

        let binary = saved_request("binary", vec![0x00, 0xff], Some(profile.id));
        app.load_saved_request(&binary);
        assert_eq!(app.repeater.saved_id, Some(binary.id));
        assert!(app.repeater.scheme_https);
        assert_eq!(app.repeater.host, "api.example.com");
        assert_eq!(app.repeater.port_text, "8443");
        assert_eq!(app.repeater.method, "POST");
        assert_eq!(app.repeater.path, "/login");
        assert_eq!(app.repeater.headers_text, "X-Test: one");
        assert_eq!(app.repeater.body_text, "");
        assert_eq!(
            app.repeater.captured_body.as_deref(),
            Some(&[0x00, 0xff][..])
        );
        assert_eq!(app.repeater.auth_profile_id, Some(profile.id));
        assert!(app.repeater.result.is_none());

        let text = saved_request("text", b"hello".to_vec(), Some(AuthProfileId::generate()));
        app.load_saved_request(&text);
        assert_eq!(app.repeater.saved_id, Some(text.id));
        assert_eq!(app.repeater.body_text, "hello");
        assert!(app.repeater.captured_body.is_none());
        assert!(app.repeater.auth_profile_id.is_none());

        let attack = intruder_attack("fuzz", Some(profile.id));
        app.load_intruder_attack(&attack);
        assert_eq!(app.intruder.saved_id, Some(attack.id));
        assert!(app.intruder.scheme_https);
        assert_eq!(app.intruder.path, "/item/{{payload}}");
        assert_eq!(app.intruder.headers_text, "X-Test: one");
        assert_eq!(app.intruder.body_text, "name={{payload}}");
        assert_eq!(app.intruder.mode, rustsec_common::IntruderMode::Sniper);
        assert_eq!(app.intruder.payload_sets, vec!["alice\nbob"]);
        assert_eq!(app.intruder.auth_profile_id, Some(profile.id));
        assert_eq!(app.screen, Screen::Repeater);

        let saved_id = app.intruder.saved_id;
        app.intruder.save_name = "keep".into();
        let mut invalid = intruder_attack("binary-template", None);
        invalid.template.body = vec![0xff, 0xfe];
        app.load_intruder_attack(&invalid);
        assert_eq!(app.intruder.saved_id, saved_id);
        assert_eq!(app.intruder.save_name, "keep");
        assert!(
            app.intruder
                .error
                .as_deref()
                .is_some_and(|error| error.contains("UTF-8"))
        );
    }
}
