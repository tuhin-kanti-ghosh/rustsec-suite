//! Application shell: state machine, worker bridge, and window chrome.

use std::time::Duration;

use eframe::App;
use egui::{Align, Align2, Key, Layout, RichText};
use rustsec_common::ProjectSummary;
use rustsec_configuration::{AppConfig, AppPaths, Theme};
use rustsec_core::{CoreOps, OpOutcome, OpRequest, SubmitError};
use rustsec_event_system::{AppEvent, EventBus, EventSubscription, SubscriptionError};

use crate::{theme, widgets};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Screen {
    Launcher,
    Project,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialog {
    None,
    NewProject,
    Rename,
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

#[derive(Debug)]
pub(crate) struct SettingsDraft {
    pub(crate) config: AppConfig,
    pub(crate) error: Option<String>,
}

/// The eframe application. It owns the worker handle so closing the window also
/// stops the core thread.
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
    applied_theme: Option<Theme>,
}

impl SuiteApp {
    #[must_use]
    pub fn new(config: AppConfig, paths: AppPaths, ops: CoreOps, events: &EventBus) -> Self {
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

    pub(crate) fn open_settings(&mut self) {
        self.settings = Some(SettingsDraft {
            config: self.config.clone(),
            error: None,
        });
        self.screen = Screen::Settings;
        self.dialog = Dialog::None;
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
        }
    }

    fn push_activity(&mut self, project_id: Option<rustsec_common::ProjectId>, text: String) {
        self.activities.push(Activity { project_id, text });
        if self.activities.len() > 100 {
            self.activities.remove(0);
        }
    }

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
                Self::upsert_project(&mut self.projects, project.clone());
                self.set_success(format!("Opened \"{}\"", project.name));
                self.open_project = Some(project);
                self.screen = Screen::Project;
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
            });

        self.dialogs(&ctx);

        if self.pending > 0 {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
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
}
