//! Shared notes section for exchange and finding detail screens.

use egui::{Align, Layout, RichText};
use rustsec_common::{Note, NoteId, NoteParent};
use rustsec_core::OpRequest;

use crate::{SuiteApp, widgets};

impl SuiteApp {
    /// Renders the notes list + editor for one parent and submits
    /// add/delete through core ops. `notes` is a caller-owned snapshot so
    /// the section can borrow `self` mutably for submissions.
    pub(crate) fn notes_section(
        &mut self,
        ui: &mut egui::Ui,
        project_id: rustsec_common::ProjectId,
        parent: NoteParent,
        notes: &[Note],
    ) {
        ui.label(RichText::new("Notes").strong());
        ui.add_space(4.0);
        if notes.is_empty() {
            widgets::mono_muted(ui, "No notes yet.");
        } else {
            let mut delete_id: Option<NoteId> = None;
            for note in notes {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        widgets::mono_muted(
                            ui,
                            note.created_at.format("%Y-%m-%d %H:%M").to_string(),
                        );
                        ui.label(RichText::new(&note.body).small());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Delete").clicked() {
                            delete_id = Some(note.id);
                        }
                    });
                });
            }
            if let Some(note_id) = delete_id {
                self.submit(OpRequest::DeleteNote {
                    project_id,
                    note_id,
                });
            }
        }
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.note_draft)
                .hint_text("Add a note…")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        let can_add = !self.note_draft.trim().is_empty() && self.pending == 0;
        if widgets::primary_button(ui, "Add note").clicked() && can_add {
            self.submit(OpRequest::AddNote {
                project_id,
                parent,
                body: self.note_draft.trim().to_owned(),
            });
        }
    }

    /// Ensures notes for `parent` are loaded (submits once per parent).
    pub(crate) fn ensure_notes_loaded(&mut self, parent: NoteParent) {
        if self.notes_loaded_for != Some(parent)
            && let Some(project) = self.open_project.clone()
        {
            self.notes_loaded_for = Some(parent);
            self.submit(OpRequest::ListNotes {
                project_id: project.id,
                parent,
            });
        }
    }
}
