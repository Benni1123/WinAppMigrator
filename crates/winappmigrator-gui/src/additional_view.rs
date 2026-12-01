//! Additional-folder suggestions are explicitly reviewed and bound to the current source/app/profile.
use super::*;
use winappmigrator_core::additional_data::{DataFolderCandidate, find_additional_data};

#[derive(Default)]
pub(crate) struct AdditionalState {
    take_all: bool,
    groups: Vec<DataGroup>,
    receiver: Option<Receiver<DataMessage>>,
    monitor: Option<ScanMonitor>,
    scope: String,
    status: String,
}

struct DataGroup {
    key: String,
    name: String,
    error: Option<String>,
    candidates: Vec<(DataFolderCandidate, bool)>,
}

enum DataMessage {
    Group(DataGroup),
    Status(String),
    Finished,
}

impl AdditionalState {
    pub(crate) fn searching(&self) -> bool {
        self.receiver.is_some()
    }

    pub(crate) fn take_all(&self) -> bool {
        self.take_all
    }
    pub(crate) fn set_take_all(&mut self, take_all: bool) {
        self.take_all = take_all;
    }
}

pub(crate) fn app_key(app: &InstalledApp) -> String {
    format!(
        "{:?}|{}|{}",
        app.owner_profile, app.registry_source_path, app.display_name
    )
}

impl WinAppMigratorApp {
    fn additional_scope(&self) -> String {
        let apps: Vec<String> = if self.batch.selected.is_empty() {
            self.selected_app().map(app_key).into_iter().collect()
        } else {
            self.batch
                .selected
                .iter()
                .filter_map(|index| self.apps.get(*index))
                .map(app_key)
                .collect()
        };
        let profile = if self.batch.selected.is_empty() {
            self.profile_choice()
        } else {
            ProfileChoice::Default
        };
        format!("{:?}|{profile:?}|{apps:?}", self.scan_source)
    }

    pub(crate) fn clear_additional_data(&mut self) {
        if let Some(monitor) = &self.additional.monitor {
            monitor.cancel();
        }
        self.additional = AdditionalState::default();
    }

    pub(crate) fn selected_additional_groups(&self) -> BTreeMap<String, Vec<DataFolderCandidate>> {
        if self.additional.scope != self.additional_scope() {
            return BTreeMap::new();
        }
        self.additional
            .groups
            .iter()
            .map(|group| {
                (
                    group.key.clone(),
                    group
                        .candidates
                        .iter()
                        .filter(|(_, checked)| *checked)
                        .map(|(candidate, _)| candidate.clone())
                        .collect(),
                )
            })
            .collect()
    }

    pub(crate) fn selected_additional_data(&self, app: &InstalledApp) -> Vec<DataFolderCandidate> {
        self.selected_additional_groups()
            .remove(&app_key(app))
            .unwrap_or_default()
    }

    pub(crate) fn draw_additional_data(&mut self, ui: &mut egui::Ui, batch: bool) {
        let running = self.additional.searching();
        let enabled = !self.is_building();
        ui.add_space(8.0);
        let changed_take_all = ui
            .add_enabled(
                enabled,
                egui::Checkbox::new(&mut self.additional.take_all, t!("app-additional-take-all")),
            )
            .changed();
        if changed_take_all {
            for group in &mut self.additional.groups {
                for (_, checked) in &mut group.candidates {
                    *checked = self.additional.take_all;
                }
            }
            self.batch.confirmed = false;
        }
        if ui
            .add_enabled(
                enabled && !running && self.picker_receiver.is_none(),
                egui::Button::new(t!("app-additional-search")),
            )
            .clicked()
        {
            self.start_additional_search(batch);
        }
        if running {
            ui.spinner();
            if ui.button(t!("app-additional-cancel")).clicked() {
                self.clear_additional_data();
            }
        }
        if !self.additional.status.is_empty() {
            ui.label(&self.additional.status);
        }
        if !self.additional.groups.is_empty() {
            ui.label(t!("app-additional-hint"));
        }
        let mut changed = false;
        for group in &mut self.additional.groups {
            ui.strong(&group.name);
            if let Some(error) = &group.error {
                ui.label(error);
                continue;
            }
            if group.candidates.is_empty() {
                ui.label(t!("app-additional-none"));
            }
            for (candidate, checked) in &mut group.candidates {
                let label = candidate.path.display().to_string();
                if ui
                    .add_enabled(enabled, egui::Checkbox::new(checked, &label))
                    .changed()
                {
                    changed = true;
                }
                ui.label(t!(
                    "app-additional-size",
                    files = candidate.file_count,
                    size = winappmigrator_core::size_text(candidate.total_bytes)
                ));
                if !candidate.measured_all {
                    ui.label(t!("app-additional-partial"));
                }
                for evidence in &candidate.evidence {
                    ui.small(evidence);
                }
                ui.add_space(6.0);
            }
        }
        if changed {
            self.batch.confirmed = false;
        }
        if enabled && self.additional.take_all && !running && self.additional.scope.is_empty() {
            self.start_additional_search(batch);
        }
    }

    fn start_additional_search(&mut self, batch: bool) {
        if self.is_building() || self.additional.searching() {
            return;
        }
        let apps: Vec<InstalledApp> = if batch {
            self.batch
                .selected
                .iter()
                .filter_map(|index| self.apps.get(*index).cloned())
                .collect()
        } else {
            self.selected_app().cloned().into_iter().collect()
        };
        if apps.is_empty() {
            return;
        }
        let take_all = self.additional.take_all;
        self.clear_additional_data();
        self.additional.take_all = take_all;
        self.additional.scope = self.additional_scope();
        let profile = if batch {
            ProfileChoice::Default
        } else {
            self.profile_choice()
        };
        let options: Vec<_> = apps
            .into_iter()
            .map(|app| {
                let key = ScanKey {
                    registry_source_path: app.registry_source_path.clone(),
                    display_name: app.display_name.clone(),
                    owner_profile: app.owner_profile.clone(),
                    source: self.scan_source.clone(),
                    include_user_data: true,
                    include_license_data: false,
                    include_sensitive_files: false,
                    user_profile: profile.clone(),
                    near_matches: Vec::new(),
                };
                (
                    app_key(&app),
                    app.display_name.clone(),
                    scan_options_of(app, &key),
                )
            })
            .collect();
        let (sender, receiver) = mpsc::channel();
        let monitor = ScanMonitor::new(|_| {});
        self.additional.receiver = Some(receiver);
        self.additional.monitor = Some(monitor.clone());
        self.additional.status = t!("app-additional-running");
        let ctx = self.ctx.clone();
        let remote = self.remote.clone();
        thread::spawn(move || {
            let _keep_remote = remote;
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                for (key, name, options) in options {
                    if monitor.is_cancelled() {
                        break;
                    }
                    let _ = sender.send(DataMessage::Status(format!(
                        "{}: {name}",
                        t!("app-additional-running")
                    )));
                    ctx.request_repaint();
                    match find_additional_data(&options, &monitor) {
                        Ok(found) => {
                            let _ = sender.send(DataMessage::Group(DataGroup {
                                key,
                                name,
                                error: None,
                                candidates: found
                                    .into_iter()
                                    .map(|candidate| (candidate, false))
                                    .collect(),
                            }));
                        }
                        Err(WinAppMigratorError::Cancelled) => break,
                        Err(error) => {
                            let _ = sender.send(DataMessage::Group(DataGroup {
                                key,
                                name,
                                error: Some(error.to_string()),
                                candidates: Vec::new(),
                            }));
                        }
                    }
                    ctx.request_repaint();
                }
            }));
            let status = if outcome.is_ok() {
                t!("app-additional-finished")
            } else {
                t!("app-additional-failed")
            };
            let _ = sender.send(DataMessage::Status(status));
            let _ = sender.send(DataMessage::Finished);
            ctx.request_repaint();
        });
    }

    pub(crate) fn poll_additional_data(&mut self) {
        if !self.additional.scope.is_empty() && self.additional.scope != self.additional_scope() {
            self.clear_additional_data();
            return;
        }
        let Some(receiver) = self.additional.receiver.take() else {
            return;
        };
        loop {
            match receiver.try_recv() {
                Ok(DataMessage::Group(mut group)) => {
                    if self.additional.take_all {
                        for (_, checked) in &mut group.candidates {
                            *checked = true;
                        }
                    }
                    self.additional.groups.push(group);
                }
                Ok(DataMessage::Status(status)) => self.additional.status = status,
                Ok(DataMessage::Finished) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.additional.status = t!("app-additional-failed");
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.additional.receiver = Some(receiver);
                    self.ctx.request_repaint_after(BUSY_REPAINT_INTERVAL);
                    return;
                }
            }
        }
        self.additional.monitor = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_selection_ticks_all_new_candidates_in_each_app_group() {
        let mut harness = crate::ui_tests::harness_with(ThemeMode::Dark, |app| {
            app.set_batch_checked(0, true);
            app.set_batch_checked(1, true);
            let scope = app.additional_scope();
            app.additional.scope = scope;
            app.additional.take_all = true;
            let (sender, receiver) = mpsc::channel();
            app.additional.receiver = Some(receiver);
            for index in 0..2 {
                let selected = &app.apps[index];
                let candidate = DataFolderCandidate {
                    path: PathBuf::from(format!(r"D:\Project{index}")),
                    evidence: vec!["test".into()],
                    file_count: 1,
                    total_bytes: 10,
                    measured_all: true,
                };
                let _ = sender.send(DataMessage::Group(DataGroup {
                    key: app_key(selected),
                    name: selected.display_name.clone(),
                    error: None,
                    candidates: vec![(candidate, false)],
                }));
            }
            let _ = sender.send(DataMessage::Finished);
            app.poll_additional_data();
            assert_eq!(
                app.selected_additional_groups()
                    .values()
                    .map(Vec::len)
                    .sum::<usize>(),
                2
            );
            app.additional.take_all = false; // Do not start a real scan of the fixture during the UI harness.
        });
        assert_eq!(
            harness
                .state()
                .selected_additional_groups()
                .values()
                .map(Vec::len)
                .sum::<usize>(),
            2
        );
        harness.state_mut().set_batch_checked(0, false);
        assert!(harness.state().selected_additional_groups().is_empty());
    }

    #[test]
    fn only_confirmed_folders_in_the_current_scope_are_used() {
        let harness = crate::ui_tests::harness_with(ThemeMode::Dark, |app| {
            crate::ui_tests::select_first_looked_at(app);
            let Some(selected) = app.selected_app().cloned() else {
                return;
            };
            app.additional.scope = app.additional_scope();
            app.additional.groups.push(DataGroup {
                key: app_key(&selected),
                name: selected.display_name.clone(),
                error: None,
                candidates: vec![(
                    DataFolderCandidate {
                        path: PathBuf::from(r"D:\ExampleProject"),
                        evidence: vec!["test".into()],
                        file_count: 1,
                        total_bytes: 42,
                        measured_all: true,
                    },
                    false,
                )],
            });
            assert!(app.selected_additional_data(&selected).is_empty());
            app.additional.groups[0].candidates[0].1 = true;
            assert_eq!(app.selected_additional_data(&selected).len(), 1);
            app.additional.scope = "old source".into();
            assert!(app.selected_additional_data(&selected).is_empty());
            app.clear_additional_data();
        });
        assert!(harness.state().additional.groups.is_empty());
    }
}
