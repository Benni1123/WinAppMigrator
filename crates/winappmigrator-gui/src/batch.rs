//! Sequential packaging using the same scan/build/verification pipeline as a single export.
//! Nothing in this module installs software on the current PC.
use super::*;

#[derive(Default)]
pub(crate) struct BatchState {
    pub selected: BTreeSet<usize>,
    output: String,
    user_data: bool,
    license: bool,
    sensitive_files: bool,
    pub(crate) confirmed: bool,
    receiver: Option<Receiver<BatchMessage>>,
    scan_monitor: Option<ScanMonitor>,
    build_monitor: Option<BuildMonitor>,
    status: String,
    results: Vec<(String, String)>,
}

enum BatchMessage {
    Status(String),
    Result(String, String),
    Finished,
}

impl BatchState {
    pub fn running(&self) -> bool {
        self.receiver.is_some()
    }

    pub fn is_cancelling(&self) -> bool {
        self.build_monitor
            .as_ref()
            .is_some_and(BuildMonitor::is_cancelled)
    }

    pub fn cancel(&self) {
        if let Some(monitor) = &self.scan_monitor {
            monitor.cancel();
        }
        if let Some(monitor) = &self.build_monitor {
            monitor.cancel();
        }
    }
}

impl WinAppMigratorApp {
    pub(crate) fn draw_batch_details(&mut self, ui: &mut egui::Ui) {
        let running = self.batch.running();
        let mut start = false;
        egui::ScrollArea::vertical()
            .id_salt("batch-details")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading(t!("app-batch-title"));
                ui.label(t!("app-batch-count", count = self.batch.selected.len()));
                ui.add_space(12.0);
                ui.label(t!("app-batch-description"));
                ui.label(t!("app-batch-warning"));
                ui.label(t!("app-batch-profile-note"));
                ui.label(t!("app-batch-choices-note"));
                ui.add_space(12.0);
                ui.add_enabled_ui(!self.is_building(), |ui| {
                    let label = ui.label(t!("app-batch-output"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.batch.output)
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(label.id);
                    ui.horizontal(|ui| {
                        if ui.button(t!("app-batch-browse")).clicked() {
                            let folder = rfd::FileDialog::new().pick_folder();
                            let _ = std::env::set_current_dir(system_root());
                            if let Some(folder) = folder {
                                self.batch.output = folder.display().to_string();
                            }
                        }
                    });
                    ui.checkbox(&mut self.batch.user_data, t!("app-batch-user-data"));
                    ui.checkbox(&mut self.batch.license, t!("app-batch-license"));
                    ui.checkbox(
                        &mut self.batch.sensitive_files,
                        t!("app-option-sensitive-files"),
                    );
                    if self.batch.sensitive_files {
                        widgets::notice(
                            ui,
                            &self.theme,
                            theme::Role::Warning,
                            &t!("app-option-sensitive-files-warning"),
                        );
                    }
                    self.draw_additional_data(ui, true);
                    ui.checkbox(&mut self.batch.confirmed, t!("app-batch-confirm"));
                    let can_start = !self.batch.selected.is_empty()
                        && self.batch.confirmed
                        && !self.additional.searching()
                        && self.stub_available
                        && Path::new(self.batch.output.trim()).is_absolute();
                    start = ui
                        .add_enabled(can_start, egui::Button::new(t!("app-batch-export")))
                        .clicked();
                });
                if running {
                    ui.spinner();
                    if ui.button(t!("app-batch-cancel")).clicked() {
                        self.batch.cancel();
                    }
                }
                ui.label(&self.batch.status);
                for (name, result) in &self.batch.results {
                    ui.label(format!("{name}: {result}"));
                }
            });
        if start {
            self.start_batch();
        }
    }

    pub(crate) fn set_batch_checked(&mut self, index: usize, checked: bool) {
        if self.is_building() {
            return;
        }
        let take_all = self.additional.take_all();
        self.clear_additional_data();
        self.additional.set_take_all(take_all);
        if checked {
            self.batch.selected.insert(index);
            if self.batch.output.is_empty() {
                self.batch.output = default_output_for("Batch-Exporte");
            }
        } else {
            self.batch.selected.remove(&index);
        }
        self.batch.confirmed = false;
    }

    pub(crate) fn draw_batch_selection_tools(&mut self, ui: &mut egui::Ui, visible: &[usize]) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!self.is_building(), |ui| {
                if ui.button(t!("app-batch-select-filtered")).clicked() {
                    for index in visible {
                        self.set_batch_checked(*index, true);
                    }
                }
                if ui.button(t!("app-batch-clear")).clicked() {
                    self.clear_additional_data();
                    self.batch.selected.clear();
                    self.batch.confirmed = false;
                }
            });
            ui.label(t!("app-batch-count", count = self.batch.selected.len()));
        });
        ui.add_space(8.0);
    }

    fn start_batch(&mut self) {
        if self.is_building() || self.additional.searching() {
            return;
        }
        let Some(stub) = installer_stub() else {
            self.batch.status = "Installer-Komponente fehlt.".into();
            return;
        };
        let apps: Vec<InstalledApp> = self
            .batch
            .selected
            .iter()
            .filter_map(|index| self.apps.get(*index).cloned())
            .collect();
        if apps.is_empty() {
            return;
        }
        // A separate fresh directory prevents collisions with previous runs and same-named apps.
        let root = PathBuf::from(self.batch.output.trim());
        let (sender, receiver) = mpsc::channel();
        let scan_monitor = ScanMonitor::new(|_| {});
        let build_monitor = BuildMonitor::new(|_| {});
        if let ScanState::Running { monitor, .. } = &self.scan {
            monitor.cancel();
        }
        drop_away_from_the_window(std::mem::replace(&mut self.scan, ScanState::None));
        self.batch.receiver = Some(receiver);
        self.batch.scan_monitor = Some(scan_monitor.clone());
        self.batch.build_monitor = Some(build_monitor.clone());
        self.batch.results.clear();
        self.batch.status = "Export wird vorbereitet…".into();
        let job = BatchJob {
            apps,
            root,
            stub,
            source: self.scan_source.clone(),
            user_data: self.batch.user_data,
            license: self.batch.license,
            sensitive_files: self.batch.sensitive_files,
            scan_runner: Arc::clone(&self.scan_runner),
            extra_data: self.selected_additional_groups(),
            // Keep a network source alive until its last file has been read.
            _remote: self.remote.clone(),
        };
        let ctx = self.ctx.clone();
        thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                run_batch(job, &scan_monitor, &build_monitor, &sender)
            }));
            let status = match result {
                Ok(Ok(())) => "Export beendet. Ergebnisliste prüfen.",
                Ok(Err(ref error)) => error,
                Err(_) => {
                    "Export unerwartet beendet. Bereits erstellte Installer bleiben erhalten."
                }
            };
            let _ = sender.send(BatchMessage::Status(status.to_owned()));
            let _ = sender.send(BatchMessage::Finished);
            ctx.request_repaint();
        });
    }

    pub(crate) fn poll_batch(&mut self) {
        let Some(receiver) = self.batch.receiver.take() else {
            return;
        };
        loop {
            match receiver.try_recv() {
                Ok(BatchMessage::Status(status)) => self.batch.status = status,
                Ok(BatchMessage::Result(name, result)) => self.batch.results.push((name, result)),
                Ok(BatchMessage::Finished) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.batch.status = "Export-Worker getrennt; Ergebnisliste prüfen.".into();
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.batch.receiver = Some(receiver);
                    self.ctx.request_repaint_after(BUSY_REPAINT_INTERVAL);
                    return;
                }
            }
        }
        self.batch.scan_monitor = None;
        self.batch.build_monitor = None;
    }
}

struct BatchJob {
    extra_data: BTreeMap<String, Vec<winappmigrator_core::additional_data::DataFolderCandidate>>,
    apps: Vec<InstalledApp>,
    root: PathBuf,
    stub: InstallerStub,
    source: ScanSource,
    user_data: bool,
    license: bool,
    sensitive_files: bool,
    scan_runner: ScanRunner,
    _remote: Option<Arc<winappmigrator_core::remote::RemotePc>>,
}

fn run_batch(
    job: BatchJob,
    scan_monitor: &ScanMonitor,
    build_monitor: &BuildMonitor,
    sender: &Sender<BatchMessage>,
) -> Result<(), String> {
    std::fs::create_dir_all(&job.root).map_err(|error| error.to_string())?;
    let output = fresh_batch_folder(&job.root).map_err(|error| error.to_string())?;
    let _ = sender.send(BatchMessage::Status(format!(
        "Ausgabe: {}",
        output.display()
    )));
    let mut installers = Vec::new();
    let mut report_lines = Vec::new();
    let count = job.apps.len();
    for (index, app) in job.apps.into_iter().enumerate() {
        if scan_monitor.is_cancelled() || build_monitor.is_cancelled() {
            break;
        }
        let name = app.display_name.clone();
        let _ = sender.send(BatchMessage::Status(format!(
            "{}/{count}: {name}",
            index + 1
        )));
        let key = ScanKey {
            registry_source_path: app.registry_source_path.clone(),
            display_name: name.clone(),
            owner_profile: app.owner_profile.clone(),
            source: job.source.clone(),
            include_user_data: job.user_data,
            include_license_data: job.license,
            include_sensitive_files: job.sensitive_files,
            user_profile: ProfileChoice::Default,
            near_matches: Vec::new(),
        };
        let folder = output.join(format!("{:03}-{}", index + 1, safe_file_stem(&name)));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let report = (job.scan_runner)(&scan_options_of(app.clone(), &key), scan_monitor)?;
            if scan_monitor.is_cancelled() || build_monitor.is_cancelled() {
                return Err(WinAppMigratorError::Cancelled);
            }
            let (progress, messages) = mpsc::channel();
            let build = run_build(
                BuildJob {
                    extra_data: job
                        .extra_data
                        .get(&crate::additional_view::app_key(&app))
                        .cloned()
                        .unwrap_or_default(),
                    app,
                    report: Arc::new(report),
                    choices: FootprintChoices::default(),
                    app_name: name.clone(),
                    base_name: safe_file_stem(&name),
                    installer_dir: folder,
                    stub: job.stub.clone(),
                    include_user_data: job.user_data,
                    include_license_data: job.license,
                    include_sensitive_files: job.sensitive_files,
                    source: job.source.clone(),
                    user_profile: ProfileChoice::Default,
                },
                build_monitor,
                &progress,
            );
            drop(messages);
            Ok(build)
        }));
        let text = match result {
            Ok(Ok(MigrateMessage::Completed(outcome))) => {
                if outcome.verification.package_valid {
                    if let Some(path) = outcome.package.self_extracting_archive_path.as_ref() {
                        let relative = path
                            .strip_prefix(&output)
                            .map_err(|error| error.to_string())?;
                        installers.push(relative.to_path_buf());
                    }
                    "Erstellt und geprüft; Hinweise im Installer beachten.".to_owned()
                } else {
                    "Prüfung fehlgeschlagen; nicht in den gemeinsamen Starter aufgenommen."
                        .to_owned()
                }
            }
            Ok(Ok(MigrateMessage::Failed(error))) => error,
            Ok(Err(WinAppMigratorError::Cancelled)) | Ok(Ok(MigrateMessage::Cancelled)) => {
                report_lines.push(format!("{name}: Abgebrochen"));
                let _ = sender.send(BatchMessage::Result(name, "Abgebrochen".into()));
                break;
            }
            Ok(Err(error)) => error.to_string(),
            Err(panic) => format!("Fehler: {}", panic_text(panic.as_ref())),
            Ok(Ok(MigrateMessage::Progress(_))) => "Kein Abschlussergebnis erhalten.".into(),
        };
        report_lines.push(format!("{name}: {text}"));
        let _ = sender.send(BatchMessage::Result(name, text));
        // Persist after each app so cancelling or a later failure does not lose the successful list.
        write_batch_files(&output, &installers, &report_lines, job.user_data)?;
    }
    write_batch_files(&output, &installers, &report_lines, job.user_data)?;
    if scan_monitor.is_cancelled() || build_monitor.is_cancelled() {
        return Err(format!(
            "Abgebrochen. Bereits fertige Exporte: {}",
            output.display()
        ));
    }
    let _ = sender.send(BatchMessage::Result(
        "Ausgabe".into(),
        output.display().to_string(),
    ));
    Ok(())
}

fn fresh_batch_folder(root: &Path) -> std::io::Result<PathBuf> {
    for number in 1..=100_000 {
        let path = root.join(format!("Batch-{number:05}"));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other(
        "Kein freier Batch-Ordnername gefunden",
    ))
}

fn ps_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn write_batch_files(
    output: &Path,
    installers: &[PathBuf],
    report: &[String],
    user_data: bool,
) -> Result<(), String> {
    let paths = installers
        .iter()
        .map(|path| format!("    {}", ps_literal(&path.to_string_lossy())))
        .collect::<Vec<_>>()
        .join("\r\n");
    let data_flag = if user_data {
        ", '--restore-user-data'"
    } else {
        ""
    };
    let script = format!(
        r#"#Requires -RunAsAdministrator
# Only run on the TARGET PC, after backing it up. Keep the entire batch folder together.
# Default is a preview; actual installation requires typing INSTALLIEREN.
$ErrorActionPreference = 'Stop'
$installers = @(
{paths}
)
if ($installers.Count -eq 0) {{ Write-Host 'Keine erfolgreich geprueften Installer.'; exit 0 }}
Write-Host 'Vorher Ziel-PC sichern! Programme, Registry und ggf. Benutzerdaten werden geaendert.'
$apply = (Read-Host 'INSTALLIEREN eingeben zum Installieren; Enter zeigt nur eine Vorschau') -ceq 'INSTALLIEREN'
$failed = @()
foreach ($relative in $installers) {{
    $path = Join-Path $PSScriptRoot $relative
    try {{
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) {{ throw "Installer fehlt: $relative" }}
        Write-Host "`n=== $relative ==="
        $arguments = if ($apply) {{ @('--apply'{data_flag}) }} else {{ @('--dry-run'{data_flag}) }}
        & $path @arguments | Out-Host
        if ($LASTEXITCODE -ne 0) {{ throw "Exitcode $LASTEXITCODE" }}
    }} catch {{
        $failed += $relative
        Write-Warning "$relative : $_"
    }}
}}
if ($failed.Count -gt 0) {{
    Write-Warning ('Fehlgeschlagen: ' + ($failed -join ', '))
    exit 1
}}
Write-Host 'Durchlauf abgeschlossen. Ausgaben und Warnungen pruefen.'
"#
    );
    // UTF-8 BOM is required for Unicode paths when run by Windows PowerShell 5.1.
    std::fs::write(output.join("Restore-All.ps1"), format!("\u{feff}{script}"))
        .map_err(|error| error.to_string())?;
    std::fs::write(output.join("Ergebnisse.txt"), report.join("\r\n"))
        .map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn main_list_checkbox_selects_for_export_without_selecting_the_detail_row() {
        let mut harness = crate::ui_tests::harness_with(ThemeMode::Dark, |_| {});
        let name = harness.state().apps[0].display_name.clone();
        harness
            .get_by_label(&t!("app-batch-pick", name = name.as_str()))
            .click();
        harness.run_steps(3);
        assert!(harness.state().batch.selected.contains(&0));
        assert_eq!(harness.state().selected_app_index, None);
        assert!(harness.query_by_label(&t!("app-batch-title")).is_some());
        crate::ui_tests::preview(&mut harness, "batch-main-list-selected");
        harness
            .get_by_label(&t!("app-batch-pick", name = name.as_str()))
            .click();
        harness.run_steps(3);
        assert!(harness.state().batch.selected.is_empty());
    }

    #[test]
    fn checkbox_list_can_select_and_clear_all_without_exporting() {
        let mut harness = crate::ui_tests::harness_with(ThemeMode::Dark, |_| {});
        assert!(harness.state().batch.selected.is_empty());
        harness
            .get_by_label(&t!("app-batch-select-filtered"))
            .click();
        harness.run_steps(3);
        assert_eq!(
            harness.state().batch.selected.len(),
            harness.state().apps.len()
        );
        harness.get_by_label(&t!("app-batch-clear")).click();
        harness.run_steps(3);
        assert!(harness.state().batch.selected.is_empty());
        assert!(!harness.state().batch.running());
        crate::ui_tests::preview(&mut harness, "batch-selection");
    }

    fn test_job(root: PathBuf) -> BatchJob {
        let apps = ["First", "Second"].map(|name| InstalledApp {
            display_name: name.into(),
            publisher: None,
            version: None,
            install_location: None,
            uninstall_string: None,
            main_executable: None,
            registry_source_path: name.into(),
            architecture: winappmigrator_core::AppArchitecture::X64,
            install_scope: winappmigrator_core::InstallScope::PerUser,
            owner_profile: None,
        });
        BatchJob {
            apps: apps.to_vec(),
            root,
            stub: InstallerStub::Embedded(&[]),
            source: ScanSource::Live,
            user_data: false,
            license: false,
            sensitive_files: false,
            scan_runner: Arc::new(|_, _| {
                Err(WinAppMigratorError::NothingToPackage("test failure".into()))
            }),
            extra_data: BTreeMap::new(),
            _remote: None,
        }
    }

    #[test]
    fn a_failed_scan_does_not_stop_the_queue() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let (sender, receiver) = mpsc::channel();
        run_batch(
            test_job(temp.path().to_path_buf()),
            &ScanMonitor::new(|_| {}),
            &BuildMonitor::new(|_| {}),
            &sender,
        )?;
        let names: Vec<_> = receiver
            .try_iter()
            .filter_map(|message| match message {
                BatchMessage::Result(name, _) if name != "Ausgabe" => Some(name),
                _ => None,
            })
            .collect();
        assert_eq!(names, ["First", "Second"]);
        let script = std::fs::read_to_string(temp.path().join("Batch-00001/Restore-All.ps1"))?;
        assert!(!script.contains("First"));
        assert!(!script.contains("Second"));
        Ok(())
    }

    #[test]
    fn sensitive_export_is_off_by_default_and_forwarded_to_every_batch_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(!BatchState::default().sensitive_files);
        let temp = tempfile::tempdir()?;
        let mut job = test_job(temp.path().to_path_buf());
        job.sensitive_files = true;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        job.scan_runner = Arc::new(move |options, _| {
            assert!(options.include_sensitive_files);
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(WinAppMigratorError::NothingToPackage("test".into()))
        });
        let (sender, _receiver) = mpsc::channel();
        run_batch(
            job,
            &ScanMonitor::new(|_| {}),
            &BuildMonitor::new(|_| {}),
            &sender,
        )?;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        Ok(())
    }

    #[test]
    fn changing_sensitive_export_invalidates_the_single_app_scan() {
        let harness = crate::ui_tests::harness_with(ThemeMode::Dark, |app| {
            crate::ui_tests::select_first_looked_at(app);
            let before = app.wanted_scan_key();
            assert!(!app.backup_sensitive_files);
            app.backup_sensitive_files = true;
            let after = app.wanted_scan_key();
            assert_ne!(before, after);
            assert!(after.is_some_and(|key| key.include_sensitive_files));
        });
        assert!(harness.state().backup_sensitive_files);
    }

    #[test]
    fn cancellation_stops_before_reading_any_application() -> Result<(), Box<dyn std::error::Error>>
    {
        let temp = tempfile::tempdir()?;
        let mut job = test_job(temp.path().to_path_buf());
        job.scan_runner = Arc::new(|_, _| panic!("cancelled queue must not scan"));
        let monitor = ScanMonitor::new(|_| {});
        monitor.cancel();
        let (sender, receiver) = mpsc::channel();
        assert!(run_batch(job, &monitor, &BuildMonitor::new(|_| {}), &sender).is_err());
        assert!(
            !receiver
                .try_iter()
                .any(|message| matches!(message, BatchMessage::Result(..)))
        );
        assert!(temp.path().join("Batch-00001/Restore-All.ps1").is_file());
        Ok(())
    }

    #[test]
    fn fresh_folders_never_reuse_existing_exports() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let first = fresh_batch_folder(temp.path())?;
        std::fs::write(first.join("keep.txt"), "keep")?;
        let second = fresh_batch_folder(temp.path())?;
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(first.join("keep.txt"))?, "keep");
        Ok(())
    }

    #[test]
    fn starter_contains_only_verified_paths_and_requires_confirmation()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = PathBuf::from("001-Test's App").join("installer.exe");
        write_batch_files(temp.path(), &[path], &["OK".into()], true)?;
        let script = std::fs::read_to_string(temp.path().join("Restore-All.ps1"))?;
        assert!(script.starts_with('\u{feff}'));
        assert!(script.contains("Test''s App"));
        assert!(script.contains("-ceq 'INSTALLIEREN'"));
        assert!(script.contains("--dry-run"));
        assert!(script.contains("--restore-user-data"));
        assert!(!script.contains("--force"));
        Ok(())
    }

    #[test]
    fn user_data_restore_is_opt_in() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        write_batch_files(temp.path(), &[], &[], false)?;
        let script = std::fs::read_to_string(temp.path().join("Restore-All.ps1"))?;
        assert!(!script.contains("--restore-user-data"));
        Ok(())
    }

    #[test]
    fn generated_starter_is_valid_windows_powershell() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        write_batch_files(
            temp.path(),
            &[PathBuf::from("001-Test's App").join("installer.exe")],
            &[],
            true,
        )?;
        // Parse only. Do not execute the generated script or change the machine.
        let parsed = hidden_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!(
                "$tokens=$null; $errors=$null; \
                 [System.Management.Automation.Language.Parser]::ParseFile({}, \
                 [ref]$tokens, [ref]$errors) | Out-Null; \
                 if ($errors.Count -gt 0) {{ $errors | Out-String | Write-Error; exit 1 }}",
                ps_literal(&temp.path().join("Restore-All.ps1").to_string_lossy())
            ))
            .output()?;
        assert!(
            parsed.status.success(),
            "{}",
            String::from_utf8_lossy(&parsed.stderr)
        );
        Ok(())
    }
}
