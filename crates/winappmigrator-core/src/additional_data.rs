//! Bounded, read-only suggestions from an app's own settings. Nothing is selected automatically.
//! Confirmed folders are exported as data-only ZIPs, not registered as application-owned programs.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::file_discovery::{first_link_to, is_volatile_dir, names_of_app};
use crate::models::{InstallScope, ScanOptions, ScanReport};
use crate::near_match::{AppBeingScanned, look_for_near_matches};
use crate::packer::{PackItem, Packer, SourceRules};
use crate::path_utils::{comparable_path, has_parent_step, path_is_within, walk_asking};
use crate::privilege::ProtectedFolder;
use crate::progress::{BuildMonitor, ScanMonitor};
use crate::secret_rules::is_secret_file;
use crate::{Result, SystemContext, WinAppMigratorError, scan_app};

const MAX_CONFIG_FILES: usize = 128;
const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_CONFIG_TOTAL: usize = 4 * 1024 * 1024;
const MAX_CANDIDATES: usize = 64;
const MAX_MEASURE_ENTRIES: usize = 10_000;
const MAX_EXPORT_ENTRIES: usize = 1_000_000;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataFolderCandidate {
    pub path: PathBuf,
    /// Evidence labels/paths only; never the full registry value, argument or configuration.
    pub evidence: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub measured_all: bool,
}

pub struct AdditionalDataResult {
    pub archive: PathBuf,
    pub files_copied: usize,
    pub skipped: Vec<String>,
}

/// Search only the selected app's captured configuration, registry, shortcuts and near matches.
/// This deliberately does not walk every disk or interpret arbitrary scripts/configuration code.
pub fn find_additional_data(
    options: &ScanOptions,
    monitor: &ScanMonitor,
) -> Result<Vec<DataFolderCandidate>> {
    let mut discovery = options.clone();
    discovery.include_user_data = true;
    discovery.include_program_data = true;
    discovery.include_sensitive_files = false;
    discovery.include_license_data = false;
    discovery.include_hashes = false;
    discovery.near_matches.clear();
    let report = scan_app(&discovery, monitor)?;
    find_from_report(&report, &discovery, monitor)
}

fn find_from_report(
    report: &ScanReport,
    options: &ScanOptions,
    monitor: &ScanMonitor,
) -> Result<Vec<DataFolderCandidate>> {
    let Some(recorded_app) = report.source_app.as_ref() else {
        return Ok(Vec::new());
    };
    let system = SystemContext::open_for_scan(
        &options.source,
        &options.user_profile,
        recorded_app.owner_profile.as_deref(),
        monitor.cancel_flag(),
    )?;
    let mut readable_app = recorded_app.clone();
    readable_app.install_location = recorded_app
        .install_location
        .as_deref()
        .and_then(|path| system.resolve_source_path_quietly(path));
    readable_app.main_executable = recorded_app
        .main_executable
        .as_deref()
        .and_then(|path| system.resolve_source_path_quietly(path));
    let app = &readable_app;
    let names = names_of_app(
        app.main_executable.as_deref(),
        app.install_location.as_deref(),
        Some(&app.display_name),
        app.publisher.as_deref(),
    );
    let scan = AppBeingScanned {
        app,
        install_location: app.install_location.as_deref(),
        names: &names,
        installed_for_one_account: app.install_scope == InstallScope::PerUser,
    };
    let mut look = look_for_near_matches(&scan, &system, &|| monitor.is_cancelled());
    let mut hints = Vec::new();
    for near in &report.near_matches {
        if let Some(path) = &near.path {
            hints.push((
                path.display().to_string(),
                format!("Namensähnlichkeit: {}", near.name),
            ));
        }
    }
    for entry in report.registry_entries.iter().take(4096) {
        if hints.len() >= 8192 {
            break;
        }
        if let Some(value) = &entry.value_data {
            for path in referenced_paths(value) {
                hints.push((
                    path,
                    format!(
                        "Registry: {}\\{}",
                        entry.key_path,
                        entry.value_name.as_deref().unwrap_or("(Standard)")
                    ),
                ));
            }
        }
    }
    for shortcut in report.shortcuts.iter().take(256) {
        if hints.len() >= 8192 {
            break;
        }
        if let Some(path) = &shortcut.working_directory {
            hints.push((
                path.display().to_string(),
                "Arbeitsordner einer Programmverknüpfung".into(),
            ));
        }
        if let Some(arguments) = &shortcut.arguments {
            for path in referenced_paths(arguments) {
                hints.push((path, "Startargument einer Programmverknüpfung".into()));
            }
        }
    }
    let mut bytes_read = 0;
    let mut files_read = 0;
    for file in &report.file_inventory {
        monitor.checkpoint()?;
        if files_read >= MAX_CONFIG_FILES || bytes_read >= MAX_CONFIG_TOTAL {
            break;
        }
        let Some(readable) = system.resolve_source_path_quietly(&file.original_path) else {
            continue;
        };
        if !is_config(&file.original_path)
            || !file.should_copy
            || file
                .size_bytes
                .is_none_or(|size| size > MAX_CONFIG_BYTES as u64)
            || !safe_source(&readable, &system)
            || is_secret_file(&file.original_path, || None)
        {
            continue;
        }
        files_read += 1;
        let Ok(bytes) = crate::source_fs::read_at_most(&readable, MAX_CONFIG_BYTES as u64) else {
            continue;
        };
        bytes_read += bytes.len();
        if !safe_source(&readable, &system) {
            continue;
        }
        let text = decode_config(&bytes);
        for path in referenced_paths(&text) {
            hints.push((
                path,
                format!("Konfigurationsdatei: {}", file.original_path.display()),
            ));
        }
    }
    let mut found: BTreeMap<String, DataFolderCandidate> = BTreeMap::new();
    // Bound malicious/repetitive configuration values before touching any suggested path.
    for (text, evidence) in hints.into_iter().take(8192) {
        monitor.checkpoint()?;
        let expanded = system.expand_source_variables(&text);
        let logical = PathBuf::from(expanded);
        if !plain_absolute(&logical) {
            continue;
        }
        let Some(mut path) = system.resolve_source_path_quietly(&logical) else {
            continue;
        };
        if !safe_source(&path, &system) {
            continue;
        }
        if system.is_file(&path) {
            let Some(parent) = path.parent() else {
                continue;
            };
            path = parent.to_path_buf();
        }
        let logical = system.logical_path(&path);
        if report.footprint_locations.iter().any(|location| {
            path_is_within(&path, &location.path) || path_is_within(&logical, &location.path)
        }) {
            continue;
        }
        let id = comparable_path(&logical);
        if let Some(candidate) = found.get_mut(&id) {
            if candidate.evidence.len() < 4 && !candidate.evidence.contains(&evidence) {
                candidate.evidence.push(evidence);
            }
            continue;
        }
        if found.len() >= MAX_CANDIDATES {
            break;
        }
        if !look.may_offer_data_folder(&path, &scan, &system, &|| monitor.is_cancelled()) {
            continue;
        }
        let (file_count, total_bytes, measured_all) = measure(&path, &system, monitor)?;
        found.insert(
            id,
            DataFolderCandidate {
                path: logical,
                evidence: vec![evidence],
                file_count,
                total_bytes,
                measured_all,
            },
        );
    }
    Ok(found.into_values().collect())
}

fn is_config(path: &Path) -> bool {
    path.extension()
        .and_then(|part| part.to_str())
        .is_some_and(|ext| {
            [
                "json",
                "ini",
                "cfg",
                "conf",
                "xml",
                "toml",
                "yaml",
                "yml",
                "properties",
                "code-workspace",
                "vdf",
            ]
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

fn decode_config(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xff, 0xfe]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Conservative literal Windows paths, including JSON's escaped backslashes and %USERPROFILE%.
fn referenced_paths(text: &str) -> Vec<String> {
    let text = text.replace("\\\\", "\\");
    let bytes = text.as_bytes();
    let mut result = BTreeSet::new();
    for (start, _) in text.match_indices("file:///").take(128) {
        let rest = &text[start + 8..];
        let end = rest
            .find(['"', '\'', '\r', '\n', '<', '>', '|', '\0', ';', ','])
            .unwrap_or(rest.len());
        let raw = rest[..end].trim();
        if raw.len() > 4096 {
            continue;
        }
        let mut decoded = Vec::new();
        let mut cursor = 0;
        let raw = raw.as_bytes();
        while cursor < raw.len() {
            if raw[cursor] == b'%'
                && cursor + 2 < raw.len()
                && let (Some(high), Some(low)) = (
                    (raw[cursor + 1] as char).to_digit(16),
                    (raw[cursor + 2] as char).to_digit(16),
                )
            {
                decoded.push((high * 16 + low) as u8);
                cursor += 3;
            } else {
                decoded.push(raw[cursor]);
                cursor += 1;
            }
        }
        if let Ok(path) = String::from_utf8(decoded)
            && plain_absolute(Path::new(&path))
        {
            result.insert(path);
        }
    }
    let mut index = 0;
    while index < bytes.len() && result.len() < 128 {
        let drive = bytes[index].is_ascii_alphabetic()
            && bytes.get(index + 1) == Some(&b':')
            && bytes
                .get(index + 2)
                .is_some_and(|byte| matches!(byte, b'\\' | b'/'));
        let variable = bytes[index] == b'%' && text[index + 1..].contains('%');
        if drive || variable {
            let rest = &text[index..];
            let end = rest
                .find(['"', '\'', '\r', '\n', '<', '>', '|', '\0', ';', ','])
                .unwrap_or(rest.len());
            let candidate = rest[..end].trim().trim_end_matches([')', ']', '}']).trim();
            if candidate.len() <= 1024
                && (drive || candidate.contains("\\") || candidate.contains("/"))
            {
                result.insert(candidate.to_owned());
            }
            index += end.max(1);
        } else {
            index += text[index..].chars().next().map_or(1, char::len_utf8);
        }
    }
    result.into_iter().collect()
}

fn plain_absolute(path: &Path) -> bool {
    matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_)))
        && path.is_absolute()
        && !has_parent_step(path)
}

fn safe_source(path: &Path, system: &SystemContext) -> bool {
    system.may_read(path) && first_link_to(path).is_none() && !system.is_in_another_profile(path)
}

fn measure(
    root: &Path,
    system: &SystemContext,
    monitor: &ScanMonitor,
) -> Result<(usize, u64, bool)> {
    let (mut count, mut bytes, mut complete) = (0, 0_u64, true);
    for (seen, entry) in
        walk_asking(root, MAX_DEPTH, |path, _| safe_source(path, system)).enumerate()
    {
        monitor.checkpoint()?;
        if seen >= MAX_MEASURE_ENTRIES {
            complete = false;
            break;
        }
        match entry {
            Ok(entry) => {
                complete &= !entry.too_deep;
                if entry.file_type.is_file() {
                    count += 1;
                    if let Some(metadata) = entry.metadata {
                        bytes = bytes.saturating_add(metadata.len());
                    } else {
                        complete = false;
                    }
                }
            }
            Err(_) => complete = false,
        }
    }
    Ok((count, bytes, complete))
}

/// Export only folders that a fresh discovery still offers. Extra data never changes app integrations.
/// The caller must pass explicitly confirmed candidates; an empty selection writes nothing.
pub fn export_additional_data(
    options: &ScanOptions,
    selected: &[DataFolderCandidate],
    output: &Path,
    include_sensitive: bool,
    include_license: bool,
    monitor: &BuildMonitor,
) -> Result<AdditionalDataResult> {
    if selected.is_empty() {
        return Err(WinAppMigratorError::InvalidInput(
            "Keine Zusatzordner bestätigt.".into(),
        ));
    }
    let offered = find_additional_data(options, &monitor.sharing_cancel())?;
    let allowed: BTreeSet<_> = offered
        .iter()
        .map(|candidate| comparable_path(&candidate.path))
        .collect();
    let app = match &options.selection {
        crate::AppSelection::InstalledApp(app) => app.as_ref(),
        _ => {
            return Err(WinAppMigratorError::InvalidInput(
                "Zusatzdaten benötigen ein ausgewähltes Programm.".into(),
            ));
        }
    };
    let system = SystemContext::open_for_scan(
        &options.source,
        &options.user_profile,
        app.owner_profile.as_deref(),
        monitor.cancel_flag(),
    )?;
    let mut roots = Vec::new();
    for candidate in selected {
        if !allowed.contains(&comparable_path(&candidate.path)) {
            return Err(WinAppMigratorError::InvalidInput(format!(
                "Zusatzordner wird nicht mehr angeboten: {}",
                candidate.path.display()
            )));
        }
        let path = system
            .resolve_source_path_quietly(&candidate.path)
            .ok_or_else(|| {
                WinAppMigratorError::InvalidInput("Zusatzordner ist nicht mehr lesbar.".into())
            })?;
        if !safe_source(&path, &system) {
            return Err(WinAppMigratorError::InvalidInput(
                "Zusatzordner ist nicht mehr sicher lesbar.".into(),
            ));
        }
        if !roots
            .iter()
            .any(|root: &PathBuf| path_is_within(&path, root))
        {
            roots.retain(|root| !path_is_within(root, &path));
            roots.push(path);
        }
    }
    write_data_archive(
        app,
        roots,
        &system,
        output,
        include_sensitive,
        include_license,
        monitor,
    )
}

fn write_data_archive(
    app: &crate::InstalledApp,
    roots: Vec<PathBuf>,
    system: &SystemContext,
    output: &Path,
    include_sensitive: bool,
    include_license: bool,
    monitor: &BuildMonitor,
) -> Result<AdditionalDataResult> {
    if first_link_to(output).is_some() {
        return Err(WinAppMigratorError::InvalidInput(
            "Ausgabeordner darf nicht durch eine Verknüpfung führen.".into(),
        ));
    }
    if roots
        .iter()
        .any(|root| path_is_within(output, root) || path_is_within(root, output))
    {
        return Err(WinAppMigratorError::InvalidInput(
            "Ausgabeordner und Zusatzordner dürfen sich nicht überlappen.".into(),
        ));
    }
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut mapping = Vec::new();
    let mut seen = 0;
    for (number, root) in roots.iter().enumerate() {
        let prefix = format!(
            "{:03}-{}",
            number + 1,
            crate::readable_file_name(&root.file_name().unwrap_or_default().to_string_lossy())
        );
        mapping.push((prefix.clone(), system.logical_path(root)));
        let mut not_walked = Vec::new();
        for entry in walk_asking(root, MAX_DEPTH, |path, is_dir| {
            let allowed = safe_source(path, system) && !is_volatile_dir(path, is_dir);
            if !allowed {
                not_walked.push(system.logical_path(path).display().to_string());
            }
            allowed
        }) {
            monitor.checkpoint()?;
            seen += 1;
            if seen > MAX_EXPORT_ENTRIES {
                return Err(WinAppMigratorError::InvalidInput(
                    "Zusatzdaten überschreiten das Dateilimit; kleinere Unterordner wählen.".into(),
                ));
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    skipped.push(error.path.display().to_string());
                    continue;
                }
            };
            if entry.too_deep {
                skipped.push(entry.path.display().to_string());
            }
            if !entry.file_type.is_file() {
                continue;
            }
            if (!include_sensitive
                && is_secret_file(&entry.path, || {
                    crate::source_fs::read_at_most(&entry.path, 256 * 1024).ok()
                }))
                || (!include_license && crate::license_scan::is_license_file(&entry.path))
            {
                skipped.push(entry.path.display().to_string());
                continue;
            }
            let relative = entry
                .path
                .strip_prefix(root)
                .map_err(|error| WinAppMigratorError::InvalidInput(error.to_string()))?;
            items.push(PackItem {
                name: format!("{prefix}/{}", relative.to_string_lossy().replace('\\', "/")),
                source: entry.path,
                size_hint: entry.metadata.map_or(0, |metadata| metadata.len()),
                expected_sha256: None,
            });
        }
        skipped.extend(not_walked);
    }
    fs::create_dir_all(output).map_err(|error| WinAppMigratorError::io(output, error))?;
    let protected = ProtectedFolder::new_in_temp(".wam-additional-")
        .map_err(|error| WinAppMigratorError::io(output, error))?;
    let archive_name = format!(
        "{}{}_Zusatzdaten.zip",
        crate::readable_file_name(&app.display_name),
        if include_sensitive { "_sensitive" } else { "" }
    );
    let temp_archive = protected.path().join("additional.zip");
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&temp_archive)
        .map_err(|error| WinAppMigratorError::io(&temp_archive, error))?;
    let volume = system.volume_map().cloned();
    // The safe root/child lists are rechecked around every read by the existing streaming packer.
    let check = |path: &Path| -> Result<()> {
        if path_is_within(path, protected.path()) {
            return Ok(());
        }
        if !safe_source(path, system)
            || !roots.iter().any(|root| path_is_within(path, root))
            || volume.as_ref().is_some_and(|map| !map.may_read(path))
        {
            return Err(WinAppMigratorError::InvalidInput(
                "Zusatzdatei ist nicht sicher lesbar.".into(),
            ));
        }
        if (!include_sensitive
            && is_secret_file(path, || {
                crate::source_fs::read_at_most(path, 256 * 1024).ok()
            }))
            || (!include_license && crate::license_scan::is_license_file(path))
        {
            return Err(WinAppMigratorError::InvalidInput(
                "Sensible Zusatzdatei wurde nicht zur Sicherung freigegeben.".into(),
            ));
        }
        Ok(())
    };
    let rules = SourceRules {
        before: &check,
        after: &check,
        connected_drive: system.is_offline(),
        spool: None,
    };
    let mut packer = Packer::new(file, 0, monitor.clone());
    packer.expect(&items);
    let outcomes = packer.pack(&items, &rules)?;
    let mut copied = Vec::new();
    for (item, outcome) in items.iter().zip(outcomes) {
        match outcome {
            Ok(done) => copied.push((item.name.clone(), done.size, done.sha256)),
            Err(_) => skipped.push(system.logical_path(&item.source).display().to_string()),
        }
    }
    let manifest = serde_json::json!({
        "application": app.display_name, "folders": mapping, "files": copied, "skipped": skipped,
        "sensitive_files": include_sensitive,
        "restore": "Separate Datenkopie. In einen neuen Ordner entpacken und Zielpfade prüfen. Keine Dateien ungefragt überschreiben.",
        "warning": "Nicht verschlüsselt. Kann vertrauliche Daten enthalten. Nicht weitergeben."
    });
    let manifest_file = protected.path().join("Zusatzdaten.json");
    fs::write(&manifest_file, serde_json::to_vec_pretty(&manifest)?)
        .map_err(|error| WinAppMigratorError::io(&manifest_file, error))?;
    let metadata_item = PackItem {
        name: "Zusatzdaten.json".into(),
        source: manifest_file,
        size_hint: 0,
        expected_sha256: None,
    };
    packer.expect(std::slice::from_ref(&metadata_item));
    if packer
        .pack(&[metadata_item], &rules)?
        .iter()
        .any(|outcome| outcome.is_err())
    {
        return Err(WinAppMigratorError::InvalidInput(
            "Zusatzdaten-Verzeichnis konnte nicht geschrieben werden.".into(),
        ));
    }
    let finished = packer.finish()?;
    finished
        .file
        .sync_all()
        .map_err(|error| WinAppMigratorError::io(&temp_archive, error))?;
    drop(finished);
    // Reserve without overwriting an earlier backup; publish only a completely finished ZIP.
    let (archive, mut destination) = reserve_archive(output, &archive_name)
        .map_err(|error| WinAppMigratorError::io(output, error))?;
    let copy_result = (|| {
        let mut source = fs::File::open(&temp_archive)
            .map_err(|error| WinAppMigratorError::io(&temp_archive, error))?;
        use std::io::{Read, Write};
        let mut buffer = vec![0_u8; 1024 * 1024];
        loop {
            monitor.checkpoint()?;
            let count = source
                .read(&mut buffer)
                .map_err(|error| WinAppMigratorError::io(&temp_archive, error))?;
            if count == 0 {
                break;
            }
            destination
                .write_all(&buffer[..count])
                .map_err(|error| WinAppMigratorError::io(&archive, error))?;
        }
        destination
            .sync_all()
            .map_err(|error| WinAppMigratorError::io(&archive, error))
    })();
    drop(destination);
    if let Err(error) = copy_result {
        let _ = fs::remove_file(&archive);
        return Err(error);
    }
    Ok(AdditionalDataResult {
        archive,
        files_copied: copied.len(),
        skipped,
    })
}

fn reserve_archive(output: &Path, name: &str) -> std::io::Result<(PathBuf, fs::File)> {
    let stem = Path::new(name)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy();
    for number in 0..10_000 {
        let path = output.join(if number == 0 {
            name.to_owned()
        } else {
            format!("{stem}-{number:04}.zip")
        });
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other("Kein freier Archivname gefunden"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_names_do_not_overwrite_an_earlier_backup()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let temp = tempfile::tempdir()?;
        let (first, mut file) = reserve_archive(temp.path(), "Data.zip")?;
        file.write_all(b"keep this backup")?;
        drop(file);
        let (second, second_file) = reserve_archive(temp.path(), "Data.zip")?;
        drop(second_file);
        assert_ne!(first, second);
        assert_eq!(fs::read(first)?, b"keep this backup");
        Ok(())
    }

    fn test_app() -> crate::InstalledApp {
        crate::InstalledApp {
            display_name: "Additional Data Test".into(),
            publisher: None,
            version: None,
            install_location: None,
            main_executable: None,
            uninstall_string: None,
            registry_source_path: "fixture".into(),
            architecture: crate::AppArchitecture::X64,
            install_scope: InstallScope::PerMachine,
            owner_profile: None,
        }
    }

    #[test]
    fn confirmed_data_zip_has_mapping_and_respects_sensitive_defaults()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::io::Read;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("Project");
        fs::create_dir(&root)?;
        fs::write(root.join("data.txt"), b"example project")?;
        fs::write(root.join(".env"), b"FAKE_PASSWORD=TEST-CANARY")?;
        let system = SystemContext::live();
        for sensitive in [false, true] {
            let result = write_data_archive(
                &test_app(),
                vec![root.clone()],
                &system,
                &temp.path().join(if sensitive {
                    "with-secrets"
                } else {
                    "without-secrets"
                }),
                sensitive,
                false,
                &BuildMonitor::default(),
            )?;
            let mut zip = zip::ZipArchive::new(fs::File::open(result.archive)?)?;
            let mut text = String::new();
            zip.by_name("001-Project/data.txt")?
                .read_to_string(&mut text)?;
            assert_eq!(text, "example project");
            assert_eq!(zip.by_name("001-Project/.env").is_ok(), sensitive);
            let mut manifest = String::new();
            zip.by_name("Zusatzdaten.json")?
                .read_to_string(&mut manifest)?;
            assert!(manifest.contains("Additional Data Test"));
            assert!(manifest.contains("data.txt"));
            assert!(!manifest.contains("TEST-CANARY"));
        }
        Ok(())
    }

    #[test]
    fn no_confirmation_and_overlapping_output_write_nothing()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let options = ScanOptions::for_executable("fixture.exe", temp.path().join("out"));
        assert!(
            export_additional_data(
                &options,
                &[],
                temp.path(),
                false,
                false,
                &BuildMonitor::default()
            )
            .is_err()
        );
        let root = temp.path().join("Project");
        fs::create_dir(&root)?;
        let output = root.join("Backup");
        assert!(
            write_data_archive(
                &test_app(),
                vec![root],
                &SystemContext::live(),
                &output,
                false,
                false,
                &BuildMonitor::default()
            )
            .is_err()
        );
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn cancelling_before_export_leaves_no_archive()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("Project");
        fs::create_dir(&root)?;
        fs::write(root.join("data.txt"), "test")?;
        let output = temp.path().join("out");
        let monitor = BuildMonitor::default();
        monitor.cancel();
        assert!(
            write_data_archive(
                &test_app(),
                vec![root],
                &SystemContext::live(),
                &output,
                false,
                false,
                &monitor
            )
            .is_err()
        );
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn app_configuration_proposes_a_folder_and_only_confirmed_current_hints_export()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let app_folder = temp.path().join("FixtureApp");
        let project = temp.path().join("ExampleProject");
        fs::create_dir(&app_folder)?;
        fs::create_dir(&project)?;
        fs::write(project.join("work.txt"), "project data")?;
        let exe = app_folder.join("fixture.exe");
        fs::copy(std::env::current_exe()?, &exe)?;
        fs::write(
            app_folder.join("settings.json"),
            serde_json::to_vec(&serde_json::json!({ "project": project }))?,
        )?;
        let mut app = test_app();
        app.install_location = Some(app_folder);
        app.main_executable = Some(exe.clone());
        let mut options = ScanOptions::for_executable(exe, PathBuf::new());
        options.selection = crate::AppSelection::InstalledApp(Box::new(app));
        options.include_hashes = false;
        let found = find_additional_data(&options, &ScanMonitor::default())?;
        let candidate = found
            .iter()
            .find(|candidate| comparable_path(&candidate.path) == comparable_path(&project))
            .ok_or("configured project was not proposed")?
            .clone();
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.contains("settings.json"))
        );
        assert_eq!(candidate.file_count, 1);
        let output = temp.path().join("backup");
        let result = export_additional_data(
            &options,
            &[candidate],
            &output,
            false,
            false,
            &BuildMonitor::default(),
        )?;
        assert_eq!(result.files_copied, 1);
        assert!(result.archive.is_file());
        let unrelated = temp.path().join("Unrelated");
        fs::create_dir(&unrelated)?;
        let forged = DataFolderCandidate {
            path: unrelated,
            evidence: vec![],
            file_count: 0,
            total_bytes: 0,
            measured_all: true,
        };
        assert!(
            export_additional_data(
                &options,
                &[forged],
                &temp.path().join("refused"),
                false,
                false,
                &BuildMonitor::default()
            )
            .is_err()
        );
        assert!(!temp.path().join("refused").exists());
        Ok(())
    }

    #[test]
    fn literal_paths_keep_spaces_unicode_and_json_escaping_without_collecting_other_values() {
        let paths = referenced_paths(
            r#"{"project": "D:\\Meine Projekte\\Über", "password": "do-not-export", "other":"%USERPROFILE%\\Workspace"}"#,
        );
        assert!(paths.contains(&r"D:\Meine Projekte\Über".to_owned()));
        assert!(paths.contains(&r"%USERPROFILE%\Workspace".to_owned()));
        assert!(!paths.iter().any(|path| path.contains("do-not-export")));
        assert!(
            referenced_paths(r#"--folder="E:\Project One""#)
                .contains(&r"E:\Project One".to_owned())
        );
        assert!(
            referenced_paths(r#""file:///D%3A/My%20Projects/%C3%9Cber""#)
                .contains(&"D:/My Projects/Über".to_owned())
        );
    }

    #[test]
    fn share_device_relative_and_traversal_paths_are_not_candidates() {
        for path in [
            r"\\server\share",
            r"\\?\C:\data",
            r"C:\data\..\Users",
            r"C:relative",
            r"\data",
            r"https://example.com/data",
        ] {
            assert!(!plain_absolute(Path::new(path)), "{path}");
        }
        assert!(plain_absolute(Path::new(r"D:\Project")));
    }

    #[test]
    fn configuration_decodes_utf16_and_limits_file_kinds() {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(r"D:\Über".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_config(&bytes), r"D:\Über");
        assert!(is_config(Path::new("settings.JSON")));
        assert!(!is_config(Path::new("Cookies")));
        assert!(!is_config(Path::new(".env")));
    }
}
