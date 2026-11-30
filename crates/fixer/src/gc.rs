use crate::config::FixerConfig;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::SystemTime;

#[derive(Debug, Clone, Default)]
pub struct GcOptions {
    pub dry_run: bool,
    pub skip_sync: bool,
    pub include_sources: bool,
    pub retention_days: Option<u64>,
    pub protected_paths: Vec<PathBuf>,
    /// Perf capture files that open proposals or checkpoints still reference.
    pub protected_perf_paths: Vec<PathBuf>,
    /// Only reclaim perf captures (the cheap pass the daemon loop runs itself).
    pub perf_only: bool,
}

/// A perf capture younger than this may still be written by `perf record`.
const PERF_IN_PROGRESS_GRACE_SECONDS: i64 = 10 * 60;

#[derive(Debug, Clone)]
pub struct GcOutcome {
    pub sync_attempted: bool,
    pub sync_skipped_reason: Option<String>,
    pub sync_warning: Option<String>,
    pub entries: Vec<GcEntry>,
    pub bytes_reclaimed: u64,
}

#[derive(Debug, Clone)]
pub struct GcEntry {
    pub path: PathBuf,
    pub kind: GcEntryKind,
    pub reason: String,
    pub bytes: u64,
    pub removed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcEntryKind {
    ProposalBundle,
    Investigation,
    PerfSample,
    SourceCheckout,
}

pub fn collect_gc_candidates(config: &FixerConfig, options: &GcOptions) -> Result<Vec<GcEntry>> {
    let retention_days = options
        .retention_days
        .unwrap_or(config.service.hotspot_investigation_retention_days);
    let mut entries = Vec::new();

    if !options.perf_only {
        entries.extend(collect_proposal_candidates(
            &config.service.state_dir.join("proposals"),
            options
                .retention_days
                .unwrap_or(config.service.proposal_bundle_retention_days),
            config.service.proposal_bundle_keep_per_opportunity,
            &options
                .protected_paths
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
        )?);
        entries.extend(collect_aged_directory_candidates(
            &config.service.state_dir.join("investigations"),
            retention_days,
            GcEntryKind::Investigation,
            "investigation artifact older than retention window",
        )?);
    }
    entries.extend(collect_perf_candidates(
        &config.service.state_dir.join("perf"),
        options
            .retention_days
            .unwrap_or(config.service.perf_retention_days),
        config.service.perf_max_bytes,
        &options
            .protected_perf_paths
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
    )?);

    if options.include_sources && !options.perf_only {
        entries.extend(collect_source_candidates(
            &config.service.state_dir.join("sources"),
            retention_days,
        )?);
    }

    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

pub fn apply_gc_candidates(candidates: &mut [GcEntry], dry_run: bool) -> Result<u64> {
    let mut reclaimed: u64 = 0;
    for candidate in candidates {
        if dry_run {
            continue;
        }
        let removed = if candidate.kind == GcEntryKind::PerfSample {
            remove_perf_scratch(candidate)
        } else {
            remove_gc_path(&candidate.path).map(|()| true)
        }
        .with_context(|| format!("failed to remove gc candidate {}", candidate.path.display()))?;
        if !removed {
            continue;
        }
        candidate.removed = true;
        reclaimed = reclaimed.saturating_add(candidate.bytes);
    }
    Ok(reclaimed)
}

fn collect_proposal_candidates(
    root: &Path,
    retention_days: u64,
    keep_per_opportunity: usize,
    protected_paths: &BTreeSet<PathBuf>,
) -> Result<Vec<GcEntry>> {
    if !root.exists() {
        return Ok(Vec::new());
    }

    let keep_per_opportunity = keep_per_opportunity.max(1);
    let cutoff = cutoff_for_retention(retention_days);
    let mut grouped: BTreeMap<String, Vec<(DateTime<Utc>, PathBuf)>> = BTreeMap::new();

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some((opportunity_id, _)) = file_name.split_once('-') else {
            continue;
        };
        if opportunity_id.parse::<i64>().is_err() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);
        grouped
            .entry(opportunity_id.to_string())
            .or_default()
            .push((modified, path));
    }

    let mut candidates = Vec::new();
    for bundles in grouped.values_mut() {
        bundles.sort_by(|left, right| right.0.cmp(&left.0));
        for (index, (modified, path)) in bundles.iter().enumerate() {
            let stale = *modified < cutoff;
            if index >= keep_per_opportunity || stale {
                if protected_paths.contains(path) {
                    continue;
                }
                let reason = if index >= keep_per_opportunity {
                    format!(
                        "proposal bundle exceeds keep-per-opportunity limit ({keep_per_opportunity})"
                    )
                } else {
                    "proposal bundle older than retention window".to_string()
                };
                candidates.push(GcEntry {
                    path: path.clone(),
                    kind: GcEntryKind::ProposalBundle,
                    reason,
                    bytes: path_size(path)?,
                    removed: false,
                });
            }
        }
    }
    Ok(candidates)
}

fn collect_aged_directory_candidates(
    root: &Path,
    retention_days: u64,
    kind: GcEntryKind,
    reason: &str,
) -> Result<Vec<GcEntry>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let cutoff = cutoff_for_retention(retention_days);
    let mut candidates = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() || modified_at(&path)? >= cutoff {
            continue;
        }
        candidates.push(GcEntry {
            bytes: path_size(&path)?,
            path,
            kind,
            reason: reason.to_string(),
            removed: false,
        });
    }
    Ok(candidates)
}

/// Raw `perf record` outputs are local collector scratch. Federation uploads
/// the structured findings derived from them. Require the collector's filename
/// and perf header (or an empty failed capture) before reclaiming a file.
fn is_perf_scratch(path: &Path, bytes: u64) -> bool {
    static CAPTURE_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}(\.[0-9]{3,9})?\+00-00-[A-Za-z0-9-]*\.data$").unwrap()
    });
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !CAPTURE_NAME.is_match(name) {
        return false;
    }
    if bytes == 0 {
        return true;
    }
    let mut magic = [0; 8];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok()
        && matches!(&magic, b"PERFILE2" | b"2ELIFREP")
}

/// Perf captures are write-once and large. Remove the ones past the retention
/// window, then the oldest remaining ones until the directory fits `max_bytes`.
/// Files that live work references, and files young enough to still be written
/// by `perf record`, are never candidates.
fn collect_perf_candidates(
    root: &Path,
    retention_days: u64,
    max_bytes: u64,
    protected: &BTreeSet<PathBuf>,
) -> Result<Vec<GcEntry>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let cutoff = cutoff_for_retention(retention_days);
    let in_progress_after = Utc::now() - ChronoDuration::seconds(PERF_IN_PROGRESS_GRACE_SECONDS);
    let mut files = Vec::new();
    let mut total: u64 = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        total = total.saturating_add(metadata.len());
        let modified = DateTime::<Utc>::from(metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH));
        if modified >= in_progress_after || protected.contains(&path) {
            continue;
        }
        files.push((modified, metadata.len(), path));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.2.cmp(&right.2)));

    let mut candidates = Vec::new();
    for (modified, bytes, path) in files {
        let reason = if modified < cutoff {
            "perf sample older than retention window"
        } else if total > max_bytes {
            "perf directory exceeds size cap"
        } else {
            continue;
        };
        if !is_perf_scratch(&path, bytes) {
            continue;
        }
        total = total.saturating_sub(bytes);
        candidates.push(GcEntry {
            path,
            kind: GcEntryKind::PerfSample,
            reason: reason.to_string(),
            bytes,
            removed: false,
        });
    }
    Ok(candidates)
}

fn collect_source_candidates(root: &Path, retention_days: u64) -> Result<Vec<GcEntry>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut candidates = Vec::new();
    for family in fs::read_dir(root)? {
        let family = family?;
        let family_path = family.path();
        if !family_path.is_dir() {
            continue;
        }
        candidates.extend(collect_aged_directory_candidates(
            &family_path,
            retention_days,
            GcEntryKind::SourceCheckout,
            "source checkout older than retention window",
        )?);
    }
    candidates.retain(|entry| !is_dirty_git_checkout(&entry.path));
    Ok(candidates)
}

fn is_dirty_git_checkout(path: &Path) -> bool {
    if !path.join(".git").exists() {
        return false;
    }
    let Ok(output) = crate::safe_git::run(
        Some(path),
        &[std::ffi::OsStr::new("status"), std::ffi::OsStr::new("--porcelain")],
        std::time::Duration::from_secs(60),
    ) else {
        return true;
    };
    !output.status.success() || !output.stdout.is_empty()
}

fn cutoff_for_retention(retention_days: u64) -> DateTime<Utc> {
    Utc::now() - ChronoDuration::seconds((retention_days.saturating_mul(24 * 60 * 60)) as i64)
}

fn modified_at(path: &Path) -> Result<DateTime<Utc>> {
    Ok(DateTime::<Utc>::from(
        fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?
            .modified()
            .unwrap_or(SystemTime::UNIX_EPOCH),
    ))
}

fn path_size(path: &Path) -> Result<u64> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        return Ok(0);
    }

    let mut total: u64 = 0;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        total = total.saturating_add(path_size(&entry.path())?);
    }
    Ok(total)
}

fn remove_perf_scratch(candidate: &GcEntry) -> Result<bool> {
    let path = &candidate.path;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let grace = Utc::now() - ChronoDuration::seconds(PERF_IN_PROGRESS_GRACE_SECONDS);
    if !metadata.is_file()
        || metadata.len() != candidate.bytes
        || DateTime::<Utc>::from(metadata.modified()?) >= grace
        || !is_perf_scratch(path, metadata.len())
    {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn remove_gc_path(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if metadata.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        GcEntryKind, GcOptions, apply_gc_candidates, collect_gc_candidates,
        collect_perf_candidates, collect_proposal_candidates,
    };
    use crate::config::FixerConfig;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::Duration;
    use std::time::SystemTime;
    use tempfile::tempdir;

    #[test]
    fn proposal_gc_keeps_the_newest_bundle_per_opportunity() {
        let dir = tempdir().unwrap();
        let old_bundle = dir.path().join("42-old");
        let new_bundle = dir.path().join("42-new");
        fs::create_dir_all(&old_bundle).unwrap();
        fs::write(old_bundle.join("payload"), "old").unwrap();
        thread::sleep(Duration::from_millis(20));
        fs::create_dir_all(&new_bundle).unwrap();
        fs::write(new_bundle.join("payload"), "new").unwrap();

        let candidates = collect_proposal_candidates(dir.path(), 365, 1, &BTreeSet::new()).unwrap();

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].kind, GcEntryKind::ProposalBundle);
        assert_eq!(candidates[0].path, old_bundle);
    }

    #[test]
    fn dry_run_reports_candidates_without_removing_them() {
        let dir = tempdir().unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().to_path_buf();
        config.service.proposal_bundle_keep_per_opportunity = 1;
        fs::create_dir_all(dir.path().join("proposals/7-a")).unwrap();
        thread::sleep(Duration::from_millis(20));
        fs::create_dir_all(dir.path().join("proposals/7-b")).unwrap();
        fs::create_dir_all(dir.path().join("perf")).unwrap();
        perf_file(&dir.path().join("perf"), "sample", 16, 30);

        let mut candidates = collect_gc_candidates(
            &config,
            &GcOptions {
                dry_run: true,
                retention_days: Some(0),
                ..GcOptions::default()
            },
        )
        .unwrap();
        let reclaimed = apply_gc_candidates(&mut candidates, true).unwrap();

        assert_eq!(reclaimed, 0);
        assert!(dir.path().join("proposals/7-a").exists());
        assert!(
            dir.path()
                .join("perf")
                .join(capture_name("sample"))
                .exists()
        );
        assert!(candidates.iter().any(|entry| entry.bytes > 0));
    }

    #[test]
    fn source_gc_requires_explicit_opt_in() {
        let dir = tempdir().unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().to_path_buf();
        fs::create_dir_all(dir.path().join("sources/debian/pkg-1.0")).unwrap();

        let without_sources = collect_gc_candidates(
            &config,
            &GcOptions {
                retention_days: Some(0),
                ..GcOptions::default()
            },
        )
        .unwrap();
        let with_sources = collect_gc_candidates(
            &config,
            &GcOptions {
                include_sources: true,
                retention_days: Some(0),
                ..GcOptions::default()
            },
        )
        .unwrap();

        assert!(
            without_sources
                .iter()
                .all(|entry| entry.kind != GcEntryKind::SourceCheckout)
        );
        assert!(
            with_sources
                .iter()
                .any(|entry| entry.kind == GcEntryKind::SourceCheckout)
        );
    }

    #[test]
    fn proposal_gc_preserves_database_referenced_bundles() {
        let dir = tempdir().unwrap();
        let protected_bundle = dir.path().join("42-protected");
        let orphan_bundle = dir.path().join("42-orphan");
        fs::create_dir_all(&protected_bundle).unwrap();
        fs::write(protected_bundle.join("payload"), "published patch").unwrap();
        thread::sleep(Duration::from_millis(20));
        fs::create_dir_all(&orphan_bundle).unwrap();
        fs::write(orphan_bundle.join("payload"), "orphan").unwrap();

        let candidates = collect_proposal_candidates(
            dir.path(),
            0,
            1,
            &BTreeSet::from([protected_bundle.clone()]),
        )
        .unwrap();

        assert!(
            !candidates
                .iter()
                .any(|entry| entry.path == protected_bundle)
        );
        assert!(candidates.iter().any(|entry| entry.path == orphan_bundle));
    }

    fn capture_name(name: &str) -> String {
        format!("2026-01-02T03-04-05.123456789+00-00-{name}.data")
    }

    fn perf_file(dir: &Path, name: &str, bytes: usize, age_days: u64) -> PathBuf {
        let path = dir.join(capture_name(name));
        let mut data = vec![0_u8; bytes];
        data[..8].copy_from_slice(b"PERFILE2");
        fs::write(&path, data).unwrap();
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_days * 24 * 60 * 60))
            .unwrap();
        path
    }

    fn removed_names(candidates: &[super::GcEntry]) -> BTreeSet<String> {
        candidates
            .iter()
            .map(|entry| {
                entry
                    .path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn perf_gc_ages_out_old_captures_only() {
        let dir = tempdir().unwrap();
        perf_file(dir.path(), "old", 10, 30);
        perf_file(dir.path(), "recent", 10, 1);

        let candidates =
            collect_perf_candidates(dir.path(), 7, u64::MAX, &BTreeSet::new()).unwrap();

        assert_eq!(
            removed_names(&candidates),
            BTreeSet::from([capture_name("old")])
        );
        assert!(
            candidates
                .iter()
                .all(|entry| entry.kind == GcEntryKind::PerfSample)
        );
    }

    #[test]
    fn perf_gc_size_cap_removes_oldest_first() {
        let dir = tempdir().unwrap();
        perf_file(dir.path(), "a-oldest", 100, 3);
        perf_file(dir.path(), "b-middle", 100, 2);
        perf_file(dir.path(), "c-newest", 100, 1);

        let candidates = collect_perf_candidates(dir.path(), 7, 150, &BTreeSet::new()).unwrap();

        assert_eq!(
            removed_names(&candidates),
            BTreeSet::from([capture_name("a-oldest"), capture_name("b-middle")])
        );
    }

    #[test]
    fn perf_gc_keeps_referenced_captures_even_when_old_or_over_cap() {
        let dir = tempdir().unwrap();
        let referenced = perf_file(dir.path(), "referenced", 100, 30);
        perf_file(dir.path(), "stale", 100, 30);
        let protected = BTreeSet::from([referenced.clone()]);

        let candidates = collect_perf_candidates(dir.path(), 7, 10, &protected).unwrap();

        assert_eq!(
            removed_names(&candidates),
            BTreeSet::from([capture_name("stale")])
        );
    }

    #[test]
    fn perf_gc_never_removes_a_capture_still_being_written() {
        let dir = tempdir().unwrap();
        // Written just now: even with retention 0 and a zero cap it must stay.
        perf_file(dir.path(), "writing", 100, 0);

        let candidates = collect_perf_candidates(dir.path(), 0, 0, &BTreeSet::new()).unwrap();

        assert!(candidates.is_empty());
    }

    #[test]
    fn perf_gc_keeps_unknown_files_and_accepts_empty_failed_captures() {
        let dir = tempdir().unwrap();
        let wrong_name = dir.path().join("manual.data");
        let wrong_format = dir.path().join(capture_name("other"));
        let failed_capture = dir.path().join(capture_name("failed"));
        fs::write(&wrong_name, b"PERFILE2").unwrap();
        fs::write(&wrong_format, b"unknown payload").unwrap();
        fs::write(&failed_capture, b"").unwrap();
        for path in [&wrong_name, &wrong_format, &failed_capture] {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(86_400))
                .unwrap();
        }

        let mut candidates = collect_perf_candidates(dir.path(), 0, 0, &BTreeSet::new()).unwrap();
        assert_eq!(
            removed_names(&candidates),
            BTreeSet::from([capture_name("failed")])
        );
        apply_gc_candidates(&mut candidates, false).unwrap();
        assert!(wrong_name.exists());
        assert!(wrong_format.exists());
        assert!(!failed_capture.exists());
    }

    #[test]
    fn perf_gc_skips_disappeared_or_replaced_candidates() {
        let dir = tempdir().unwrap();
        let replaced = perf_file(dir.path(), "replaced", 32, 30);
        let removed = perf_file(dir.path(), "removed", 32, 30);
        let mut candidates = collect_perf_candidates(dir.path(), 7, 0, &BTreeSet::new()).unwrap();
        assert_eq!(candidates.len(), 2);

        fs::remove_file(removed).unwrap();
        fs::remove_file(&replaced).unwrap();
        fs::create_dir(&replaced).unwrap();
        assert_eq!(apply_gc_candidates(&mut candidates, false).unwrap(), 0);
        assert!(replaced.is_dir());
    }

    #[test]
    fn perf_only_gc_leaves_other_artifact_kinds_alone() {
        let dir = tempdir().unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().to_path_buf();
        config.service.perf_retention_days = 7;
        fs::create_dir_all(dir.path().join("perf")).unwrap();
        perf_file(&dir.path().join("perf"), "old", 10, 30);
        fs::create_dir_all(dir.path().join("proposals/7-a")).unwrap();
        fs::create_dir_all(dir.path().join("proposals/7-b")).unwrap();
        fs::create_dir_all(dir.path().join("proposals/7-c")).unwrap();

        let mut candidates = collect_gc_candidates(
            &config,
            &GcOptions {
                perf_only: true,
                ..GcOptions::default()
            },
        )
        .unwrap();
        apply_gc_candidates(&mut candidates, false).unwrap();

        assert!(!dir.path().join("perf").join(capture_name("old")).exists());
        assert!(dir.path().join("proposals/7-a").exists());
        assert!(dir.path().join("proposals/7-b").exists());
        assert!(dir.path().join("proposals/7-c").exists());
    }
}
