use crate::adapters::{inspect_repo, resolve_repo_root};
use crate::capabilities::detect_capabilities;
use crate::config::FixerConfig;
use crate::models::{FindingInput, ObservedArtifact, PopularBinaryProfile};
use crate::storage::Store;
use crate::util::{
    command_exists, command_output_in_dir_with_timeout, command_output_os_with_timeout,
    command_output_with_timeout, find_postgres_binary, hash_text, maybe_canonicalize, now_rfc3339,
};
use crate::workspace::resolve_installed_package_metadata;
use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration as StdDuration;

// Keep a slightly wider target window so a single unexpectedly hot daemon does not
// crowd out the next-most-interesting runaway candidate for the entire cycle.
const PERF_PROFILE_TARGET_LIMIT: usize = 5;
const PERF_TOP_HOTSPOTS_PER_TARGET: usize = 3;
const PERF_REPORT_LIMIT: usize = 12;
const PERF_FIELD_SEPARATOR: &str = "\x1f";
const COREDUMP_FETCH_MIN: usize = 50;
const COREDUMP_FETCH_MAX: usize = 200;
const COREDUMP_FETCH_MULTIPLIER: usize = 8;
const BASIC_COMMAND_TIMEOUT_SECONDS: u64 = 2;
const GO_BUILDINFO_MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const COREDUMP_COMMAND_TIMEOUT_SECONDS: u64 = 10;
const COREDUMP_DEBUG_TIMEOUT_SECONDS: u64 = 45;
const COREDUMP_DEBUG_CHAR_LIMIT: usize = 128 * 1024;
const COREDUMP_DEBUG_MAX_AGE_SECONDS: i64 = 60 * 60;
const COREDUMP_DEBUG_MAX_CORE_BYTES: i64 = 64 * 1024 * 1024;
const ETHTOOL_COMMAND_TIMEOUT_SECONDS: u64 = 5;
const JOURNALCTL_COMMAND_TIMEOUT_SECONDS: u64 = 15;
const KERNEL_MODULE_COMMAND_TIMEOUT_SECONDS: u64 = 5;
const PACKAGE_LOOKUP_COMMAND_TIMEOUT_SECONDS: u64 = 5;
const POSTGRES_COMMAND_TIMEOUT_SECONDS: u64 = 5;
const RUNAWAY_INVESTIGATION_SUBSYSTEM: &str = "runaway-process";
const STUCK_PROCESS_INVESTIGATION_SUBSYSTEM: &str = "stuck-process";
const DESKTOP_RESUME_INVESTIGATION_SUBSYSTEM: &str = "desktop-resume";
const DESKTOP_GRAPHICS_SESSION_INVESTIGATION_SUBSYSTEM: &str = "desktop-graphics-session";
const DESKTOP_INPUT_CONFIG_INVESTIGATION_SUBSYSTEM: &str = "desktop-input-config";
const DBUS_WEDGE_INVESTIGATION_SUBSYSTEM: &str = "dbus-wedge";
const NETWORK_DRIVER_HANG_INVESTIGATION_SUBSYSTEM: &str = "network-driver-hang";
static DKMS_STATUS_OUTPUT_CACHE: OnceLock<Mutex<Option<Option<String>>>> = OnceLock::new();
static MODINFO_MODULE_PATH_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> =
    OnceLock::new();
static MODINFO_VERSION_CACHE: OnceLock<Mutex<HashMap<PathBuf, Option<String>>>> = OnceLock::new();
static PATH_PACKAGE_CACHE: OnceLock<Mutex<HashMap<PathBuf, Option<String>>>> = OnceLock::new();
const RUNAWAY_STRACE_EXCERPT_LIMIT: usize = 24;
const RUNAWAY_TOP_SYSCALL_LIMIT: usize = 6;
const RUNAWAY_SEQUENCE_WINDOW: usize = 3;
const RUNAWAY_BACKTRACE_FRAME_LIMIT: usize = 8;
const RUNAWAY_BACKTRACE_CLUSTER_LIMIT: usize = 6;
const STUCK_PROCESS_FD_TARGET_LIMIT: usize = 8;

mod dbus_wedge;

#[derive(Debug, Default, Clone)]
pub struct CollectReport {
    pub capabilities_seen: usize,
    pub artifacts_seen: usize,
    pub findings_seen: usize,
}

pub fn collect_once(config: &FixerConfig, store: &Store) -> Result<CollectReport> {
    let capabilities = detect_capabilities();
    store.sync_capabilities(&capabilities)?;

    let mut report = CollectReport {
        capabilities_seen: capabilities.len(),
        ..CollectReport::default()
    };

    if config.service.collect_processes {
        report.artifacts_seen += collect_process_artifacts(store)?;
        report.findings_seen += collect_stuck_process_investigations(config, store)?;
    }
    report.findings_seen += dbus_wedge::collect_dbus_wedge_investigations(config, store)?;
    report.artifacts_seen += collect_repos(&config.service.watched_repos, store)?;
    if config.service.collect_crashes {
        report.findings_seen += collect_crashes(config, store)?;
    }
    if config.service.collect_warnings {
        report.findings_seen += collect_warning_logs(config, store)?;
        report.findings_seen += collect_kernel_oom_kill_investigations(config, store)?;
        report.findings_seen += collect_desktop_resume_investigations(config, store)?;
        report.findings_seen += collect_desktop_graphics_session_investigations(config, store)?;
        report.findings_seen += collect_network_driver_hang_investigations(config, store)?;
        report.findings_seen += collect_kernel_warnings(config, store)?;
        report.findings_seen += collect_postgres_collation_mismatches(store)?;
    }
    if config.service.collect_perf {
        report.findings_seen += collect_perf_hotspots(config, store)?;
    }
    if config.service.collect_bpftrace {
        report.findings_seen += collect_bpftrace(config, store)?;
    }
    Ok(report)
}

pub fn collect_complaint_context(description: &str, store: &Store) -> Result<CollectReport> {
    let mut report = CollectReport::default();
    if let Some(event) = collect_kde_keyboard_layout_complaint_context(description) {
        report.artifacts_seen += 1;
        let package_name = event.package_name.clone();
        let mut details = json!({
            "subsystem": DESKTOP_INPUT_CONFIG_INVESTIGATION_SUBSYSTEM,
            "profile_target": {
                "name": event.target_name(),
                "package_name": event.package_name,
            },
            "loop_classification": "desktop-input-config-mismatch",
            "loop_confidence": 0.97,
            "loop_explanation": event.public_summary(),
            "complaint_hint": "keyboard-layout",
            "current_desktop": event.current_desktop,
            "session_type": event.session_type,
            "config_path": event.config_path,
            "shortcut_config_path": event.shortcut_config_path,
            "system_keyboard_path": event.system_keyboard_path,
            "layout_list": event.layout_list,
            "layout_count": event.layout_count(),
            "layout_loop_count": event.layout_loop_count,
            "xkb_options": event.xkb_options,
            "caps_switch_enabled": event.caps_switch_enabled,
            "spare_layouts_enabled": event.spare_layouts_enabled(),
            "system_layout_list": event.system_layout_list,
            "system_xkb_options": event.system_xkb_options,
            "system_layout_mismatch": event.system_layout_mismatch(),
            "switch_to_next_shortcut": event.switch_to_next_shortcut,
            "switch_to_last_used_shortcut": event.switch_to_last_used_shortcut,
            "package_name": event.package_name,
            "package_metadata": event.package_metadata,
            "related_packages": event.related_packages,
            "likely_external_root_cause": false,
        });
        if let Some(pkg) = details.get("package_name").and_then(Value::as_str) {
            if let Some(version) = installed_version_for_package(pkg) {
                details["installed_package_version"] = json!(version);
            }
        }
        add_env_context(&mut details);
        let fingerprint = hash_text(format!(
            "desktop-input-config:{}:{}:{}:{}:{}:{}",
            details
                .get("current_desktop")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            details
                .get("session_type")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            details
                .get("layout_count")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            details
                .get("layout_loop_count")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            details
                .get("caps_switch_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            details
                .get("system_layout_mismatch")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ));
        let finding = FindingInput {
            kind: "investigation".to_string(),
            title: format!(
                "KDE keyboard layout config investigation for {}",
                event.target_name()
            ),
            severity: "medium".to_string(),
            fingerprint,
            summary: event.public_summary(),
            details,
            artifact: Some(ObservedArtifact {
                kind: "config".to_string(),
                name: event
                    .config_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("kxkbrc")
                    .to_string(),
                path: Some(event.config_path.clone()),
                package_name,
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "complaint-kde-keyboard-layout",
                }),
            }),
            repo_root: None,
            ecosystem: None,
        };
        let _ = store.record_finding(&finding)?;
        report.findings_seen += 1;
    }
    Ok(report)
}

fn collect_process_artifacts(store: &Store) -> Result<usize> {
    let cpu_percents = current_process_cpu_percents();
    let mut seen = BTreeMap::<PathBuf, ProcessArtifactStats>::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        let exe_link = entry.path().join("exe");
        if let Ok(path) = fs::read_link(&exe_link) {
            let stats = seen.entry(path).or_default();
            stats.process_count += 1;
            let cpu_percent = cpu_percents.get(&pid).copied().unwrap_or_default();
            stats.total_cpu_percent += cpu_percent;
            stats.max_cpu_percent = stats.max_cpu_percent.max(cpu_percent);
        }
    }

    let total = seen.len();
    let current_paths = seen.keys().cloned().collect::<Vec<_>>();
    for (path, stats) in seen {
        let canonical = maybe_canonicalize(&path);
        let package_name = map_path_to_package(&canonical);
        let artifact = ObservedArtifact {
            kind: "binary".to_string(),
            name: canonical
                .file_name()
                .and_then(|x| x.to_str())
                .unwrap_or("binary")
                .to_string(),
            path: Some(canonical),
            package_name,
            repo_root: None,
            ecosystem: None,
            metadata: json!({
                "source": "proc",
                "process_count": stats.process_count,
                "total_cpu_percent": stats.total_cpu_percent,
                "max_cpu_percent": stats.max_cpu_percent,
                "collected_at": now_rfc3339(),
            }),
        };
        let _ = store.upsert_artifact(&artifact)?;
    }
    store.prune_proc_binary_artifacts(&current_paths)?;
    Ok(total)
}

#[derive(Debug, Default, Clone, Copy)]
struct ProcessArtifactStats {
    process_count: usize,
    total_cpu_percent: f64,
    max_cpu_percent: f64,
}

fn current_process_cpu_percents() -> HashMap<i32, f64> {
    let mut percents = HashMap::new();
    let output = match Command::new("ps")
        .env("LC_ALL", "C")
        .args(["-eo", "pid=,pcpu="])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return percents,
    };
    let raw = String::from_utf8_lossy(&output.stdout);
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(pid) = parts.next().and_then(|value| value.parse::<i32>().ok()) else {
            continue;
        };
        let Some(cpu_percent) = parts.next().and_then(|value| value.parse::<f64>().ok()) else {
            continue;
        };
        percents.insert(pid, cpu_percent.max(0.0));
    }
    percents
}

#[derive(Debug, Clone)]
struct StuckProcessSample {
    pid: i32,
    comm: String,
    executable: Option<PathBuf>,
    package_name: Option<String>,
    runtime_seconds: u64,
}

#[derive(Debug, Clone)]
struct StuckProcessGroup {
    name: String,
    executable: Option<PathBuf>,
    package_name: Option<String>,
    pids: Vec<i32>,
    sample_pid: i32,
    sample_runtime_seconds: u64,
    comm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelOomKillEvent {
    process_name: String,
    pid: i32,
    uid: u32,
    total_vm_kb: u64,
    anon_rss_kb: u64,
    file_rss_kb: u64,
    shmem_rss_kb: u64,
    oom_score_adj: i32,
    constraint: Option<String>,
    cpuset: Option<String>,
    task_memcg: Option<String>,
    cgroup_target: Option<String>,
    invoker: Option<String>,
    killed_line: String,
    oom_kill_line: Option<String>,
    invoker_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopResumeFailureEvent {
    driver: String,
    session_type: String,
    display_manager: String,
    crashed_processes: Vec<String>,
    gpu_error_lines: Vec<String>,
    session_error_lines: Vec<String>,
    suspend_line: Option<String>,
    resume_line: String,
    display_restart_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopGraphicsSessionFailureEvent {
    driver: Option<String>,
    session_type: String,
    current_desktop: String,
    compositor: Option<String>,
    affected_apps: Vec<String>,
    crashed_processes: Vec<String>,
    warning_lines: Vec<String>,
    crash_lines: Vec<String>,
    session_error_lines: Vec<String>,
    marker_kinds: Vec<String>,
    package_name: Option<String>,
    package_metadata: Option<RunawayPackageMetadata>,
}

impl DesktopGraphicsSessionFailureEvent {
    fn target_name(&self) -> String {
        let desktop = if self.current_desktop.trim().is_empty() {
            "desktop".to_string()
        } else {
            self.current_desktop.clone()
        };
        let session = match self.session_type.as_str() {
            "wayland" => "Wayland",
            "x11" => "X11",
            _ => "desktop",
        };
        match self.driver.as_deref() {
            Some(driver) if !driver.trim().is_empty() => {
                format!("{desktop} {session} desktop ({driver})")
            }
            _ => format!("{desktop} {session} desktop"),
        }
    }

    fn public_summary(&self) -> String {
        let apps = self
            .affected_apps
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let app_summary = if apps.is_empty() {
            "multiple desktop apps".to_string()
        } else {
            apps
        };
        let crash_summary = if self.crashed_processes.is_empty() {
            "without a captured coredump".to_string()
        } else {
            format!("with crashes in {}", self.crashed_processes.join(", "))
        };
        format!(
            "Repeated EGL/Mesa/Qt desktop warnings affected {} on {} {}, {}.",
            app_summary,
            self.current_desktop,
            self.session_type.to_uppercase(),
            crash_summary
        )
    }

    fn has_compositor_stall_marker(&self) -> bool {
        self.session_error_lines.iter().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("wayland compositor doesn't seem to be processing events fast enough")
                || lower.contains("main thread was hanging temporarily")
        })
    }

    fn profile_target_names(&self) -> Vec<&'static str> {
        match self.compositor.as_deref() {
            Some("kwin_wayland") => {
                vec!["kwin_wayland", "kwin_wayland_wrapper", "kwin_wayland_drm"]
            }
            Some("kwin_x11") => vec!["kwin_x11"],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopInputConfigEvent {
    current_desktop: String,
    session_type: String,
    config_path: PathBuf,
    shortcut_config_path: Option<PathBuf>,
    system_keyboard_path: Option<PathBuf>,
    layout_list: Vec<String>,
    layout_loop_count: Option<usize>,
    xkb_options: Vec<String>,
    system_layout_list: Vec<String>,
    system_xkb_options: Vec<String>,
    caps_switch_enabled: bool,
    switch_to_next_shortcut: Option<String>,
    switch_to_last_used_shortcut: Option<String>,
    package_name: Option<String>,
    package_metadata: Option<RunawayPackageMetadata>,
    related_packages: Vec<String>,
}

impl DesktopInputConfigEvent {
    fn layout_count(&self) -> usize {
        self.layout_list.len()
    }

    fn spare_layouts_enabled(&self) -> bool {
        self.layout_loop_count
            .is_some_and(|count| count > 0 && count < self.layout_count())
    }

    fn system_layout_mismatch(&self) -> bool {
        !self.system_layout_list.is_empty() && self.system_layout_list != self.layout_list
    }

    fn target_name(&self) -> String {
        let desktop = if self.current_desktop.trim().is_empty() {
            "desktop".to_string()
        } else {
            self.current_desktop.clone()
        };
        let session = match self.session_type.as_str() {
            "wayland" => "Wayland",
            "x11" => "X11",
            _ => "desktop",
        };
        format!("{desktop} {session} keyboard layout stack")
    }

    fn public_summary(&self) -> String {
        let mut summary = format!(
            "KDE keyboard layout config enables {} layout(s)",
            self.layout_count()
        );
        if self.spare_layouts_enabled() {
            summary.push_str(&format!(
                " with Spare Layouts loop count {}",
                self.layout_loop_count.unwrap_or_default()
            ));
        }
        if self.caps_switch_enabled {
            summary.push_str(" and Caps Lock is configured as a layout switch");
        }
        if self.system_layout_mismatch() {
            summary.push_str(
                ", while /etc/default/keyboard still describes a different XKB layout set",
            );
        }
        summary.push_str(", which points at plasma-desktop keyboard layout handling rather than a generic Wayland graphics failure.");
        summary
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkDriverHangEvent {
    driver: String,
    interface: String,
    pci_address: Option<String>,
    hang_type: String,
    hang_lines: Vec<String>,
    register_dump: Vec<String>,
    link_events: Vec<String>,
    ethtool_driver_info: Option<String>,
    ethtool_stats: Option<String>,
    eee_enabled: Option<bool>,
    pci_device_info: Option<String>,
    module_params: BTreeMap<String, String>,
}

impl NetworkDriverHangEvent {
    fn public_summary(&self) -> String {
        let loc = self.pci_address.as_deref().unwrap_or("unknown PCI");
        match self.hang_type.as_str() {
            "hardware-unit-hang" => format!(
                "{} ({}) detected a hardware unit hang on {}, requiring adapter reset.",
                self.driver, loc, self.interface
            ),
            _ => format!(
                "{} ({}) transmit queue timed out on {}.",
                self.driver, loc, self.interface
            ),
        }
    }

    fn package_name(&self) -> Option<String> {
        Some(current_kernel_image_package_name())
    }
}

fn collect_stuck_process_investigations(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !config.service.auto_investigate_stuck_processes {
        return Ok(0);
    }
    let groups = collect_stuck_process_groups(config)?;
    if groups.is_empty() {
        return Ok(0);
    }
    let investigations_dir = config.service.state_dir.join("investigations");
    fs::create_dir_all(&investigations_dir)?;
    prune_runaway_investigation_artifacts(
        &investigations_dir,
        config.service.hotspot_investigation_retention_days,
    )?;
    let richer_evidence_allowed = richer_evidence_enabled(config, store);
    let mut count = 0;
    let mut assessed_sources = Vec::new();
    let mut current_fingerprints = Vec::new();

    for group in groups
        .into_iter()
        .take(config.service.stuck_process_investigation_limit)
    {
        let source_fingerprint = stuck_process_source_fingerprint(&group);
        assessed_sources.push(source_fingerprint.clone());
        if let Some(outcome) = maybe_record_stuck_process_investigation(
            config,
            store,
            &investigations_dir,
            &group,
            &source_fingerprint,
            richer_evidence_allowed,
        )? {
            current_fingerprints.push(outcome.finding_fingerprint);
            if outcome.created {
                count += 1;
            }
        }
    }

    if !assessed_sources.is_empty() {
        assessed_sources.sort();
        assessed_sources.dedup();
        current_fingerprints.sort();
        current_fingerprints.dedup();
        store
            .prune_stuck_process_investigation_findings(&assessed_sources, &current_fingerprints)?;
    }
    Ok(count)
}

fn collect_stuck_process_groups(config: &FixerConfig) -> Result<Vec<StuckProcessGroup>> {
    let uptime_seconds = system_uptime_seconds();
    let clock_ticks_per_second = clock_ticks_per_second();
    let mut groups = BTreeMap::<String, Vec<StuckProcessSample>>::new();
    let mut hung_task_pids: Option<BTreeSet<i32>> = None;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        let process_dir = entry.path();
        let Some(status_raw) = fs::read_to_string(process_dir.join("status")).ok() else {
            continue;
        };
        let Some(state) = process_state_from_status(&status_raw) else {
            continue;
        };
        if !state.starts_with('D') {
            continue;
        }
        let runtime_seconds = process_runtime_seconds(pid, uptime_seconds, clock_ticks_per_second)
            .unwrap_or_default();
        if runtime_seconds < config.service.stuck_process_min_runtime_seconds {
            continue;
        }
        let executable = fs::read_link(process_dir.join("exe"))
            .ok()
            .map(|path| maybe_canonicalize(&path));
        let comm = status_raw
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key.trim() == "Name").then(|| value.trim().to_string())
            })
            .or_else(|| process_comm(pid))
            .unwrap_or_else(|| "process".to_string());
        // Kernel threads such as jbd2/*, bch-reclaim/* and kworkers sit in D state
        // whenever they have nothing to do, for the whole uptime. D state alone is
        // therefore no signal for them; only the kernel's own hung-task report is.
        if is_kernel_thread(&status_raw, executable.as_deref(), &comm)
            && !hung_task_pids
                .get_or_insert_with(kernel_hung_task_pids)
                .contains(&pid)
        {
            continue;
        }
        let package_name = executable
            .as_deref()
            .and_then(map_path_to_package)
            .or_else(|| kernel_thread_package_name(&status_raw, executable.as_deref(), &comm));
        let group_key = executable
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| normalize_stuck_process_target_name(&comm));
        groups
            .entry(group_key)
            .or_default()
            .push(StuckProcessSample {
                pid,
                comm,
                executable,
                package_name,
                runtime_seconds,
            });
    }

    let mut result = groups
        .into_values()
        .filter_map(|mut samples| {
            samples.sort_by(|left, right| {
                right
                    .runtime_seconds
                    .cmp(&left.runtime_seconds)
                    .then_with(|| left.pid.cmp(&right.pid))
            });
            let sample = samples.first()?;
            let executable = sample.executable.clone();
            let name = executable
                .as_ref()
                .and_then(|path| path.file_name())
                .and_then(|value| value.to_str())
                .map(ToString::to_string)
                .unwrap_or_else(|| normalize_stuck_process_target_name(&sample.comm));
            Some(StuckProcessGroup {
                name,
                executable,
                package_name: sample.package_name.clone(),
                pids: samples.iter().map(|item| item.pid).collect(),
                sample_pid: sample.pid,
                sample_runtime_seconds: sample.runtime_seconds,
                comm: sample.comm.clone(),
            })
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| {
        right
            .pids
            .len()
            .cmp(&left.pids.len())
            .then_with(|| {
                right
                    .sample_runtime_seconds
                    .cmp(&left.sample_runtime_seconds)
            })
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(result)
}

/// Pids the kernel itself reported as hung (`INFO: task NAME:PID blocked for
/// more than N seconds`), plus the task owning the lock they wait on.
fn kernel_hung_task_pids() -> BTreeSet<i32> {
    let output = journalctl_output(&[
        "-k",
        "-b",
        "-g",
        "blocked for more than|is blocked on a mutex",
        "--no-pager",
    ]);
    hung_task_pids_from_kernel_log(&output)
}

fn hung_task_pids_from_kernel_log(output: &str) -> BTreeSet<i32> {
    static TASK: OnceLock<Regex> = OnceLock::new();
    let task_re = TASK.get_or_init(|| Regex::new(r"task (\S+):(\d+)\b").expect("valid task regex"));
    output
        .lines()
        .filter(|line| line.contains("blocked for more than") || line.contains("is blocked on a"))
        .flat_map(|line| {
            task_re
                .captures_iter(line)
                .filter_map(|captures| captures.get(2)?.as_str().parse::<i32>().ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn system_uptime_seconds() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|raw| raw.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or_default()
}

fn clock_ticks_per_second() -> f64 {
    command_output_with_timeout(
        "getconf",
        &["CLK_TCK"],
        StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()
    .and_then(|raw| raw.trim().parse::<f64>().ok())
    .filter(|value| *value > 0.0)
    .unwrap_or(100.0)
}

fn process_runtime_seconds(
    pid: i32,
    uptime_seconds: f64,
    clock_ticks_per_second: f64,
) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = raw.rsplit_once(") ")?.1;
    let fields = after_comm.split_whitespace().collect::<Vec<_>>();
    let start_ticks = fields.get(19)?.parse::<f64>().ok()?;
    let elapsed = uptime_seconds - (start_ticks / clock_ticks_per_second);
    (elapsed.is_finite() && elapsed >= 0.0).then_some(elapsed.floor() as u64)
}

fn stuck_process_source_fingerprint(group: &StuckProcessGroup) -> String {
    hash_text(format!(
        "stuck-process-source:{}:{}:{}",
        group
            .executable
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| normalize_stuck_process_target_name(&group.name)),
        group.package_name.as_deref().unwrap_or("unknown"),
        normalize_stuck_process_target_name(&group.comm),
    ))
}

fn normalize_stuck_process_target_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with("kworker") {
        return trimmed.to_string();
    }
    if let Some((_, suffix)) = trimmed.split_once('+') {
        let suffix = suffix.trim();
        if !suffix.is_empty() {
            return format!("kworker+{suffix}");
        }
    }
    "kworker".to_string()
}

fn kernel_thread_package_name(
    status_raw: &str,
    executable: Option<&Path>,
    comm: &str,
) -> Option<String> {
    if executable.is_some() {
        return None;
    }
    (status_reports_kernel_thread(status_raw) || looks_like_kernel_thread_name(comm))
        .then(current_kernel_image_package_name)
}

fn is_kernel_thread(status_raw: &str, executable: Option<&Path>, comm: &str) -> bool {
    executable.is_none()
        && (status_reports_kernel_thread(status_raw) || looks_like_kernel_thread_name(comm))
}

fn status_reports_kernel_thread(status_raw: &str) -> bool {
    status_raw.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        key.trim() == "Kthread" && value.trim() == "1"
    })
}

fn looks_like_kernel_thread_name(comm: &str) -> bool {
    let comm = comm.trim();
    comm.starts_with("kworker")
        || comm.starts_with("irq/")
        || comm.starts_with("kswapd")
        || comm.starts_with("kcompactd")
        || comm.starts_with("ksoftirqd/")
        || comm.starts_with("migration/")
        || comm.starts_with("watchdog/")
        || comm.starts_with("jbd2/")
        || comm.starts_with("bch-")
        || comm.starts_with("bcachefs")
        || comm == "oom_reaper"
}

fn collect_repos(repo_paths: &[PathBuf], store: &Store) -> Result<usize> {
    let mut count = 0;
    for repo in repo_paths {
        if !repo.exists() {
            continue;
        }
        let root = resolve_repo_root(repo);
        let root = maybe_canonicalize(&root);
        let insight = inspect_repo(&root);
        let name = insight
            .as_ref()
            .map(|x| x.display_name.clone())
            .unwrap_or_else(|| {
                root.file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or("repo")
                    .to_string()
            });
        let ecosystem = insight.as_ref().map(|x| x.ecosystem.clone());
        let metadata = insight
            .as_ref()
            .map(|x| {
                json!({
                    "owners": x.owners,
                    "summary": x.summary,
                    "upstream_url": x.upstream_url,
                    "bug_tracker_url": x.bug_tracker_url,
                    "validation": x.validation,
                    "metadata": x.metadata,
                })
            })
            .unwrap_or_else(|| json!({"summary": "Watched repo without detected adapter"}));
        let artifact = ObservedArtifact {
            kind: "repo".to_string(),
            name,
            path: Some(root.clone()),
            package_name: None,
            repo_root: Some(root.clone()),
            ecosystem: ecosystem.clone(),
            metadata,
        };
        let _ = store.upsert_artifact(&artifact)?;
        count += 1;

        if let Some(insight) = insight {
            if insight.upstream_url.is_none() {
                let finding = FindingInput {
                    kind: "repo".to_string(),
                    title: format!("Repo `{}` is missing upstream metadata", artifact.name),
                    severity: "low".to_string(),
                    fingerprint: hash_text(format!("repo-metadata-missing:{}", root.display())),
                    summary: "The watched repository does not expose an obvious upstream URL."
                        .to_string(),
                    details: json!({
                        "repo_root": root,
                        "ecosystem": insight.ecosystem,
                        "owners": insight.owners,
                    }),
                    artifact: Some(artifact.clone()),
                    repo_root: Some(root),
                    ecosystem,
                };
                let _ = store.record_finding(&finding)?;
            }
        }
    }
    Ok(count)
}

fn collect_crashes(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("coredumpctl")? {
        return Ok(0);
    }
    store.prune_stackless_crash_findings()?;
    let include_richer_evidence = richer_evidence_enabled(config, store);
    let fetch_limit = expanded_coredump_fetch_limit(config.service.coredump_limit);
    let output = command_output_with_timeout(
        "coredumpctl",
        &[
            "list",
            "--json=short",
            "--no-pager",
            "-n",
            &fetch_limit.to_string(),
        ],
        StdDuration::from_secs(COREDUMP_COMMAND_TIMEOUT_SECONDS),
    )?;
    if output.trim().is_empty() {
        return Ok(0);
    }
    let events: Vec<Value> = serde_json::from_str(&output).unwrap_or_default();
    let events = prioritize_coredump_events(events, config.service.coredump_limit);
    let mut count = 0;
    for event in events {
        let Some(pid) = event.get("pid").and_then(Value::as_i64) else {
            continue;
        };
        let info = command_output_with_timeout(
            "coredumpctl",
            &["info", "--no-pager", &pid.to_string()],
            StdDuration::from_secs(COREDUMP_COMMAND_TIMEOUT_SECONDS),
        )
        .unwrap_or_default();
        let Some(mut parsed) = parse_coredump_info(&info) else {
            continue;
        };
        let symbolization = improve_stack_symbols(&mut parsed);
        if parsed.primary_stack.is_empty() {
            continue;
        }

        let exe = parsed
            .executable
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| event.get("exe").and_then(Value::as_str).map(PathBuf::from));
        let artifact = exe.as_ref().map(|path| ObservedArtifact {
            kind: "binary".to_string(),
            name: path
                .file_name()
                .and_then(|x| x.to_str())
                .unwrap_or("binary")
                .to_string(),
            path: Some(path.clone()),
            package_name: map_path_to_package(path),
            repo_root: None,
            ecosystem: None,
            metadata: json!({
                "source": "coredumpctl",
                "exe": path,
            }),
        });
        let process_name = parsed
            .process_name
            .clone()
            .or_else(|| {
                exe.as_ref()
                    .and_then(|x| x.file_name())
                    .and_then(|x| x.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "process".to_string());
        let title = format!("Crash with stack trace in {process_name}");
        let event_time = event
            .get("time")
            .and_then(Value::as_i64)
            .map(|value| value.to_string())
            .or_else(|| parsed.timestamp.clone())
            .unwrap_or_else(|| "unknown-time".to_string());
        let fingerprint = hash_text(format!(
            "{}:{}:{}:{}",
            parsed.executable.as_deref().unwrap_or("unknown"),
            parsed.pid.unwrap_or(pid),
            parsed.signal_number.unwrap_or_default(),
            event_time,
        ));
        let top_frame = parsed
            .primary_stack
            .iter()
            .find(|frame| frame_is_useful(frame))
            .cloned()
            .or_else(|| parsed.primary_stack.first().cloned())
            .unwrap_or_else(|| "stack trace available".to_string());
        let summary = if parsed.useful_stack_frame_count == 0 {
            format!(
                "Low-signal stack trace; unresolved frames: {}",
                symbolization.unresolved_frames
            )
        } else {
            format!("Top frame: {top_frame}")
        };
        let mut details = json!({
            "coredumpctl_event": event,
            "process_name": parsed.process_name,
            "pid": parsed.pid,
            "signal_number": parsed.signal_number,
            "signal_name": parsed.signal_name,
            "timestamp": parsed.timestamp,
            "command_line": parsed.command_line,
            "executable": parsed.executable,
            "storage": parsed.storage,
            "stack_threads": parsed.stack_threads,
            "stack_thread_count": parsed.stack_thread_count,
            "total_stack_frame_count": parsed.total_stack_frame_count,
            "useful_stack_frame_count": parsed.useful_stack_frame_count,
            "primary_stack": parsed.primary_stack,
            "symbolization": symbolization,
            "raw_info_excerpt": info.lines().take(80).collect::<Vec<_>>().join("\n"),
        });
        if include_richer_evidence {
            details["debugger_diagnostics"] = match coredump_debugger_skip_reason(&event) {
                Some(reason) => coredump_debugger_skipped_diagnostics(reason),
                None => coredump_debugger_diagnostics(pid),
            };
        }
        if let Some(pkg) = artifact.as_ref().and_then(|a| a.package_name.as_deref()) {
            if let Some(metadata) = installed_package_metadata_value(pkg) {
                details["package_metadata"] = metadata;
            }
            if let Some(version) = installed_version_for_package(pkg) {
                details["installed_package_version"] = json!(version);
            }
        }
        add_env_context(&mut details);
        let finding = FindingInput {
            kind: "crash".to_string(),
            title,
            severity: "high".to_string(),
            fingerprint,
            summary,
            details,
            artifact,
            repo_root: None,
            ecosystem: None,
        };
        let _ = store.record_finding(&finding)?;
        count += 1;
    }
    Ok(count)
}

fn expanded_coredump_fetch_limit(limit: usize) -> usize {
    let limit = limit.max(1);
    limit
        .saturating_mul(COREDUMP_FETCH_MULTIPLIER)
        .max(COREDUMP_FETCH_MIN)
        .min(COREDUMP_FETCH_MAX)
}

fn coredump_debugger_arguments() -> &'static str {
    "-batch -quiet -ex 'set pagination off' -ex 'set print frame-arguments all' -ex 'set print elements 256' -ex 'set print repeats 32' -ex 'thread apply all bt full' -ex 'info sharedlibrary'"
}

fn coredump_debugger_skip_reason(event: &Value) -> Option<String> {
    match event.get("corefile").and_then(Value::as_str) {
        Some("present") => {}
        Some(value) => return Some(format!("core file is not present: {value}")),
        None => return Some("core file availability is unknown".to_string()),
    }

    if let Some(size) = event.get("size").and_then(Value::as_i64) {
        if size > COREDUMP_DEBUG_MAX_CORE_BYTES {
            return Some(format!(
                "core file is too large for automatic debugger capture: {size} bytes"
            ));
        }
    }

    let Some(event_micros) = event.get("time").and_then(Value::as_i64) else {
        return Some("core dump timestamp is unavailable".to_string());
    };
    let now_micros = Utc::now().timestamp_micros();
    let max_age_micros = COREDUMP_DEBUG_MAX_AGE_SECONDS.saturating_mul(1_000_000);
    if event_micros < now_micros.saturating_sub(max_age_micros) {
        return Some(format!(
            "core dump is older than {COREDUMP_DEBUG_MAX_AGE_SECONDS} seconds"
        ));
    }
    if event_micros > now_micros.saturating_add(5 * 60 * 1_000_000) {
        return Some("core dump timestamp is in the future".to_string());
    }

    None
}

fn coredump_debugger_skipped_diagnostics(reason: String) -> Value {
    json!({
        "status": "skipped",
        "kind": "gdb-bt-full",
        "reason": reason,
        "max_age_seconds": COREDUMP_DEBUG_MAX_AGE_SECONDS,
        "max_core_bytes": COREDUMP_DEBUG_MAX_CORE_BYTES,
    })
}

fn coredump_debugger_diagnostics(pid: i64) -> Value {
    let pid_text = pid.to_string();
    let debugger_arguments = coredump_debugger_arguments();
    let command = format!("coredumpctl debug --debugger=gdb -A {debugger_arguments:?} {pid_text}");
    match command_output_with_timeout(
        "coredumpctl",
        &[
            "debug",
            "--debugger=gdb",
            "-A",
            debugger_arguments,
            &pid_text,
        ],
        StdDuration::from_secs(COREDUMP_DEBUG_TIMEOUT_SECONDS),
    ) {
        Ok(output) => {
            let (output_excerpt, truncated) =
                truncate_for_json_field(&output, COREDUMP_DEBUG_CHAR_LIMIT);
            json!({
                "status": "captured",
                "kind": "gdb-bt-full",
                "command": command,
                "timeout_seconds": COREDUMP_DEBUG_TIMEOUT_SECONDS,
                "char_limit": COREDUMP_DEBUG_CHAR_LIMIT,
                "truncated": truncated,
                "output_excerpt": output_excerpt,
            })
        }
        Err(error) => json!({
            "status": "unavailable",
            "kind": "gdb-bt-full",
            "command": command,
            "timeout_seconds": COREDUMP_DEBUG_TIMEOUT_SECONDS,
            "error": error.to_string(),
        }),
    }
}

fn truncate_for_json_field(input: &str, limit: usize) -> (String, bool) {
    if input.len() <= limit {
        return (input.to_string(), false);
    }
    let mut end = 0;
    for (index, _) in input.char_indices() {
        if index > limit {
            break;
        }
        end = index;
    }
    let mut output = input[..end].to_string();
    output.push_str("\n...[truncated by Fixer]...");
    (output, true)
}

#[derive(Debug, Clone)]
struct RankedCoredumpEvent {
    event: Value,
    dedupe_key: String,
    helper: bool,
    desktop_shell: bool,
    event_time: i64,
}

fn prioritize_coredump_events(events: Vec<Value>, limit: usize) -> Vec<Value> {
    if events.len() <= limit {
        return events;
    }

    let mut ranked = events
        .into_iter()
        .map(|event| {
            let executable = crash_event_executable(&event);
            let process_name = crash_event_process_name(&event);
            let label = crash_event_label(executable.as_deref(), process_name.as_deref());
            RankedCoredumpEvent {
                dedupe_key: label.clone(),
                helper: is_crash_reporter_helper(&label),
                desktop_shell: is_desktop_shell_process(&label),
                event_time: event
                    .get("time")
                    .and_then(Value::as_i64)
                    .unwrap_or_default(),
                event,
            }
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|a, b| {
        b.desktop_shell
            .cmp(&a.desktop_shell)
            .then_with(|| a.helper.cmp(&b.helper))
            .then_with(|| b.event_time.cmp(&a.event_time))
            .then_with(|| a.dedupe_key.cmp(&b.dedupe_key))
    });

    let mut prioritized = Vec::new();
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for candidate in ranked {
        if seen.insert(candidate.dedupe_key.clone()) {
            prioritized.push(candidate.event);
        } else {
            duplicates.push(candidate.event);
        }
        if prioritized.len() == limit {
            return prioritized;
        }
    }
    prioritized.extend(
        duplicates
            .into_iter()
            .take(limit.saturating_sub(prioritized.len())),
    );
    prioritized
}

fn crash_event_executable(event: &Value) -> Option<String> {
    event
        .get("exe")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| {
            event
                .get("cmdline")
                .and_then(Value::as_str)
                .and_then(|cmdline| {
                    cmdline
                        .split_whitespace()
                        .next()
                        .filter(|value| value.starts_with('/'))
                        .map(ToString::to_string)
                })
        })
}

fn crash_event_process_name(event: &Value) -> Option<String> {
    event
        .get("comm")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| {
            event
                .get("exe")
                .and_then(Value::as_str)
                .map(executable_basename)
        })
}

fn crash_event_label(executable: Option<&str>, process_name: Option<&str>) -> String {
    executable
        .map(executable_basename)
        .or_else(|| process_name.map(normalize_crash_process_label))
        .unwrap_or_else(|| "process".to_string())
}

fn executable_basename(executable: &str) -> String {
    Path::new(executable)
        .file_name()
        .and_then(|value| value.to_str())
        .map(normalize_crash_process_label)
        .unwrap_or_else(|| normalize_crash_process_label(executable))
}

fn normalize_crash_process_label(label: &str) -> String {
    label.trim().trim_matches('"').to_ascii_lowercase()
}

fn is_crash_reporter_helper(label: &str) -> bool {
    matches!(
        normalize_crash_process_label(label).as_str(),
        "drkonqi" | "drkonqi-coredump-processor" | "drkonqi-coredump-launcher" | "systemd-coredump"
    )
}

fn is_desktop_shell_process(label: &str) -> bool {
    matches!(
        normalize_crash_process_label(label).as_str(),
        "plasmashell" | "kwin_x11" | "kwin_wayland" | "xorg" | "sddm" | "kscreen_osd_service"
    )
}

fn collect_warning_logs(config: &FixerConfig, store: &Store) -> Result<usize> {
    let mut count = 0;
    for path in &config.service.warning_logs {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        for line in raw.lines().rev().take(50) {
            if looks_like_warning(line) {
                let finding = FindingInput {
                    kind: "warning".to_string(),
                    title: format!("Warning in {}", path.display()),
                    severity: "medium".to_string(),
                    fingerprint: hash_text(format!("warning:{}:{}", path.display(), line.trim())),
                    summary: line.trim().to_string(),
                    details: json!({
                        "path": path,
                        "line": line.trim(),
                    }),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                };
                let _ = store.record_finding(&finding)?;
                count += 1;
            }
        }
    }
    Ok(count)
}

fn collect_kernel_warnings(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("journalctl")? {
        return Ok(0);
    }
    store.prune_low_signal_kernel_warning_findings()?;
    let journal_lines = config.service.journal_lines.to_string();
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    let warning_output = journalctl_output(&[
        "-k",
        "-b",
        "-p",
        "warning",
        "-n",
        journal_lines.as_str(),
        "--no-pager",
    ]);
    // A multi-line kernel message (a bcachefs counter dump, a hung-task report)
    // comes out of journalctl as one prefixed line plus unprefixed continuation
    // lines. Each continuation line used to become a finding of its own; they
    // belong to the one entry that started them.
    let mut continuations: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in group_journal_entries(&warning_output) {
        if seen.insert(entry.header.clone()) {
            lines.push(entry.header.clone());
        }
        continuations
            .entry(entry.header)
            .or_default()
            .extend(entry.continuation);
    }

    let apparmor_output = journalctl_output(&[
        "-k",
        "-b",
        "-g",
        "apparmor=\"DENIED\"",
        "-n",
        journal_lines.as_str(),
        "--no-pager",
    ]);
    extend_unique_log_lines(&mut lines, &mut seen, &apparmor_output);

    let mut count = 0;
    for line in lines {
        if let Some(finding) = apparmor_finding_from_kernel_line(&line) {
            let _ = store.record_finding(&finding)?;
            count += 1;
            continue;
        }
        if is_low_signal_kernel_warning(&line) {
            continue;
        }
        let artifact = kernel_warning_artifact_from_line(&line);
        let mut details = serde_json::Map::new();
        details.insert("line".to_string(), json!(line));
        if let Some(continuation) = continuations.get(&line).filter(|c| !c.is_empty()) {
            details.insert("continuation_line_count".to_string(), json!(continuation.len()));
            details.insert(
                "continuation_sample".to_string(),
                json!(continuation.iter().take(8).collect::<Vec<_>>()),
            );
        }
        if let Some(artifact) = &artifact {
            details.insert("kernel_module".to_string(), json!(artifact.name));
            details.insert("kernel_module_path".to_string(), json!(artifact.path));
        }
        let mut details = Value::Object(details);
        add_env_context(&mut details);
        let warning_identity = kernel_warning_identity(&line);
        let finding = FindingInput {
            kind: "warning".to_string(),
            title: "Kernel warning".to_string(),
            severity: "medium".to_string(),
            fingerprint: hash_text(format!("kernel-warning:{warning_identity}")),
            summary: line.clone(),
            details,
            artifact,
            repo_root: None,
            ecosystem: None,
        };
        let _ = store.record_finding(&finding)?;
        count += 1;
    }
    let _ = store.prune_duplicate_kernel_warning_findings(kernel_warning_identity)?;
    let _ = store.prune_duplicate_apparmor_warning_findings(apparmor_warning_identity)?;
    Ok(count)
}

fn collect_kernel_oom_kill_investigations(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("journalctl")? {
        return Ok(0);
    }
    let journal_lines = config.service.journal_lines.saturating_mul(4).to_string();
    let output = journalctl_output(&[
        "-k",
        "-b",
        "-g",
        "Out of memory: Killed process|oom-kill:|invoked oom-killer",
        "-n",
        journal_lines.as_str(),
        "--no-pager",
    ]);
    let mut count = 0;
    for event in parse_kernel_oom_kill_events(&output) {
        let package_name = event.resolved_package_name();
        let package_metadata = package_name
            .as_deref()
            .and_then(installed_package_metadata_value);
        let cgroup_target = event.cgroup_target.clone();
        let likely_external_root_cause = package_name.is_none();
        let mut oom_details = json!({
            "subsystem": "oom-kill",
            "profile_target": {
                "name": event.process_name.clone(),
                "package_name": package_name.clone(),
                "package_metadata": package_metadata.clone(),
            },
            "loop_classification": "kernel-oom-kill",
            "loop_confidence": 1.0,
            "loop_explanation": format!(
                "The kernel OOM killer explicitly selected {} (pid {}) and logged its memory footprint at the kill site.",
                event.process_name, event.pid
            ),
            "pid": event.pid,
            "uid": event.uid,
            "total_vm_kb": event.total_vm_kb,
            "anon_rss_kb": event.anon_rss_kb,
            "file_rss_kb": event.file_rss_kb,
            "shmem_rss_kb": event.shmem_rss_kb,
            "oom_score_adj": event.oom_score_adj,
            "constraint": event.constraint.clone(),
            "cpuset": event.cpuset.clone(),
            "task_memcg": event.task_memcg.clone(),
            "task_memcg_target": cgroup_target.clone(),
            "invoker": event.invoker.clone(),
            "killed_line": event.killed_line.clone(),
            "oom_kill_line": event.oom_kill_line.clone(),
            "invoker_line": event.invoker_line.clone(),
            "package_name": package_name.clone(),
            "package_metadata": package_metadata.clone(),
            "likely_external_root_cause": likely_external_root_cause,
        });
        add_env_context(&mut oom_details);
        let finding = FindingInput {
            kind: "investigation".to_string(),
            title: format!("OOM kill investigation for {}", event.process_name),
            severity: "high".to_string(),
            fingerprint: hash_text(format!(
                "oom-kill:{}:{}:{}:{}",
                event.process_name,
                package_name.as_deref().unwrap_or("-"),
                cgroup_target.as_deref().unwrap_or("-"),
                event.constraint.as_deref().unwrap_or("-"),
            )),
            summary: event.public_summary(),
            details: oom_details,
            artifact: Some(ObservedArtifact {
                kind: "binary".to_string(),
                name: event.process_name.clone(),
                path: None,
                package_name: package_name.clone(),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "kernel-oom-kill",
                    "pid": event.pid,
                    "uid": event.uid,
                    "total_vm_kb": event.total_vm_kb,
                    "anon_rss_kb": event.anon_rss_kb,
                    "file_rss_kb": event.file_rss_kb,
                    "shmem_rss_kb": event.shmem_rss_kb,
                    "oom_score_adj": event.oom_score_adj,
                    "constraint": event.constraint.clone(),
                    "cpuset": event.cpuset.clone(),
                    "task_memcg": event.task_memcg.clone(),
                    "task_memcg_target": event.cgroup_target.clone(),
                    "package_metadata": package_metadata,
                }),
            }),
            repo_root: None,
            ecosystem: None,
        };
        let _ = store.record_finding(&finding)?;
        count += 1;
    }
    Ok(count)
}

fn collect_desktop_resume_investigations(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("journalctl")? {
        return Ok(0);
    }
    let journal_lines = config.service.journal_lines.saturating_mul(8).to_string();
    let output = journalctl_output(&[
        "-b",
        "-g",
        "suspend|resume|radeon|amdgpu|drm|Xorg|kwin_x11|sddm|display server|kernel rejected CS|could not connect to display",
        "-n",
        journal_lines.as_str(),
        "--no-pager",
    ]);
    let Some(event) = parse_latest_desktop_resume_failure(&output) else {
        return Ok(0);
    };
    let package_name = event.package_name();
    let likely_external_root_cause = true;
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title: format!(
            "Desktop resume failure investigation for {}",
            event.display_target()
        ),
        severity: "high".to_string(),
        fingerprint: hash_text(format!(
            "desktop-resume:{}:{}:{}:{}",
            event.driver,
            event.session_type,
            event.display_manager,
            event.crashed_processes.join("|"),
        )),
        summary: event.public_summary(),
        details: json!({
            "subsystem": DESKTOP_RESUME_INVESTIGATION_SUBSYSTEM,
            "profile_target": {
                "name": event.display_target(),
            },
            "loop_classification": "resume-display-failure",
            "loop_confidence": 0.99,
            "loop_explanation": format!(
                "After resume, the {} graphics stack reported GPU/display errors and {} restarted after {} crashed.",
                event.driver,
                event.display_manager,
                event.crashed_processes.join(", ")
            ),
            "driver": event.driver,
            "session_type": event.session_type,
            "display_manager": event.display_manager,
            "crashed_processes": event.crashed_processes,
            "gpu_error_lines": event.gpu_error_lines,
            "session_error_lines": event.session_error_lines,
            "suspend_line": event.suspend_line,
            "resume_line": event.resume_line,
            "display_restart_line": event.display_restart_line,
            "package_name": package_name,
            "likely_external_root_cause": likely_external_root_cause,
        }),
        artifact: Some(ObservedArtifact {
            kind: "display-stack".to_string(),
            name: event.display_target(),
            path: None,
            package_name: package_name.clone(),
            repo_root: None,
            ecosystem: None,
            metadata: json!({
                "source": "desktop-resume",
                "driver": event.driver,
                "session_type": event.session_type,
                "display_manager": event.display_manager,
                "crashed_processes": event.crashed_processes,
            }),
        }),
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    Ok(1)
}

fn collect_desktop_graphics_session_investigations(
    config: &FixerConfig,
    store: &Store,
) -> Result<usize> {
    if !store.capability_available("journalctl")? {
        return Ok(0);
    }
    let journal_lines = config.service.journal_lines.saturating_mul(8).to_string();
    let query = "libEGL|MESA-LOADER|QThreadStorage|qt.qpa.wayland|kwin_wayland|kwin_wayland_drm|dumped core|terminated abnormally|placeholder screen|Wayland compositor doesn't seem to be processing events fast enough|main thread was hanging temporarily";
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    for args in [
        vec![
            "--user",
            "-b",
            "-g",
            query,
            "-n",
            journal_lines.as_str(),
            "--no-pager",
        ],
        vec![
            "-b",
            "-g",
            query,
            "-n",
            journal_lines.as_str(),
            "--no-pager",
        ],
    ] {
        let output = journalctl_output(&args);
        extend_unique_log_lines(&mut lines, &mut seen, &output);
    }
    if lines.is_empty() {
        return Ok(0);
    }
    let Some(event) = parse_desktop_graphics_session_failure(&lines.join("\n")) else {
        return Ok(0);
    };
    let profile = maybe_capture_desktop_graphics_stall_profile(
        config,
        store,
        &event,
        richer_evidence_enabled(config, store),
    )?;

    let mut details = json!({
        "subsystem": DESKTOP_GRAPHICS_SESSION_INVESTIGATION_SUBSYSTEM,
        "profile_target": {
            "name": event.target_name(),
            "package_name": event.package_name,
        },
        "loop_classification": "desktop-graphics-session-failure",
        "loop_confidence": 0.96,
        "loop_explanation": format!(
            "Fixer correlated repeated EGL/Mesa/Qt warnings across {} desktop apps with session/compositor instability{}.",
            event.affected_apps.len().max(1),
            if event.crashed_processes.is_empty() {
                String::new()
            } else {
                format!(" and crashes in {}", event.crashed_processes.join(", "))
            }
        ),
        "driver": event.driver,
        "session_type": event.session_type,
        "current_desktop": event.current_desktop,
        "compositor": event.compositor,
        "affected_apps": event.affected_apps,
        "crashed_processes": event.crashed_processes,
        "warning_lines": event.warning_lines,
        "crash_lines": event.crash_lines,
        "session_error_lines": event.session_error_lines,
        "marker_kinds": event.marker_kinds,
        "package_name": event.package_name,
        "package_metadata": event.package_metadata,
        "likely_external_root_cause": true,
    });
    if let Some(profile) = profile {
        if let Some(fields) = profile.as_object() {
            for (key, value) in fields {
                details[key] = value.clone();
            }
        }
        if let Some(summary) = details.get("live_profile_summary").and_then(Value::as_str) {
            let existing = details
                .get("loop_explanation")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            details["loop_explanation"] = json!(if existing.is_empty() {
                summary.to_string()
            } else {
                format!("{existing} {summary}")
            });
        }
    }
    if let Some(pkg) = details.get("package_name").and_then(Value::as_str) {
        if let Some(version) = installed_version_for_package(pkg) {
            details["installed_package_version"] = json!(version);
        }
    }
    add_env_context(&mut details);

    let package_name = details
        .get("package_name")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let target_name = details
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("desktop graphics session")
        .to_string();
    let fingerprint = hash_text(format!(
        "desktop-graphics-session:{}:{}:{}:{}:{}",
        details.get("driver").and_then(Value::as_str).unwrap_or("-"),
        details
            .get("session_type")
            .and_then(Value::as_str)
            .unwrap_or("-"),
        details
            .get("current_desktop")
            .and_then(Value::as_str)
            .unwrap_or("-"),
        details
            .get("compositor")
            .and_then(Value::as_str)
            .unwrap_or("-"),
        details
            .get("affected_apps")
            .and_then(Value::as_array)
            .map(|apps| {
                apps.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .unwrap_or_default(),
    ));
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title: format!("Desktop graphics/session failure investigation for {target_name}"),
        severity: "high".to_string(),
        fingerprint,
        summary: parse_desktop_graphics_session_failure(&lines.join("\n"))
            .map(|event| event.public_summary())
            .unwrap_or_else(|| "Repeated desktop graphics/session failures detected.".to_string()),
        details,
        artifact: Some(ObservedArtifact {
            kind: "display-stack".to_string(),
            name: target_name,
            path: None,
            package_name,
            repo_root: None,
            ecosystem: None,
            metadata: json!({
                "source": "desktop-graphics-session",
            }),
        }),
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    Ok(1)
}

fn collect_network_driver_hang_investigations(
    config: &FixerConfig,
    store: &Store,
) -> Result<usize> {
    if !store.capability_available("journalctl")? {
        return Ok(0);
    }
    // Use a broad kernel log (no grep filter) so parse_network_driver_hang_events
    // can also capture the multi-line register dumps that follow hang detection lines.
    let journal_lines = config.service.journal_lines.saturating_mul(4).to_string();
    let output = journalctl_output(&["-k", "-b", "-n", journal_lines.as_str(), "--no-pager"]);
    if output.trim().is_empty() {
        return Ok(0);
    }
    let events = parse_network_driver_hang_events(&output);
    if events.is_empty() {
        return Ok(0);
    }
    let ethtool_available = store.capability_available("ethtool").unwrap_or(false);
    let mut count = 0;
    for mut event in events {
        if ethtool_available {
            event.ethtool_driver_info = ethtool_driver_info_for_iface(&event.interface);
            event.ethtool_stats = ethtool_interface_stats(&event.interface);
            event.eee_enabled = ethtool_eee_enabled(&event.interface);
        }
        event.module_params = sysfs_module_params(&event.driver);
        if let Some(pci) = &event.pci_address {
            event.pci_device_info = pci_device_sysfs_info(pci);
        }
        let package_name = event.package_name();
        let finding = FindingInput {
            kind: "investigation".to_string(),
            title: format!("Network driver hang investigation for {}", event.interface),
            severity: "high".to_string(),
            fingerprint: hash_text(format!(
                "network-driver-hang:{}:{}:{}",
                event.driver, event.interface, event.hang_type,
            )),
            summary: event.public_summary(),
            details: json!({
                "subsystem": NETWORK_DRIVER_HANG_INVESTIGATION_SUBSYSTEM,
                "profile_target": {
                    "name": event.interface,
                },
                "loop_classification": "network-driver-hang",
                "loop_confidence": 0.95,
                "loop_explanation": event.public_summary(),
                "driver": event.driver,
                "interface": event.interface,
                "pci_address": event.pci_address,
                "hang_type": event.hang_type,
                "hang_lines": event.hang_lines,
                "register_dump": event.register_dump,
                "link_events": event.link_events,
                "ethtool_driver_info": event.ethtool_driver_info,
                "ethtool_stats": event.ethtool_stats,
                "eee_enabled": event.eee_enabled,
                "pci_device_info": event.pci_device_info,
                "module_params": event.module_params,
                "package_name": package_name,
                "likely_external_root_cause": true,
            }),
            artifact: Some(ObservedArtifact {
                kind: "network-interface".to_string(),
                name: event.interface.clone(),
                path: None,
                package_name: package_name.clone(),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": NETWORK_DRIVER_HANG_INVESTIGATION_SUBSYSTEM,
                    "driver": event.driver,
                    "pci_address": event.pci_address,
                    "hang_type": event.hang_type,
                }),
            }),
            repo_root: None,
            ecosystem: None,
        };
        let _ = store.record_finding(&finding)?;
        count += 1;
    }
    Ok(count)
}

fn collect_kde_keyboard_layout_complaint_context(
    description: &str,
) -> Option<DesktopInputConfigEvent> {
    if !complaint_mentions_keyboard_layout_issue(description) {
        return None;
    }

    let config_path = PathBuf::from(std::env::var_os("HOME")?).join(".config/kxkbrc");
    let config_raw = fs::read_to_string(&config_path).ok()?;
    let ini = parse_ini_sections(&config_raw);
    let layout = ini.get("Layout")?;
    let enabled = ini
        .get("Layout")
        .and_then(|section| section.get("Use"))
        .map(|value| value.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    if !enabled {
        return None;
    }

    let layout_list = csv_config_values(layout.get("LayoutList")?);
    if layout_list.len() < 2 {
        return None;
    }
    let layout_loop_count = layout
        .get("LayoutLoopCount")
        .and_then(|value| value.parse::<usize>().ok());
    let xkb_options = csv_config_values(layout.get("Options").map(String::as_str).unwrap_or(""));
    let caps_switch_enabled = xkb_options.iter().any(|option| option.contains("caps"));
    let spare_layouts_enabled =
        layout_loop_count.is_some_and(|count| count > 0 && count < layout_list.len());

    let system_keyboard_path = PathBuf::from("/etc/default/keyboard");
    let (system_layout_list, system_xkb_options, system_keyboard_path) =
        if system_keyboard_path.exists() {
            let raw = fs::read_to_string(&system_keyboard_path).unwrap_or_default();
            let layouts = shell_assignment_csv_value(&raw, "XKBLAYOUT");
            let options = shell_assignment_csv_value(&raw, "XKBOPTIONS");
            (layouts, options, Some(system_keyboard_path))
        } else {
            (Vec::new(), Vec::new(), None)
        };
    let system_layout_mismatch =
        !system_layout_list.is_empty() && system_layout_list != layout_list;

    if !caps_switch_enabled && !spare_layouts_enabled && !system_layout_mismatch {
        return None;
    }

    let shortcut_config_path =
        PathBuf::from(std::env::var_os("HOME")?).join(".config/kglobalshortcutsrc");
    let (switch_to_next_shortcut, switch_to_last_used_shortcut, shortcut_config_path) =
        if shortcut_config_path.exists() {
            let raw = fs::read_to_string(&shortcut_config_path).unwrap_or_default();
            let ini = parse_ini_sections(&raw);
            let section = ini.get("KDE Keyboard Layout Switcher");
            let next = section
                .and_then(|value| value.get("Switch to Next Keyboard Layout"))
                .and_then(|value| shortcut_binding(value));
            let last = section
                .and_then(|value| value.get("Switch to Last-Used Keyboard Layout"))
                .and_then(|value| shortcut_binding(value));
            (next, last, Some(shortcut_config_path))
        } else {
            (None, None, None)
        };

    let mut related_packages = Vec::new();
    let package_name = keyboard_layout_owner_package(&mut related_packages);
    let package_metadata = package_name
        .as_deref()
        .and_then(resolve_installed_package_metadata_for_investigation);

    Some(DesktopInputConfigEvent {
        current_desktop: std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        session_type: std::env::var("XDG_SESSION_TYPE").unwrap_or_default(),
        config_path,
        shortcut_config_path,
        system_keyboard_path,
        layout_list,
        layout_loop_count,
        xkb_options,
        system_layout_list,
        system_xkb_options,
        caps_switch_enabled,
        switch_to_next_shortcut,
        switch_to_last_used_shortcut,
        package_name,
        package_metadata,
        related_packages,
    })
}

fn complaint_mentions_keyboard_layout_issue(description: &str) -> bool {
    let lower = description.to_ascii_lowercase();
    let mentions_keyboard = lower.contains("keyboard")
        || lower.contains("layout")
        || lower.contains("caps lock")
        || lower.contains("language switch");
    let mentions_kde = lower.contains("kde")
        || lower.contains("wayland")
        || lower.contains("x11")
        || lower.contains("system settings")
        || lower.contains("spare layout");
    mentions_keyboard && mentions_kde
}

fn parse_ini_sections(raw: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut current = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].trim().to_string();
            sections.entry(current.clone()).or_default();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        sections
            .entry(current.clone())
            .or_default()
            .insert(key.trim().to_string(), value.trim().to_string());
    }
    sections
}

fn csv_config_values(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn shell_assignment_csv_value(raw: &str, name: &str) -> Vec<String> {
    raw.lines()
        .find_map(|line| {
            let line = line.trim();
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then_some(value.trim().trim_matches('"'))
        })
        .map(csv_config_values)
        .unwrap_or_default()
}

fn shortcut_binding(value: &str) -> Option<String> {
    value
        .split(',')
        .find(|part| {
            let trimmed = part.trim();
            !trimmed.is_empty() && trimmed != "none"
        })
        .map(|value| value.trim().to_string())
}

fn keyboard_layout_owner_package(related_packages: &mut Vec<String>) -> Option<String> {
    let candidates = [
        "/usr/lib/x86_64-linux-gnu/qt6/plugins/plasma/kcms/systemsettings/kcm_keyboard.so",
        "/usr/lib64/qt6/plugins/plasma/kcms/systemsettings/kcm_keyboard.so",
        "/usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_keyboard.so",
        "/usr/lib/x86_64-linux-gnu/qt6/qml/org/kde/plasma/private/kcm_keyboard/libkcm_keyboard_declarative.so",
        "/usr/bin/systemsettings",
    ];
    let mut primary = None;
    for path in candidates {
        let Some(package_name) = map_path_to_package(Path::new(path)) else {
            continue;
        };
        if !related_packages.contains(&package_name) {
            related_packages.push(package_name.clone());
        }
        if primary.is_none() {
            primary = Some(package_name);
        }
    }
    primary
}

fn parse_network_driver_hang_events(raw: &str) -> Vec<NetworkDriverHangEvent> {
    // Matches PCI-device-prefixed messages: "e1000e 0000:00:19.0 eth0: <msg>"
    let pci_re = Regex::new(
        r"^(?P<driver>[a-z][a-z0-9_-]*) (?P<pci>[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9]) (?P<iface>[a-zA-Z][a-zA-Z0-9]*): (?P<msg>.*)",
    )
    .expect("valid network hang pci regex");
    let watchdog_re = Regex::new(
        r"NETDEV WATCHDOG:\s+(?P<iface>[a-zA-Z][a-zA-Z0-9]*)\s+\((?P<driver>[a-z][a-z0-9_-]*)\):\s+transmit queue \d+ timed out",
    )
    .expect("valid netdev watchdog regex");
    // Matches "NIC Link is Down" / "NIC Link is Up" lines from any driver/iface
    let link_re = Regex::new(
        r"^(?P<driver>[a-z][a-z0-9_-]*)[: ]+(?P<iface>[a-zA-Z][a-zA-Z0-9]*) NIC Link is (?P<state>Up|Down)",
    )
    .expect("valid link event regex");

    let mut events: BTreeMap<(String, String), NetworkDriverHangEvent> = BTreeMap::new();
    // Accumulate link events separately; merge after hang events are fully built.
    let mut link_events_by_key: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    // Track which key is currently in a register dump so we can append indented lines.
    let mut in_register_dump: Option<(String, String)> = None;

    for line in raw.lines() {
        let message = line
            .split_once(" kernel: ")
            .map(|(_, m)| m.trim())
            .unwrap_or(line.trim());

        // NETDEV WATCHDOG format
        if let Some(caps) = watchdog_re.captures(message) {
            in_register_dump = None;
            let driver = caps["driver"].to_string();
            let iface = caps["iface"].to_string();
            let key = (driver.clone(), iface.clone());
            events
                .entry(key)
                .or_insert_with(|| NetworkDriverHangEvent {
                    driver,
                    interface: iface,
                    pci_address: None,
                    hang_type: "tx-timeout".to_string(),
                    hang_lines: Vec::new(),
                    register_dump: Vec::new(),
                    link_events: Vec::new(),
                    ethtool_driver_info: None,
                    ethtool_stats: None,
                    eee_enabled: None,
                    pci_device_info: None,
                    module_params: BTreeMap::new(),
                })
                .hang_lines
                .push(line.to_string());
            continue;
        }

        // PCI device format
        if let Some(caps) = pci_re.captures(message) {
            let driver = caps["driver"].to_string();
            let pci = caps["pci"].to_string();
            let iface = caps["iface"].to_string();
            let msg = &caps["msg"];
            let key = (driver.clone(), iface.clone());

            if msg.starts_with("Detected Hardware Unit Hang") {
                in_register_dump = Some(key.clone());
                let entry = events.entry(key).or_insert_with(|| NetworkDriverHangEvent {
                    driver: driver.clone(),
                    interface: iface.clone(),
                    pci_address: Some(pci.clone()),
                    hang_type: "hardware-unit-hang".to_string(),
                    hang_lines: Vec::new(),
                    register_dump: Vec::new(),
                    link_events: Vec::new(),
                    ethtool_driver_info: None,
                    ethtool_stats: None,
                    eee_enabled: None,
                    pci_device_info: None,
                    module_params: BTreeMap::new(),
                });
                entry.hang_type = "hardware-unit-hang".to_string();
                entry.hang_lines.push(line.to_string());
                continue;
            }

            if msg.starts_with("Reset adapter") || msg.starts_with("Tx Queue Hung") {
                in_register_dump = None;
                let entry = events.entry(key).or_insert_with(|| NetworkDriverHangEvent {
                    driver: driver.clone(),
                    interface: iface.clone(),
                    pci_address: Some(pci.clone()),
                    hang_type: "tx-timeout".to_string(),
                    hang_lines: Vec::new(),
                    register_dump: Vec::new(),
                    link_events: Vec::new(),
                    ethtool_driver_info: None,
                    ethtool_stats: None,
                    eee_enabled: None,
                    pci_device_info: None,
                    module_params: BTreeMap::new(),
                });
                // hardware-unit-hang takes precedence
                if entry.hang_type != "hardware-unit-hang" {
                    entry.hang_type = "tx-timeout".to_string();
                }
                entry.hang_lines.push(line.to_string());
                continue;
            }

            // Indented register-state line following a hardware unit hang
            if msg.starts_with("  ") || msg.starts_with('\t') {
                if let Some(ref dump_key) = in_register_dump.clone() {
                    if *dump_key == key {
                        if let Some(entry) = events.get_mut(dump_key) {
                            if entry.register_dump.len() < 32 {
                                entry.register_dump.push(msg.to_string());
                            }
                        }
                        continue;
                    }
                }
            } else if in_register_dump
                .as_ref()
                .map(|k| k == &key)
                .unwrap_or(false)
            {
                in_register_dump = None;
            }
        }

        // Link up/down events — collect by key; merged into events after the main loop.
        if let Some(caps) = link_re.captures(message) {
            let key = (caps["driver"].to_string(), caps["iface"].to_string());
            let bucket = link_events_by_key.entry(key).or_default();
            if bucket.len() < 16 {
                bucket.push(line.to_string());
            }
        }
    }

    // Merge link events into the corresponding hang events.
    for (key, link_lines) in link_events_by_key {
        if let Some(entry) = events.get_mut(&key) {
            entry.link_events = link_lines;
        }
    }

    events.into_values().collect()
}

fn ethtool_driver_info_for_iface(iface: &str) -> Option<String> {
    let output = command_output_with_timeout(
        "ethtool",
        &["-i", iface],
        StdDuration::from_secs(ETHTOOL_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()?;
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

fn ethtool_eee_enabled(iface: &str) -> Option<bool> {
    let output = command_output_with_timeout(
        "ethtool",
        &["--show-eee", iface],
        StdDuration::from_secs(ETHTOOL_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()?;
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("EEE status:") {
            return Some(!line.contains("disabled"));
        }
    }
    None
}

fn ethtool_interface_stats(iface: &str) -> Option<String> {
    let output = command_output_with_timeout(
        "ethtool",
        &["-S", iface],
        StdDuration::from_secs(ETHTOOL_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()?;
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

fn pci_device_sysfs_info(pci_address: &str) -> Option<String> {
    let base = format!("/sys/bus/pci/devices/{pci_address}");
    let mut parts = Vec::new();
    for field in &[
        "vendor",
        "device",
        "subsystem_vendor",
        "subsystem_device",
        "class",
    ] {
        let path = format!("{base}/{field}");
        if let Ok(value) = fs::read_to_string(&path) {
            parts.push(format!("{field}: {}", value.trim()));
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("\n"))
}

fn sysfs_module_params(driver: &str) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    let params_dir = format!("/sys/module/{driver}/parameters");
    let Ok(entries) = fs::read_dir(&params_dir) else {
        return params;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(value) = fs::read_to_string(entry.path()) {
            params.insert(name, value.trim().to_string());
        }
    }
    params
}

fn collect_postgres_collation_mismatches(store: &Store) -> Result<usize> {
    if !store.capability_available("psql")? || !store.capability_available("pg_lsclusters")? {
        return Ok(0);
    }
    let output = command_output_with_timeout(
        "pg_lsclusters",
        &["--json"],
        StdDuration::from_secs(POSTGRES_COMMAND_TIMEOUT_SECONDS),
    )
    .unwrap_or_default();
    if output.trim().is_empty() {
        return Ok(0);
    }
    let clusters: Vec<PostgresClusterEntry> = serde_json::from_str(&output).unwrap_or_default();
    let mut count = 0;
    let mut assessed_clusters = Vec::new();
    let mut current_fingerprints = Vec::new();
    for cluster in clusters.into_iter().filter(|cluster| cluster.running != 0) {
        let Some((mismatches, warning_excerpt)) = postgres_collation_mismatches(&cluster) else {
            continue;
        };
        assessed_clusters.push((cluster.version.to_string(), cluster.cluster.clone()));
        for mismatch in mismatches {
            let (affected_index_candidates, candidate_warning_excerpt) =
                postgres_collation_index_candidates(&cluster, &mismatch.database_name);
            let package_name = Some(format!("postgresql-{}", cluster.version));
            let artifact = ObservedArtifact {
                kind: "postgres-cluster".to_string(),
                name: format!("{}/{}", cluster.version, cluster.cluster),
                path: cluster.configdir.as_ref().map(PathBuf::from),
                package_name,
                repo_root: None,
                ecosystem: Some("postgres".to_string()),
                metadata: json!({
                    "source": "postgres-collation-check",
                    "cluster": cluster.cluster,
                    "version": cluster.version,
                    "port": cluster.port,
                    "socketdir": cluster.socketdir,
                    "configdir": cluster.configdir,
                    "logfile": cluster.logfile,
                }),
            };
            let summary = format!(
                "Database `{}` on PostgreSQL cluster {}/{} stores collation version `{}` but the system now reports `{}`.",
                mismatch.database_name,
                cluster.version,
                cluster.cluster,
                mismatch.stored_collation_version,
                mismatch.actual_collation_version,
            );
            let fingerprint = hash_text(format!(
                "postgres-collation:{}:{}:{}:{}:{}",
                cluster.version,
                cluster.cluster,
                mismatch.database_name,
                mismatch.stored_collation_version,
                mismatch.actual_collation_version
            ));
            current_fingerprints.push(fingerprint.clone());
            let finding = FindingInput {
                kind: "warning".to_string(),
                title: format!(
                    "PostgreSQL collation mismatch in {} on {}/{}",
                    mismatch.database_name, cluster.version, cluster.cluster
                ),
                severity: "high".to_string(),
                fingerprint,
                summary,
                details: json!({
                    "subsystem": "postgres-collation",
                    "cluster_name": cluster.cluster,
                    "cluster_version": cluster.version,
                    "port": cluster.port,
                    "socketdir": cluster.socketdir,
                    "configdir": cluster.configdir,
                    "logfile": cluster.logfile,
                    "database_name": mismatch.database_name,
                    "stored_collation_version": mismatch.stored_collation_version,
                    "actual_collation_version": mismatch.actual_collation_version,
                    "affected_index_candidates": affected_index_candidates,
                    "pg_amcheck_path": find_postgres_binary("pg_amcheck")
                        .map(|path| path.display().to_string()),
                    "detection_warning_excerpt": candidate_warning_excerpt.or_else(|| warning_excerpt.clone()),
                    "detection_query": POSTGRES_COLLATION_QUERY,
                    "psql_connect_command": format!("psql -p {} -U postgres -d {}", cluster.port, mismatch.database_name),
                    "affected_indexes_query": POSTGRES_AFFECTED_INDEXES_QUERY,
                    "refresh_collation_command": format!("ALTER DATABASE {} REFRESH COLLATION VERSION;", sql_ident(&mismatch.database_name)),
                    "recommended_order": [
                        "List collation-dependent btree indexes in the affected database.",
                        "Run pg_amcheck first if it is available to catch obvious index failures.",
                        "Reindex the affected indexes instead of the whole database.",
                        "Refresh the recorded collation version with ALTER DATABASE ... REFRESH COLLATION VERSION.",
                        "Retest application queries that depend on locale-sensitive ordering."
                    ],
                }),
                artifact: Some(artifact),
                repo_root: None,
                ecosystem: Some("postgres".to_string()),
            };
            let _ = store.record_finding(&finding)?;
            count += 1;
        }
    }
    if !assessed_clusters.is_empty() {
        store.prune_postgres_collation_findings(&assessed_clusters, &current_fingerprints)?;
    }
    Ok(count)
}

const POSTGRES_COLLATION_QUERY: &str = "SELECT datname, COALESCE(datcollversion, ''), COALESCE(pg_database_collation_actual_version(oid), '') FROM pg_database WHERE datallowconn AND datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid) ORDER BY datname";

const POSTGRES_AFFECTED_INDEXES_QUERY: &str = "SELECT DISTINCT indrelid::regclass::text, indexrelid::regclass::text, collname, pg_get_indexdef(indexrelid) FROM (SELECT indexrelid, indrelid, indcollation[i] coll FROM pg_index, generate_subscripts(indcollation, 1) g(i)) s JOIN pg_class index_class ON index_class.oid = indexrelid JOIN pg_am am ON am.oid = index_class.relam JOIN pg_collation c ON coll = c.oid WHERE am.amname = 'btree' AND collprovider IN ('d', 'c') AND collname NOT IN ('C', 'POSIX') ORDER BY 1, 2";

fn postgres_collation_mismatches(
    cluster: &PostgresClusterEntry,
) -> Option<(Vec<PostgresCollationMismatch>, Option<String>)> {
    if command_exists("runuser") {
        if let Some((stdout, stderr)) =
            postgres_query_via_runuser(cluster.port.as_str(), POSTGRES_COLLATION_QUERY)
        {
            return Some((
                parse_postgres_collation_mismatch_rows(&stdout),
                trimmed_nonempty(stderr),
            ));
        }
    }
    if let Some((stdout, stderr)) =
        postgres_query_direct(cluster.port.as_str(), POSTGRES_COLLATION_QUERY)
    {
        return Some((
            parse_postgres_collation_mismatch_rows(&stdout),
            trimmed_nonempty(stderr),
        ));
    }
    None
}

fn postgres_collation_index_candidates(
    cluster: &PostgresClusterEntry,
    database_name: &str,
) -> (Vec<PostgresIndexCandidate>, Option<String>) {
    if command_exists("runuser") {
        if let Some((stdout, stderr)) = postgres_query_via_runuser_for_db(
            cluster.port.as_str(),
            database_name,
            POSTGRES_AFFECTED_INDEXES_QUERY,
        ) {
            return (
                parse_postgres_index_candidate_rows(&stdout),
                trimmed_nonempty(stderr),
            );
        }
    }
    if let Some((stdout, stderr)) = postgres_query_direct_for_db(
        cluster.port.as_str(),
        database_name,
        POSTGRES_AFFECTED_INDEXES_QUERY,
    ) {
        return (
            parse_postgres_index_candidate_rows(&stdout),
            trimmed_nonempty(stderr),
        );
    }
    (Vec::new(), None)
}

fn postgres_query_via_runuser(port: &str, query: &str) -> Option<(String, String)> {
    postgres_query_via_runuser_for_db(port, "postgres", query)
}

fn postgres_query_via_runuser_for_db(
    port: &str,
    database_name: &str,
    query: &str,
) -> Option<(String, String)> {
    let output = Command::new("runuser")
        .args([
            "-u",
            "postgres",
            "--",
            "psql",
            "-p",
            port,
            "-d",
            database_name,
            "-A",
            "-t",
            "-F",
            "\t",
            "-c",
            query,
        ])
        .output()
        .ok()?;
    if output.status.success() {
        Some((
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        ))
    } else {
        None
    }
}

fn postgres_query_direct(port: &str, query: &str) -> Option<(String, String)> {
    postgres_query_direct_for_db(port, "postgres", query)
}

fn postgres_query_direct_for_db(
    port: &str,
    database_name: &str,
    query: &str,
) -> Option<(String, String)> {
    let output = Command::new("psql")
        .args([
            "-p",
            port,
            "-U",
            "postgres",
            "-d",
            database_name,
            "-A",
            "-t",
            "-F",
            "\t",
            "-c",
            query,
        ])
        .output()
        .ok()?;
    if output.status.success() {
        Some((
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        ))
    } else {
        None
    }
}

fn parse_postgres_collation_mismatch_rows(output: &str) -> Vec<PostgresCollationMismatch> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let database_name = parts.next()?.trim();
            let stored_collation_version = parts.next()?.trim();
            let actual_collation_version = parts.next()?.trim();
            if database_name.is_empty()
                || stored_collation_version.is_empty()
                || actual_collation_version.is_empty()
                || stored_collation_version == actual_collation_version
            {
                return None;
            }
            Some(PostgresCollationMismatch {
                database_name: database_name.to_string(),
                stored_collation_version: stored_collation_version.to_string(),
                actual_collation_version: actual_collation_version.to_string(),
            })
        })
        .collect()
}

fn parse_postgres_index_candidate_rows(output: &str) -> Vec<PostgresIndexCandidate> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            Some(PostgresIndexCandidate {
                table_name: parts.next()?.trim().to_string(),
                index_name: parts.next()?.trim().to_string(),
                collation_name: parts.next()?.trim().to_string(),
                index_definition: parts.next()?.trim().to_string(),
            })
        })
        .filter(|candidate| {
            !candidate.table_name.is_empty()
                && !candidate.index_name.is_empty()
                && !candidate.index_definition.is_empty()
        })
        .collect()
}

fn trimmed_nonempty(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn journalctl_output(args: &[&str]) -> String {
    command_output_with_timeout(
        "journalctl",
        args,
        StdDuration::from_secs(JOURNALCTL_COMMAND_TIMEOUT_SECONDS),
    )
    .unwrap_or_default()
}

fn cached_dkms_status_output() -> Option<String> {
    let cache = DKMS_STATUS_OUTPUT_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().ok()?;
    if let Some(cached) = guard.as_ref() {
        return cached.clone();
    }
    let output = command_output_with_timeout("dkms", &["status"], StdDuration::from_secs(5)).ok();
    *guard = Some(output.clone());
    output
}

fn cached_modinfo_module_path(lookup_name: &str) -> Option<String> {
    let cache = MODINFO_MODULE_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(cached) = guard.get(lookup_name) {
        return cached.clone();
    }
    let output = command_output_with_timeout(
        "modinfo",
        &["-n", lookup_name],
        StdDuration::from_secs(KERNEL_MODULE_COMMAND_TIMEOUT_SECONDS),
    )
    .ok();
    let path = output
        .as_deref()
        .and_then(|value| value.lines().next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    guard.insert(lookup_name.to_string(), path.clone());
    path
}

fn cached_modinfo_module_version(module_path: &Path) -> Option<String> {
    let cache = MODINFO_VERSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(cached) = guard.get(module_path) {
        return cached.clone();
    }
    let version = command_output_os_with_timeout(
        "modinfo",
        &[
            OsStr::new("-F"),
            OsStr::new("version"),
            module_path.as_os_str(),
        ],
        StdDuration::from_secs(KERNEL_MODULE_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()
    .map(|value| value.trim().to_string())
    .filter(|value| !value.is_empty());
    guard.insert(module_path.to_path_buf(), version.clone());
    version
}

fn sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn extend_unique_log_lines(lines: &mut Vec<String>, seen: &mut BTreeSet<String>, output: &str) {
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if seen.insert(line.to_string()) {
            lines.push(line.to_string());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalEntry {
    header: String,
    continuation: Vec<String>,
}

/// Splits `journalctl` text output into entries: a line that starts with the
/// journal prefix (`<month> <day> <time> <host> <unit>: `, in any locale) opens
/// an entry, any other line continues the previous one. Continuation lines
/// before the first prefixed line belong to an entry cut off by `-n`, and are
/// dropped.
fn group_journal_entries(output: &str) -> Vec<JournalEntry> {
    static HEADER: OnceLock<Regex> = OnceLock::new();
    let header_re = HEADER.get_or_init(|| {
        Regex::new(r"^\S+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+:\s")
            .expect("valid journal header regex")
    });
    let mut entries: Vec<JournalEntry> = Vec::new();
    for line in output.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if header_re.is_match(line) {
            entries.push(JournalEntry {
                header: line.to_string(),
                continuation: Vec::new(),
            });
        } else if let Some(last) = entries.last_mut() {
            last.continuation.push(line.to_string());
        }
    }
    entries
}

fn kernel_warning_identity(line: &str) -> String {
    let line = line.trim();
    let message = line
        .split_once(" kernel: ")
        .map(|(_, message)| message)
        .or_else(|| line.strip_prefix("kernel: "))
        .unwrap_or(line);
    let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
    stable_kernel_warning_identity_message(&message)
}

fn stable_kernel_warning_identity_message(message: &str) -> String {
    if let Some(message) = stable_i915_atomic_update_failure_message(message) {
        return message;
    }
    let message = normalize_numeric_kernel_warning_field(message, "missed_beacons:");
    let message = normalize_numeric_kernel_warning_field(&message, "missed_beacons_since_rx:");
    let message = normalize_numeric_kernel_warning_field(&message, "device not accepting address ");
    let message = normalize_numeric_kernel_warning_field(&message, " ch ");
    let message = normalize_nouveau_fifo_channel(&message);
    let message = normalize_task_pids(&message);
    normalize_bracketed_numeric_values(&message)
}

/// `INFO: task kworker/21:0:1788682 blocked ...` and `... owned by task
/// bch-reclaim/1fb:2514.` name the task with its pid, which differs on every
/// report of the same hang.
fn normalize_task_pids(message: &str) -> String {
    static TASK: OnceLock<Regex> = OnceLock::new();
    TASK.get_or_init(|| Regex::new(r"(task \S+):\d+\b").expect("valid task pid regex"))
        .replace_all(message, "$1:<pid>")
        .into_owned()
}

fn stable_i915_atomic_update_failure_message(message: &str) -> Option<String> {
    if !message.contains("i915 ")
        || !message.contains("[drm] *ERROR* Atomic update failure on pipe ")
    {
        return None;
    }
    message
        .split_once(" (start=")
        .map(|(stable, _)| stable.to_string())
        .or_else(|| {
            message
                .split_once(" (")
                .map(|(stable, _)| stable.to_string())
        })
}

fn normalize_numeric_kernel_warning_field(input: &str, field: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(offset) = input[cursor..].find(field) {
        let start = cursor + offset;
        let value_start = start + field.len();
        output.push_str(&input[cursor..value_start]);
        let mut value_end = value_start;
        while value_end < input.len() && input.as_bytes()[value_end].is_ascii_digit() {
            value_end += 1;
        }
        if value_end == value_start {
            cursor = value_start;
            continue;
        }
        output.push_str("<n>");
        cursor = value_end;
    }
    output.push_str(&input[cursor..]);
    output
}

fn normalize_nouveau_fifo_channel(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(offset) = input[cursor..].find('[') {
        let open = cursor + offset;
        let token_start = open + 1;
        let mut token_end = token_start;
        while token_end < input.len() && input.as_bytes()[token_end].is_ascii_hexdigit() {
            token_end += 1;
        }
        if token_end.saturating_sub(token_start) >= 8
            && input.as_bytes().get(token_end) == Some(&b' ')
        {
            output.push_str(&input[cursor..=open]);
            output.push_str("<channel>");
            cursor = token_end;
        } else {
            output.push_str(&input[cursor..token_start]);
            cursor = token_start;
        }
    }
    output.push_str(&input[cursor..]);
    output
}

fn normalize_bracketed_numeric_values(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(open_offset) = input[cursor..].find('[') {
        let open = cursor + open_offset;
        let inner_start = open + 1;
        let mut digit_end = inner_start;
        while digit_end < input.len() && input.as_bytes()[digit_end].is_ascii_digit() {
            digit_end += 1;
        }
        if digit_end > inner_start && input.as_bytes().get(digit_end) == Some(&b']') {
            output.push_str(&input[cursor..=open]);
            output.push_str("<n>");
            cursor = digit_end;
            continue;
        }
        output.push_str(&input[cursor..=open]);
        cursor = inner_start;
    }
    output.push_str(&input[cursor..]);
    output
}

fn kernel_warning_artifact_from_line(line: &str) -> Option<ObservedArtifact> {
    if !command_exists("modinfo") {
        return None;
    }
    for module in kernel_warning_module_candidates(line) {
        for lookup_name in kernel_module_lookup_names(&module) {
            let Some(path_line) = cached_modinfo_module_path(&lookup_name) else {
                continue;
            };
            let module_path = PathBuf::from(path_line);
            if !module_path.exists() {
                continue;
            }
            return Some(ObservedArtifact {
                kind: "kernel-module".to_string(),
                name: module.clone(),
                path: Some(module_path.clone()),
                package_name: map_kernel_module_to_package(&module_path, &module),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "kernel-warning",
                    "module": module,
                    "lookup_name": lookup_name,
                }),
            });
        }
    }
    None
}

fn map_kernel_module_to_package(module_path: &Path, module: &str) -> Option<String> {
    map_path_to_package(module_path)
        .or_else(|| dkms_module_package(module_path, module))
        .or_else(|| kernel_module_package_hint(module_path, module))
}

fn dkms_module_package(module_path: &Path, module: &str) -> Option<String> {
    let path_text = module_path.to_string_lossy();
    if !path_text.contains("/updates/dkms/") {
        return None;
    }
    let release = kernel_module_release(module_path)?;
    let module_names = dkms_module_names(module_path, module);
    if let Some((module_name, version)) = dkms_status_version(&module_names, &release) {
        if let Some(package_name) = map_dkms_source_to_package(&module_name, &version) {
            return Some(package_name);
        }
    }
    let version = cached_modinfo_module_version(module_path)?;
    for module_name in module_names {
        if let Some(package_name) = map_dkms_source_to_package(&module_name, &version) {
            return Some(package_name);
        }
    }
    None
}

fn dkms_status_version(module_names: &[String], release: &str) -> Option<(String, String)> {
    if !command_exists("dkms") {
        return None;
    }
    let output = cached_dkms_status_output()?;
    output
        .lines()
        .filter_map(parse_dkms_status_line)
        .find(|entry| {
            entry.kernel_release == release
                && module_names
                    .iter()
                    .any(|module_name| module_name == &entry.module_name)
        })
        .map(|entry| (entry.module_name, entry.version))
}

fn parse_dkms_status_line(line: &str) -> Option<DkmsStatusEntry> {
    let (prefix, rest) = line.split_once(',')?;
    let (module_name, version) = prefix.trim().split_once('/')?;
    let (kernel_release, status_section) = rest.trim().split_once(',')?;
    let status = status_section
        .split_once(':')
        .map(|(_, status)| status.trim())
        .unwrap_or_else(|| status_section.trim());
    Some(DkmsStatusEntry {
        module_name: module_name.trim().to_string(),
        version: version.trim().to_string(),
        kernel_release: kernel_release.trim().to_string(),
        status: status.to_string(),
    })
}

fn map_dkms_source_to_package(module_name: &str, version: &str) -> Option<String> {
    let source_tree = Path::new("/usr/src").join(format!("{module_name}-{version}"));
    if !source_tree.exists() {
        return None;
    }
    map_path_to_package(&source_tree)
}

fn dkms_module_names(module_path: &Path, module: &str) -> Vec<String> {
    let mut names = kernel_module_lookup_names(module);
    if let Some(file_hint) = stripped_module_file_name(module_path) {
        names.push(file_hint);
    }
    dedupe_preserve_order(names)
}

fn stripped_module_file_name(module_path: &Path) -> Option<String> {
    let file_name = module_path.file_name()?.to_str()?;
    let uncompressed = file_name
        .strip_suffix(".xz")
        .or_else(|| file_name.strip_suffix(".zst"))
        .unwrap_or(file_name);
    let module_name = uncompressed.strip_suffix(".ko").unwrap_or(uncompressed);
    if module_name.is_empty() {
        None
    } else {
        Some(module_name.to_string())
    }
}

fn kernel_module_package_hint(module_path: &Path, module: &str) -> Option<String> {
    let path_text = module_path.to_string_lossy();
    if path_text.contains("/updates/dkms/") {
        if module.starts_with("nvidia") || path_text.contains("/nvidia-current") {
            return Some("nvidia-kernel-dkms".to_string());
        }
        return None;
    }
    if module.starts_with("nvidia") || path_text.contains("/nvidia-current") {
        return Some("nvidia-driver".to_string());
    }
    let release = kernel_module_release(module_path);
    release.map(|release| format!("linux-image-{release}"))
}

fn kernel_module_release(module_path: &Path) -> Option<String> {
    module_path
        .components()
        .collect::<Vec<_>>()
        .windows(3)
        .find_map(|window| match window {
            [a, b, c]
                if a.as_os_str() == OsStr::new("lib") && b.as_os_str() == OsStr::new("modules") =>
            {
                c.as_os_str().to_str().map(ToString::to_string)
            }
            _ => None,
        })
}

fn kernel_warning_module_candidates(line: &str) -> Vec<String> {
    let message = line
        .split_once(" kernel: ")
        .map(|(_, message)| message)
        .unwrap_or(line)
        .trim();
    let mut candidates = Vec::new();
    if message.starts_with("NVRM:") {
        candidates.push("nvidia".to_string());
    }
    if message.starts_with("NETDEV WATCHDOG:") {
        if let Some(driver) = netdev_watchdog_driver(message) {
            candidates.push(driver);
        }
    }
    if let Some(module) = bracketed_kernel_module_name(message) {
        candidates.push(module);
    }
    if let Some(first_token) = message.split_whitespace().next() {
        let candidate = first_token.trim_end_matches(':');
        if is_plausible_kernel_module_name(candidate) {
            candidates.push(candidate.to_string());
        }
    }
    dedupe_preserve_order(candidates)
}

fn netdev_watchdog_driver(message: &str) -> Option<String> {
    // "NETDEV WATCHDOG: eth0 (e1000e): transmit queue 0 timed out"
    let after = message.strip_prefix("NETDEV WATCHDOG:")?.trim();
    let paren_start = after.find('(')?;
    let paren_end = after.find(')')?;
    if paren_end <= paren_start {
        return None;
    }
    let driver = &after[paren_start + 1..paren_end];
    if is_plausible_kernel_module_name(driver) {
        Some(driver.to_string())
    } else {
        None
    }
}

fn kernel_module_lookup_names(module: &str) -> Vec<String> {
    let mut names = vec![module.to_string()];
    if module == "nvidia" {
        names.push("nvidia-current".to_string());
    } else if let Some(suffix) = module.strip_prefix("nvidia_") {
        names.push(format!("nvidia-current-{suffix}"));
    }
    dedupe_preserve_order(names)
}

fn bracketed_kernel_module_name(message: &str) -> Option<String> {
    let start = message.rfind('[')?;
    let end = message.rfind(']')?;
    if end <= start + 1 {
        return None;
    }
    let candidate = &message[start + 1..end];
    if is_plausible_kernel_module_name(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn is_plausible_kernel_module_name(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-')
}

fn dedupe_preserve_order(values: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for value in values {
        if seen.insert(value.clone()) {
            result.push(value);
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DkmsStatusEntry {
    module_name: String,
    version: String,
    kernel_release: String,
    status: String,
}

#[derive(Debug, Clone, Deserialize)]
struct PostgresClusterEntry {
    cluster: String,
    version: i64,
    port: String,
    running: i64,
    socketdir: Option<String>,
    configdir: Option<String>,
    logfile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PostgresCollationMismatch {
    database_name: String,
    stored_collation_version: String,
    actual_collation_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PostgresIndexCandidate {
    table_name: String,
    index_name: String,
    collation_name: String,
    index_definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAppArmorDenial {
    profile: String,
    comm: Option<String>,
    operation: Option<String>,
    class: Option<String>,
    info: Option<String>,
    name: Option<String>,
    family: Option<String>,
    sock_type: Option<String>,
    requested: Option<String>,
    denied: Option<String>,
    pid: Option<i64>,
}

impl ParsedAppArmorDenial {
    fn actor_display_name(&self) -> String {
        profile_display_name(&self.profile)
            .or_else(|| self.comm.clone())
            .unwrap_or_else(|| self.profile.clone())
    }

    fn mediated_actor_display_name(&self) -> String {
        let actor = self.actor_display_name();
        match self.comm.as_deref() {
            Some(comm) if !comm.trim().is_empty() && comm != actor => format!("{actor} via {comm}"),
            _ => actor,
        }
    }

    fn executable_path(&self) -> Option<PathBuf> {
        resolve_profile_or_command_path(&self.profile, self.comm.as_deref())
    }

    fn profile_path(&self) -> Option<PathBuf> {
        resolve_apparmor_profile_path(&self.profile)
    }

    fn stable_name(&self) -> Option<String> {
        self.name.as_deref().map(stable_apparmor_denial_name)
    }

    fn summary(&self) -> String {
        let actor = self.mediated_actor_display_name();
        let operation = self.operation.as_deref().unwrap_or("access");
        if let Some(name) = self.stable_name() {
            return format!("AppArmor denied {actor}: {operation} {name}");
        }
        if let Some(class) = &self.class {
            let mut summary = format!("AppArmor denied {actor}: {operation} {class}");
            if let Some(family) = &self.family {
                summary.push(' ');
                summary.push_str(family);
            }
            if let Some(sock_type) = &self.sock_type {
                summary.push('/');
                summary.push_str(sock_type);
            }
            return summary;
        }
        if let Some(info) = &self.info {
            return format!("AppArmor denied {actor}: {operation} ({info})");
        }
        format!("AppArmor denied {actor}: {operation}")
    }
}

impl KernelOomKillEvent {
    fn package_name(&self) -> Option<String> {
        self.cgroup_target
            .as_ref()
            .filter(|value| !value.trim().is_empty() && *value != &self.process_name)
            .filter(|value| !oom_cgroup_target_is_terminal_host(value, &self.process_name))
            .cloned()
    }

    fn resolved_package_name(&self) -> Option<String> {
        self.package_name()
            .as_deref()
            .and_then(resolve_oom_cgroup_package_name)
    }

    fn public_summary(&self) -> String {
        let anon_mib = kib_to_mib(self.anon_rss_kb);
        let total_vm_gib = kib_to_gib(self.total_vm_kb);
        let scope = self
            .cgroup_target
            .as_deref()
            .map(|target| {
                if oom_cgroup_target_is_terminal_host(target, &self.process_name) {
                    format!(" inside terminal scope `{target}`")
                } else {
                    format!(" in `{target}`")
                }
            })
            .unwrap_or_default();
        format!(
            "{} was killed by the kernel OOM killer after reaching about {:.0} MiB anonymous RSS ({:.1} GiB virtual memory){}.",
            self.process_name, anon_mib, total_vm_gib, scope
        )
    }
}

fn oom_cgroup_target_is_terminal_host(target: &str, process_name: &str) -> bool {
    let target = target.trim();
    !target.eq_ignore_ascii_case(process_name.trim())
        && matches!(
            target,
            "yakuake"
                | "org.kde.yakuake"
                | "konsole"
                | "org.kde.konsole"
                | "gnome-terminal"
                | "org.gnome.Terminal"
                | "xfce4-terminal"
                | "tilix"
                | "alacritty"
                | "kitty"
                | "wezterm"
        )
}

fn resolve_oom_cgroup_package_name(target: &str) -> Option<String> {
    oom_cgroup_package_candidates(target)
        .into_iter()
        .find(|package| resolve_installed_package_metadata(package).is_ok())
}

fn oom_cgroup_package_candidates(target: &str) -> Vec<String> {
    let target = target.trim();
    if target.is_empty() {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    push_unique_candidate(&mut candidates, target.to_string());
    if let Some(kde_app) = target.strip_prefix("org.kde.") {
        push_unique_candidate(&mut candidates, kde_app.to_string());
    }
    push_unique_candidate(&mut candidates, format!("{target}-stable"));
    push_unique_candidate(&mut candidates, format!("{target}-desktop"));
    candidates
}

fn push_unique_candidate(candidates: &mut Vec<String>, candidate: String) {
    if !candidate.trim().is_empty() && !candidates.iter().any(|seen| seen == &candidate) {
        candidates.push(candidate);
    }
}

impl DesktopResumeFailureEvent {
    fn display_target(&self) -> String {
        format!(
            "{} {} desktop",
            self.driver,
            self.session_type.to_uppercase()
        )
    }

    fn package_name(&self) -> Option<String> {
        Some(current_kernel_image_package_name())
    }

    fn public_summary(&self) -> String {
        let crashes = self.crashed_processes.join(", ");
        format!(
            "After suspend/resume, the {} {} session hit GPU/display failures, {} crashed, and {} restarted the display stack.",
            self.driver,
            self.session_type.to_uppercase(),
            crashes,
            self.display_manager
        )
    }
}

fn parse_kernel_oom_kill_events(raw: &str) -> Vec<KernelOomKillEvent> {
    let killed_re = Regex::new(
        r"Out of memory: Killed process (?P<pid>\d+) \((?P<task>[^)]+)\) total-vm:(?P<total_vm>\d+)kB, anon-rss:(?P<anon_rss>\d+)kB, file-rss:(?P<file_rss>\d+)kB, shmem-rss:(?P<shmem_rss>\d+)kB, UID:(?P<uid>\d+) .* oom_score_adj:(?P<oom_score_adj>-?\d+)",
    )
    .expect("valid oom kill regex");
    let detail_re = Regex::new(
        r"oom-kill:constraint=(?P<constraint>[^,]+).*cpuset=(?P<cpuset>[^,]+).*task_memcg=(?P<task_memcg>[^,]+),task=(?P<task>[^,]+),pid=(?P<pid>\d+),uid=(?P<uid>\d+)",
    )
    .expect("valid oom detail regex");
    let invoker_re =
        Regex::new(r"^(?P<invoker>.+?) invoked oom-killer:").expect("valid oom invoker regex");

    let mut details_by_pid =
        HashMap::<i32, (Option<String>, Option<String>, Option<String>, String)>::new();
    let mut invoker_lines = Vec::<(String, String)>::new();

    for line in raw.lines() {
        let message = strip_kernel_log_prefix(line);
        if let Some(captures) = detail_re.captures(&message) {
            let Some(pid) = captures
                .name("pid")
                .and_then(|value| value.as_str().parse::<i32>().ok())
            else {
                continue;
            };
            let constraint = captures
                .name("constraint")
                .map(|value| value.as_str().to_string());
            let cpuset = captures
                .name("cpuset")
                .map(|value| value.as_str().to_string());
            let task_memcg = captures
                .name("task_memcg")
                .map(|value| value.as_str().to_string());
            details_by_pid.insert(pid, (constraint, cpuset, task_memcg, line.to_string()));
            continue;
        }
        if let Some(captures) = invoker_re.captures(&message) {
            let invoker = captures
                .name("invoker")
                .map(|value| value.as_str().trim().to_string())
                .unwrap_or_default();
            if !invoker.is_empty() {
                invoker_lines.push((invoker, line.to_string()));
            }
        }
    }

    let mut events = Vec::new();
    for line in raw.lines() {
        let message = strip_kernel_log_prefix(line);
        let Some(captures) = killed_re.captures(&message) else {
            continue;
        };
        let Some(pid) = captures
            .name("pid")
            .and_then(|value| value.as_str().parse::<i32>().ok())
        else {
            continue;
        };
        let process_name = captures
            .name("task")
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| "process".to_string());
        let total_vm_kb = captures
            .name("total_vm")
            .and_then(|value| value.as_str().parse::<u64>().ok())
            .unwrap_or_default();
        let anon_rss_kb = captures
            .name("anon_rss")
            .and_then(|value| value.as_str().parse::<u64>().ok())
            .unwrap_or_default();
        let file_rss_kb = captures
            .name("file_rss")
            .and_then(|value| value.as_str().parse::<u64>().ok())
            .unwrap_or_default();
        let shmem_rss_kb = captures
            .name("shmem_rss")
            .and_then(|value| value.as_str().parse::<u64>().ok())
            .unwrap_or_default();
        let uid = captures
            .name("uid")
            .and_then(|value| value.as_str().parse::<u32>().ok())
            .unwrap_or_default();
        let oom_score_adj = captures
            .name("oom_score_adj")
            .and_then(|value| value.as_str().parse::<i32>().ok())
            .unwrap_or_default();
        let (constraint, cpuset, task_memcg, oom_kill_line) = details_by_pid
            .get(&pid)
            .cloned()
            .unwrap_or((None, None, None, String::new()));
        let task_memcg = task_memcg.filter(|value| !value.trim().is_empty());
        let cgroup_target = task_memcg
            .as_deref()
            .and_then(normalize_oom_task_memcg_target);
        let nearest_invoker = invoker_lines
            .iter()
            .find(|(_, invoker_line)| {
                let invoker_time = invoker_line.split(" kernel: ").next().unwrap_or_default();
                let event_time = line.split(" kernel: ").next().unwrap_or_default();
                invoker_time <= event_time
            })
            .cloned();

        events.push(KernelOomKillEvent {
            process_name,
            pid,
            uid,
            total_vm_kb,
            anon_rss_kb,
            file_rss_kb,
            shmem_rss_kb,
            oom_score_adj,
            constraint,
            cpuset: cpuset.filter(|value| !value.trim().is_empty()),
            task_memcg,
            cgroup_target,
            invoker: nearest_invoker.as_ref().map(|(invoker, _)| invoker.clone()),
            killed_line: line.to_string(),
            oom_kill_line: (!oom_kill_line.trim().is_empty()).then_some(oom_kill_line),
            invoker_line: nearest_invoker.map(|(_, raw)| raw),
        });
    }
    events
}

fn parse_latest_desktop_resume_failure(raw: &str) -> Option<DesktopResumeFailureEvent> {
    let lines = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let resume_index = lines.iter().rposition(|line| {
        line.contains("PM: suspend exit")
            || line.contains("System returned from sleep operation 'suspend")
            || line.contains("Waking up from system sleep state S3")
    })?;
    let start_index = lines[..=resume_index]
        .iter()
        .rposition(|line| {
            line.contains("PM: suspend entry")
                || line.contains("The system will suspend")
                || line.contains("Performing sleep operation 'suspend'")
        })
        .unwrap_or_else(|| resume_index.saturating_sub(40));
    let end_index = (resume_index + 120).min(lines.len().saturating_sub(1));
    let window = &lines[start_index..=end_index];

    let driver = desktop_resume_driver(window)?;
    let mut crashed_processes = Vec::new();
    let mut seen_processes = BTreeSet::new();
    let mut gpu_error_lines = Vec::new();
    let mut gpu_seen = BTreeSet::new();
    let mut session_error_lines = Vec::new();
    let mut session_seen = BTreeSet::new();
    let suspend_line = window
        .iter()
        .find(|line| is_suspend_entry_line(line))
        .cloned();
    let resume_line = window
        .iter()
        .find(|line| is_resume_exit_line(line))
        .cloned()
        .unwrap_or_else(|| lines[resume_index].clone());
    let display_restart_line = window
        .iter()
        .find(|line| is_display_restart_line(line))
        .cloned();

    let coredump_re =
        Regex::new(r"Process (?:\d+ \()?(?P<process>[A-Za-z0-9_.-]+)\)? .* terminated abnormally")
            .expect("valid desktop resume coredump regex");

    for line in window {
        if is_resume_gpu_error_line(line) {
            if gpu_seen.insert(line.clone()) {
                gpu_error_lines.push(line.clone());
            }
        }
        if is_display_restart_line(line) || is_desktop_resume_session_error_line(line) {
            if session_seen.insert(line.clone()) {
                session_error_lines.push(line.clone());
            }
        }
        if let Some(captures) = coredump_re.captures(line) {
            if let Some(process) = captures
                .name("process")
                .map(|value| value.as_str().to_string())
            {
                if seen_processes.insert(process.clone()) {
                    crashed_processes.push(process);
                }
            }
        }
    }

    if gpu_error_lines.is_empty() || crashed_processes.is_empty() {
        return None;
    }
    crashed_processes.sort();

    Some(DesktopResumeFailureEvent {
        driver,
        session_type: desktop_resume_session_type(window),
        display_manager: desktop_resume_display_manager(window),
        crashed_processes,
        gpu_error_lines,
        session_error_lines,
        suspend_line,
        resume_line,
        display_restart_line,
    })
}

fn normalize_oom_task_memcg_target(raw: &str) -> Option<String> {
    let trailing_digits_re = Regex::new(r"-\d+$").expect("valid oom scope regex");
    for segment in raw.split('/') {
        if let Some(app) = segment.strip_prefix("app-") {
            let decoded = decode_systemd_unit_component(app);
            if let Some(service) = decoded.strip_suffix(".service") {
                let base = service
                    .split_once('@')
                    .map(|(head, _)| head)
                    .unwrap_or(service)
                    .trim();
                if !base.is_empty() {
                    return Some(base.to_string());
                }
            }
            if let Some(scope) = decoded.strip_suffix(".scope") {
                let normalized = trailing_digits_re.replace(scope, "").to_string();
                if !normalized.is_empty() {
                    return Some(normalized);
                }
            }
        }
    }
    None
}

fn decode_systemd_unit_component(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1] == b'x'
            && bytes[index + 2].is_ascii_hexdigit()
            && bytes[index + 3].is_ascii_hexdigit()
        {
            let hex = &raw[index + 2..index + 4];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                decoded.push(value as char);
                index += 4;
                continue;
            }
        }
        decoded.push(bytes[index] as char);
        index += 1;
    }
    decoded
}

fn strip_kernel_log_prefix(raw: &str) -> String {
    raw.split_once(" kernel: ")
        .map(|(_, message)| message.trim().to_string())
        .unwrap_or_else(|| raw.trim().to_string())
}

fn is_suspend_entry_line(line: &str) -> bool {
    line.contains("PM: suspend entry")
        || line.contains("The system will suspend")
        || line.contains("Performing sleep operation 'suspend'")
}

fn is_resume_exit_line(line: &str) -> bool {
    line.contains("PM: suspend exit")
        || line.contains("System returned from sleep operation 'suspend")
        || line.contains("Waking up from system sleep state S3")
}

fn is_resume_gpu_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    (lower.contains("radeon") || lower.contains("amdgpu") || lower.contains("[drm"))
        && (lower.contains("gpu lockup")
            || lower.contains("ring 0 stalled")
            || lower.contains("fence wait failed")
            || lower.contains("failed testing ib")
            || lower.contains("ib ring test failed")
            || lower.contains("kernel rejected cs")
            || lower.contains("could not connect to display")
            || lower.contains("failed to read display number"))
}

fn is_display_restart_line(line: &str) -> bool {
    line.contains("Display server stopping")
        || line.contains("Display server stopped")
        || line.contains("Display server starting")
        || line.contains("Adding new display")
        || line.contains("Attempt 1 starting the Display server")
        || line.contains("Failed to read display number from pipe")
}

fn is_desktop_resume_session_error_line(line: &str) -> bool {
    line.contains("could not connect to display")
        || line.contains("Could not load the Qt platform plugin \"xcb\"")
        || line.contains(
            "This application failed to start because no Qt platform plugin could be initialized",
        )
}

fn desktop_resume_driver(lines: &[String]) -> Option<String> {
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("nvidia"))
    {
        return Some("nvidia".to_string());
    }
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("nouveau"))
    {
        return Some("nouveau".to_string());
    }
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("radeon"))
    {
        return Some("radeon".to_string());
    }
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("amdgpu"))
    {
        return Some("amdgpu".to_string());
    }
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("i915"))
    {
        return Some("i915".to_string());
    }
    None
}

fn desktop_resume_session_type(lines: &[String]) -> String {
    if lines
        .iter()
        .any(|line| line.contains("kwin_x11") || line.contains("Starting X11 session"))
    {
        return "x11".to_string();
    }
    if lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("wayland"))
    {
        return "wayland".to_string();
    }
    "desktop".to_string()
}

fn desktop_resume_display_manager(lines: &[String]) -> String {
    if lines.iter().any(|line| line.contains("sddm")) {
        return "sddm".to_string();
    }
    if lines.iter().any(|line| line.contains("lightdm")) {
        return "lightdm".to_string();
    }
    "display-manager".to_string()
}

fn parse_desktop_graphics_session_failure(raw: &str) -> Option<DesktopGraphicsSessionFailureEvent> {
    let lines = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if lines.is_empty() {
        return None;
    }

    let process_re = Regex::new(
        r"^[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+(?P<process>[A-Za-z0-9_.@/-]+)\[\d+\]:",
    )
    .expect("valid process regex");
    let coredump_re =
        Regex::new(r"Process (?:\d+ \()?(?P<process>[A-Za-z0-9_.-]+)\)? .* (?:terminated abnormally|dumped core)")
            .expect("valid graphics session coredump regex");
    let mut affected_apps = Vec::new();
    let mut seen_apps = BTreeSet::new();
    let mut crashed_processes = Vec::new();
    let mut seen_crashes = BTreeSet::new();
    let mut warning_lines = Vec::new();
    let mut seen_warning_lines = BTreeSet::new();
    let mut crash_lines = Vec::new();
    let mut seen_crash_lines = BTreeSet::new();
    let mut session_error_lines = Vec::new();
    let mut seen_session_lines = BTreeSet::new();
    let mut marker_kinds = BTreeSet::new();

    let graphics_reporters = lines
        .iter()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("libegl warning")
                || lower.contains("mesa-loader")
                || lower.contains("qthreadstorage")
                || lower.contains("qt.qpa.wayland")
                || lower.contains("placeholder screen")
        })
        .filter_map(|line| {
            process_re
                .captures(line)
                .and_then(|captures| captures.name("process"))
                .map(|value| value.as_str())
                .and_then(normalize_desktop_graphics_process_name)
        })
        .collect::<BTreeSet<_>>();

    for line in &lines {
        let lower = line.to_ascii_lowercase();
        let process_name = process_re
            .captures(line)
            .and_then(|captures| captures.name("process"))
            .map(|value| value.as_str())
            .and_then(normalize_desktop_graphics_process_name);
        let line_is_warning = lower.contains("libegl warning")
            || lower.contains("mesa-loader")
            || lower.contains("qthreadstorage")
            || lower.contains("qt.qpa.wayland")
            || lower.contains("placeholder screen")
            || lower
                .contains("wayland compositor doesn't seem to be processing events fast enough")
            || lower.contains("main thread was hanging temporarily");
        let line_is_session_error = lower.contains("qt.qpa.wayland")
            || lower.contains("placeholder screen")
            || lower.contains("kwin_wayland")
            || lower.contains("kwin_wayland_drm")
            || lower
                .contains("wayland compositor doesn't seem to be processing events fast enough")
            || lower.contains("main thread was hanging temporarily");
        // A coredump only belongs to this family when the crashing program is
        // part of the desktop session / graphics stack. The journal query matches
        // every coredump on the machine, and unrelated command-line programs
        // (fuzz harnesses, database servers, debuggers) used to be filed as
        // "KDE Wayland desktop failure" and, through the fingerprint's app list,
        // as a new finding per harness name.
        let coredump_process = coredump_re
            .captures(line)
            .and_then(|captures| captures.name("process"))
            .map(|value| value.as_str())
            .and_then(normalize_desktop_graphics_process_name);
        // ... or the program itself reported graphics/session trouble in this
        // window (a Qt/EGL application that then crashed).
        let line_is_crash = (lower.contains("terminated abnormally")
            || lower.contains("dumped core"))
            && coredump_process.is_some_and(|process| {
                is_desktop_session_process(process) || graphics_reporters.contains(process)
            });

        if line_is_warning {
            if seen_warning_lines.insert(line.clone()) {
                warning_lines.push(line.clone());
            }
            if lower.contains("libegl") || lower.contains("mesa-loader") {
                marker_kinds.insert("egl-mesa".to_string());
            }
            if lower.contains("qthreadstorage") {
                marker_kinds.insert("qt-thread-teardown".to_string());
            }
        }
        if line_is_session_error {
            if seen_session_lines.insert(line.clone()) {
                session_error_lines.push(line.clone());
            }
            if lower.contains("wayland") {
                marker_kinds.insert("wayland-session".to_string());
            }
            if lower.contains("kwin") {
                marker_kinds.insert("kwin-compositor".to_string());
            }
        }
        if line_is_crash {
            if seen_crash_lines.insert(line.clone()) {
                crash_lines.push(line.clone());
            }
            marker_kinds.insert("coredump".to_string());
        }
        if let Some(process) = process_name {
            if (line_is_warning || line_is_session_error) && seen_apps.insert(process.to_string()) {
                affected_apps.push(process.to_string());
            }
        }
        if let Some(process) = coredump_process.filter(|_| line_is_crash) {
            if seen_crashes.insert(process.to_string()) {
                crashed_processes.push(process.to_string());
            }
            if seen_apps.insert(process.to_string()) {
                affected_apps.push(process.to_string());
            }
        }
    }

    let enough_signal = (affected_apps.len() >= 2 && warning_lines.len() >= 2)
        || (!crash_lines.is_empty() && !warning_lines.is_empty());
    if !enough_signal {
        return None;
    }

    let package_name = desktop_graphics_session_package_hint(&lines, &affected_apps);
    let package_metadata = package_name
        .as_deref()
        .and_then(resolve_installed_package_metadata_for_investigation);
    Some(DesktopGraphicsSessionFailureEvent {
        driver: desktop_resume_driver(&lines),
        session_type: desktop_resume_session_type(&lines),
        current_desktop: current_desktop_name(&lines),
        compositor: detect_desktop_graphics_compositor(&lines),
        affected_apps,
        crashed_processes,
        warning_lines,
        crash_lines,
        session_error_lines,
        marker_kinds: marker_kinds.into_iter().collect(),
        package_name,
        package_metadata,
    })
}

/// Programs that make up the desktop session and its graphics stack: the
/// compositor, shell, display manager, portals and the KDE session services.
/// Ordinary applications and command-line programs are not.
fn is_desktop_session_process(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "kwin", "plasma", "startplasma", "ksmserver", "kded", "krunner", "kscreen",
        "kactivitymanagerd", "kglobalaccel", "ksecretd", "kwalletd", "powerdevil",
        "org_kde_", "xdg-desktop-portal", "xwayland", "xorg", "sddm", "gdm", "gnome-shell",
        "mutter", "pipewire", "wireplumber",
    ];
    let lower = name.to_ascii_lowercase();
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

fn normalize_desktop_graphics_process_name(raw: &str) -> Option<&str> {
    match raw {
        "kwin_wayland_wrapper" | "kwin_wayland_drm" => Some("kwin_wayland"),
        value if value.is_empty() => None,
        value => Some(value),
    }
}

fn current_desktop_name(lines: &[String]) -> String {
    if let Ok(value) = std::env::var("XDG_CURRENT_DESKTOP") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if lines.iter().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("plasma") || lower.contains("kwin")
    }) {
        return "KDE".to_string();
    }
    "desktop".to_string()
}

fn detect_desktop_graphics_compositor(lines: &[String]) -> Option<String> {
    if lines.iter().any(|line| line.contains("kwin_wayland")) {
        return Some("kwin_wayland".to_string());
    }
    if lines.iter().any(|line| line.contains("kwin_x11")) {
        return Some("kwin_x11".to_string());
    }
    None
}

fn desktop_graphics_session_package_hint(
    lines: &[String],
    affected_apps: &[String],
) -> Option<String> {
    let lower_lines = lines
        .iter()
        .map(|line| line.to_ascii_lowercase())
        .collect::<Vec<_>>();
    if lower_lines.iter().any(|line| line.contains("kwin_wayland")) {
        return Some("kwin-wayland".to_string());
    }
    if lower_lines
        .iter()
        .any(|line| line.contains("xdg-desktop-portal-kde"))
    {
        return Some("xdg-desktop-portal-kde".to_string());
    }
    affected_apps.iter().find_map(|app| match app.as_str() {
        "spectacle" => Some("kde-spectacle".to_string()),
        "dolphin" => Some("dolphin".to_string()),
        "kate" => Some("kate".to_string()),
        "plasmashell" => Some("plasma-workspace".to_string()),
        _ => None,
    })
}

fn current_kernel_image_package_name() -> String {
    let release = command_output_with_timeout(
        "uname",
        &["-r"],
        StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()
    .map(|raw| raw.trim().to_string())
    .filter(|value| !value.is_empty())
    .unwrap_or_else(|| "unknown".to_string());
    format!("linux-image-{release}")
}

fn kib_to_mib(value: u64) -> f64 {
    value as f64 / 1024.0
}

fn kib_to_gib(value: u64) -> f64 {
    value as f64 / (1024.0 * 1024.0)
}

fn apparmor_finding_from_kernel_line(line: &str) -> Option<FindingInput> {
    let denial = parse_apparmor_denial(line)?;
    let actor_name = denial.actor_display_name();
    let profile_path = denial.profile_path();
    let profile_package_name = profile_path
        .as_ref()
        .and_then(|path| map_path_to_package(path));
    let profile_package_metadata = profile_package_name
        .as_deref()
        .and_then(installed_package_metadata_value);
    let executable_path = denial.executable_path();
    let executable_package_name = executable_path
        .as_ref()
        .and_then(|path| map_path_to_package(path));
    let executable_package_metadata = executable_package_name
        .as_deref()
        .and_then(installed_package_metadata_value);
    let artifact_path = profile_path.as_ref().or(executable_path.as_ref());
    let artifact_package_name = profile_package_name
        .clone()
        .or_else(|| executable_package_name.clone());
    let artifact = artifact_path.map(|path| ObservedArtifact {
        kind: if profile_path.is_some() {
            "apparmor-profile"
        } else {
            "binary"
        }
        .to_string(),
        name: actor_name.clone(),
        path: Some(path.clone()),
        package_name: artifact_package_name.clone(),
        repo_root: None,
        ecosystem: None,
        metadata: json!({
            "source": "journalctl",
            "profile": denial.profile.clone(),
            "comm": denial.comm.clone(),
            "profile_path": profile_path,
            "executable_path": executable_path,
        }),
    });
    let fingerprint = hash_text(format!(
        "apparmor-warning:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        denial.profile,
        denial.comm.as_deref().unwrap_or(""),
        denial.operation.as_deref().unwrap_or(""),
        denial.class.as_deref().unwrap_or(""),
        denial.stable_name().as_deref().unwrap_or(""),
        denial.family.as_deref().unwrap_or(""),
        denial.sock_type.as_deref().unwrap_or(""),
        denial.requested.as_deref().unwrap_or(""),
        denial.denied.as_deref().unwrap_or(""),
    ));
    Some(FindingInput {
        kind: "warning".to_string(),
        title: format!("AppArmor denial in {}", actor_name),
        severity: "medium".to_string(),
        fingerprint,
        summary: denial.summary(),
        details: json!({
            "line": line,
            "subsystem": "apparmor",
            "profile": denial.profile,
            "comm": denial.comm,
            "profile_path": profile_path,
            "profile_package_name": profile_package_name,
            "profile_package_metadata": profile_package_metadata,
            "executable_path": executable_path,
            "executable_package_name": executable_package_name,
            "executable_package_metadata": executable_package_metadata,
            "operation": denial.operation,
            "class": denial.class,
            "info": denial.info,
            "name": denial.name,
            "family": denial.family,
            "sock_type": denial.sock_type,
            "requested": denial.requested,
            "denied": denial.denied,
            "pid": denial.pid,
        }),
        artifact,
        repo_root: None,
        ecosystem: None,
    })
}

fn parse_apparmor_denial(line: &str) -> Option<ParsedAppArmorDenial> {
    if !line.contains("apparmor=\"DENIED\"") {
        return None;
    }
    let kernel_message = line
        .split_once(" kernel: ")
        .map(|(_, message)| message)
        .unwrap_or(line);
    let fields = parse_key_value_fields(kernel_message);
    if fields.get("apparmor").map(String::as_str) != Some("DENIED") {
        return None;
    }
    let profile = fields.get("profile")?.to_string();
    Some(ParsedAppArmorDenial {
        profile,
        comm: fields.get("comm").cloned(),
        operation: fields.get("operation").cloned(),
        class: fields.get("class").cloned(),
        info: fields.get("info").cloned(),
        name: fields.get("name").cloned(),
        family: fields.get("family").cloned(),
        sock_type: fields.get("sock_type").cloned(),
        requested: fields
            .get("requested")
            .or_else(|| fields.get("requested_mask"))
            .cloned(),
        denied: fields
            .get("denied")
            .or_else(|| fields.get("denied_mask"))
            .cloned(),
        pid: fields
            .get("pid")
            .and_then(|value| value.parse::<i64>().ok()),
    })
}

fn parse_key_value_fields(raw: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    let bytes = raw.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let key_start = index;
        while index < bytes.len() && bytes[index] != b'=' && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            continue;
        }
        let key = raw[key_start..index].trim();
        index += 1;
        if index >= bytes.len() {
            break;
        }
        let value = if bytes[index] == b'"' {
            index += 1;
            let value_start = index;
            while index < bytes.len() && bytes[index] != b'"' {
                index += 1;
            }
            let value = raw[value_start..index].to_string();
            if index < bytes.len() {
                index += 1;
            }
            value
        } else {
            let value_start = index;
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            raw[value_start..index].to_string()
        };
        if !key.is_empty() {
            fields.insert(key.to_string(), value);
        }
    }
    fields
}

fn is_low_signal_kernel_warning(line: &str) -> bool {
    line.contains("callbacks suppressed")
        || is_kernel_register_dump_warning(line)
        || is_kernel_trace_context_warning(line)
}

fn is_kernel_register_dump_warning(line: &str) -> bool {
    let message = kernel_log_message(line).trim_start();
    [
        "RIP:", "RSP:", "RAX:", "RBX:", "RCX:", "RDX:", "RSI:", "RDI:", "RBP:", "R08:", "R09:",
        "R10:", "R11:", "R12:", "R13:", "R14:", "R15:",
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix))
}

fn is_kernel_trace_context_warning(line: &str) -> bool {
    let message = kernel_log_message(line);
    if message.starts_with("Code:")
        || message.starts_with("---[ end trace ")
        || message.trim() == "</TASK>"
    {
        return true;
    }
    let trimmed = message.trim_start();
    if trimmed.len() == message.len() {
        return false;
    }
    let frame = trimmed.strip_prefix("? ").unwrap_or(trimmed);
    let Some(symbol) = frame.split_whitespace().next() else {
        return false;
    };
    symbol.contains("+0x") && symbol.contains('/')
}

fn kernel_log_message(line: &str) -> &str {
    line.split_once(" kernel: ")
        .map(|(_, message)| message)
        .or_else(|| line.strip_prefix("kernel: "))
        .unwrap_or(line)
}

fn profile_display_name(profile: &str) -> Option<String> {
    let path = Path::new(profile);
    if path.is_absolute() {
        path.file_name()
            .and_then(|value| value.to_str())
            .map(ToString::to_string)
    } else if !profile.trim().is_empty() {
        Some(profile.to_string())
    } else {
        None
    }
}

fn stable_apparmor_denial_name(name: &str) -> String {
    let Some(rest) = name.strip_prefix("/proc/") else {
        return stable_snap_telegram_denial_name(name).unwrap_or_else(|| name.to_string());
    };
    let Some((pid, suffix)) = rest.split_once('/') else {
        return name.to_string();
    };
    if pid.chars().all(|ch| ch.is_ascii_digit()) {
        return match suffix {
            "mountinfo" => "/proc/<pid>/mountinfo".to_string(),
            "mounts" => "/proc/<pid>/mounts".to_string(),
            "stat" => "/proc/<pid>/stat".to_string(),
            "status" => "/proc/<pid>/status".to_string(),
            "cmdline" => "/proc/<pid>/cmdline".to_string(),
            _ => name.to_string(),
        };
    }
    name.to_string()
}

fn stable_snap_telegram_denial_name(name: &str) -> Option<String> {
    if !name.contains("/snap/telegram-desktop/") {
        return None;
    }
    let user_data_marker = "/.local/share/TelegramDesktop/tdata/user_data/";
    let (_, user_data_suffix) = name.split_once(user_data_marker)?;
    for cache_dir in ["cache", "media_cache"] {
        if user_data_suffix.starts_with(&format!("{cache_dir}/")) {
            return Some(format!(
                "$SNAP_USER_DATA/TelegramDesktop/tdata/user_data/{cache_dir}/<entry>"
            ));
        }
    }
    let tdata_marker = "/.local/share/TelegramDesktop/tdata/";
    if let Some((_, tdata_suffix)) = name.split_once(tdata_marker) {
        if tdata_suffix.starts_with('#') {
            return Some("$SNAP_USER_DATA/TelegramDesktop/tdata/#<id>".to_string());
        }
        if let Some((directory, file_name)) = tdata_suffix.rsplit_once('/') {
            if file_name.starts_with('#') {
                return Some(format!(
                    "$SNAP_USER_DATA/TelegramDesktop/tdata/{directory}/#<id>"
                ));
            }
        }
    }
    None
}

fn apparmor_warning_identity(details: &Value, summary: &str) -> String {
    let field = |name: &str| {
        details
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let stable_name = details
        .get("name")
        .and_then(Value::as_str)
        .map(stable_apparmor_denial_name)
        .unwrap_or_default();
    let identity = [
        field("profile"),
        field("comm"),
        field("operation"),
        field("class"),
        stable_name,
        field("family"),
        field("sock_type"),
        field("requested"),
        field("denied"),
    ]
    .join("\t");
    if identity.trim().is_empty() {
        summary.to_string()
    } else {
        identity
    }
}

fn resolve_profile_or_command_path(profile: &str, comm: Option<&str>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if Path::new(profile).is_absolute() {
        candidates.push(PathBuf::from(profile));
    }
    if let Some(name) = profile_display_name(profile) {
        candidates.push(Path::new("/usr/sbin").join(&name));
        candidates.push(Path::new("/usr/bin").join(&name));
        candidates.push(Path::new("/sbin").join(&name));
        candidates.push(Path::new("/bin").join(&name));
        candidates.push(Path::new("/usr/libexec").join(&name));
    }
    if let Some(comm) = comm.filter(|value| !value.trim().is_empty()) {
        candidates.push(Path::new("/usr/sbin").join(comm));
        candidates.push(Path::new("/usr/bin").join(comm));
        candidates.push(Path::new("/sbin").join(comm));
        candidates.push(Path::new("/bin").join(comm));
        candidates.push(Path::new("/usr/libexec").join(comm));
    }
    candidates.into_iter().find(|candidate| candidate.exists())
}

fn resolve_apparmor_profile_path(profile: &str) -> Option<PathBuf> {
    apparmor_profile_path_candidates(profile)
        .into_iter()
        .find(|candidate| candidate.exists())
}

fn apparmor_profile_path_candidates(profile: &str) -> Vec<PathBuf> {
    let profile = profile.trim();
    if profile.is_empty() {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    let mut push_candidate = |path: PathBuf| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    let apparmor_dir = Path::new("/etc/apparmor.d");
    if Path::new(profile).is_absolute() {
        let normalized = profile.trim_start_matches('/').replace('/', ".");
        push_candidate(apparmor_dir.join(normalized));
        if let Some(file_name) = Path::new(profile)
            .file_name()
            .and_then(|value| value.to_str())
        {
            push_candidate(apparmor_dir.join(file_name));
        }
    } else {
        push_candidate(apparmor_dir.join(profile));
        if profile.contains('/') {
            push_candidate(apparmor_dir.join(profile.replace('/', ".")));
        }
    }
    candidates
}

fn collect_perf_hotspots(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("perf")? {
        return Ok(0);
    }
    let targets = store.list_popular_binary_profiles(PERF_PROFILE_TARGET_LIMIT * 2)?;
    if targets.is_empty() {
        return Ok(0);
    }
    let perf_dir = config.service.state_dir.join("perf");
    let investigations_dir = config.service.state_dir.join("investigations");
    fs::create_dir_all(&perf_dir)?;
    fs::create_dir_all(&investigations_dir)?;
    prune_runaway_investigation_artifacts(
        &investigations_dir,
        config.service.hotspot_investigation_retention_days,
    )?;
    let richer_evidence_allowed = richer_evidence_enabled(config, store);
    let strace_available = store.capability_available("strace")?;
    let gdb_available = store.capability_available("gdb")?;
    let mut count = 0;
    let mut assessed_targets = Vec::new();
    let mut current_fingerprints = Vec::new();
    let mut assessed_investigation_sources = Vec::new();
    let mut current_investigation_fingerprints = Vec::new();
    let mut investigation_budget = config.service.hotspot_investigation_limit;

    let mut profiled_targets = 0usize;
    for target in targets.into_iter().filter(is_profile_candidate) {
        if profiled_targets >= PERF_PROFILE_TARGET_LIMIT {
            break;
        }
        let sampled_pids = running_pids_for_binary(&target.path);
        if sampled_pids.is_empty() {
            continue;
        }
        let Some(profile) = profile_popular_binary(config, &perf_dir, &target, &sampled_pids)?
        else {
            continue;
        };
        profiled_targets += 1;
        let target_path = target.path.to_string_lossy().to_string();
        assessed_targets.push(target_path);
        for (index, hot_path) in profile
            .hot_paths
            .iter()
            .take(PERF_TOP_HOTSPOTS_PER_TARGET)
            .enumerate()
        {
            let artifact_path = hot_path
                .dso_path
                .clone()
                .unwrap_or_else(|| target.path.clone());
            let artifact_package_name = hot_path.package_name.clone().or_else(|| {
                perf_dso_can_inherit_target_package(hot_path.dso_path.as_deref(), &target)
                    .then(|| target.package_name.clone())
                    .flatten()
            });
            let hot_path_source_repo_path = hot_path
                .source_hint
                .as_ref()
                .map(|hint| hint.source_repo_path.clone());
            let package_metadata = artifact_package_name
                .as_deref()
                .and_then(installed_package_metadata_value);
            let target_package_metadata = target
                .package_name
                .as_deref()
                .and_then(installed_package_metadata_value);
            let hot_path_package_metadata = hot_path
                .package_name
                .as_deref()
                .and_then(installed_package_metadata_value);
            let artifact = ObservedArtifact {
                kind: "binary".to_string(),
                name: artifact_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or(&target.name)
                    .to_string(),
                path: Some(artifact_path.clone()),
                package_name: artifact_package_name.clone(),
                repo_root: hot_path_source_repo_path.clone(),
                ecosystem: None,
                metadata: json!({
                    "source": "perf",
                    "profile_target_name": target.name,
                    "profile_target_path": target.path,
                    "profile_target_package_name": target.package_name,
                    "package_metadata": package_metadata,
                    "profile_target_package_metadata": target_package_metadata,
                    "hot_path_package_metadata": hot_path_package_metadata,
                    "hot_path_source_hint": hot_path.source_hint.as_ref(),
                    "process_count": target.process_count,
                    "total_cpu_percent": target.total_cpu_percent,
                    "max_cpu_percent": target.max_cpu_percent,
                    "sampled_pids": profile.sampled_pids,
                }),
            };
            let dso_display = hot_path
                .dso_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| hot_path.dso.clone());
            let title = format!(
                "CPU hotspot in {}: {}",
                target.name,
                summarize_hot_symbol(&hot_path.symbol)
            );
            let summary = format!(
                "{:.2}% of sampled CPU in {} went through {} ({})",
                hot_path.percent, target.name, hot_path.symbol, dso_display
            );
            let fingerprint = hash_text(format!(
                "perf-hotspot:{}:{}:{}",
                target.path.display(),
                hot_path
                    .dso_path
                    .as_ref()
                    .unwrap_or(&PathBuf::from(&hot_path.dso))
                    .display(),
                hot_path.symbol
            ));
            current_fingerprints.push(fingerprint.clone());
            let finding = FindingInput {
                kind: "hotspot".to_string(),
                title,
                severity: "medium".to_string(),
                fingerprint,
                summary,
                details: json!({
                    "subsystem": "perf-hotspot",
                    "profile_scope": "popular-binary",
                    "profile_duration_seconds": config.service.perf_duration_seconds,
                    "perf_data": profile.data_path,
                    "package_metadata": package_metadata,
                    "profile_target": {
                        "name": target.name,
                        "path": target.path,
                        "package_name": target.package_name,
                        "package_metadata": target_package_metadata,
                        "process_count": target.process_count,
                        "total_cpu_percent": target.total_cpu_percent,
                        "max_cpu_percent": target.max_cpu_percent,
                    },
                    "sampled_pids": profile.sampled_pids,
                    "sampled_pid_count": profile.sampled_pids.len(),
                    "hot_path_rank": index + 1,
                    "hot_path_percent": hot_path.percent,
                    "hot_path_comm": hot_path.comm,
                    "hot_path_symbol": hot_path.symbol,
                    "hot_path_callchain": richer_evidence_allowed.then_some(&hot_path.callchain),
                    "hot_path_dso": hot_path.dso,
                    "hot_path_dso_path": hot_path.dso_path,
                    "hot_path_package_name": hot_path.package_name,
                    "hot_path_package_metadata": hot_path_package_metadata,
                    "hot_path_source_kind": hot_path.source_hint.as_ref().map(|hint| hint.source_kind.as_str()),
                    "hot_path_source_name": hot_path.source_hint.as_ref().map(|hint| hint.source_name.as_str()),
                    "hot_path_source_repo_path": hot_path_source_repo_path,
                    "hot_paths": profile.hot_paths,
                }),
                artifact: Some(artifact),
                repo_root: hot_path
                    .source_hint
                    .as_ref()
                    .map(|hint| hint.source_repo_path.clone()),
                ecosystem: None,
            };
            let _ = store.record_finding(&finding)?;
            count += 1;
        }
        if config.service.auto_investigate_hotspots && strace_available && investigation_budget > 0
        {
            let Some(primary_hot_path) = profile.hot_paths.first() else {
                continue;
            };
            let source_profile_fingerprint = runaway_investigation_source_fingerprint(&target);
            assessed_investigation_sources.push(source_profile_fingerprint.clone());
            if let Some(outcome) = maybe_record_runaway_investigation(
                config,
                store,
                &investigations_dir,
                &target,
                &profile,
                primary_hot_path,
                &source_profile_fingerprint,
                richer_evidence_allowed,
                gdb_available,
            )? {
                current_investigation_fingerprints.push(outcome.finding_fingerprint);
                if outcome.created {
                    count += 1;
                    investigation_budget = investigation_budget.saturating_sub(1);
                }
            }
        }
    }
    if !assessed_targets.is_empty() {
        store.prune_perf_hotspot_findings(&assessed_targets, &current_fingerprints)?;
    }
    if !assessed_investigation_sources.is_empty() {
        assessed_investigation_sources.sort();
        assessed_investigation_sources.dedup();
        current_investigation_fingerprints.sort();
        current_investigation_fingerprints.dedup();
        store.prune_runaway_investigation_findings(
            &assessed_investigation_sources,
            &current_investigation_fingerprints,
        )?;
    }
    Ok(count)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PerfHotPath {
    percent: f64,
    comm: String,
    dso: String,
    dso_path: Option<PathBuf>,
    package_name: Option<String>,
    source_hint: Option<PerfDsoSourceHint>,
    symbol: String,
    #[serde(skip)]
    callchain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PerfDsoSourceHint {
    source_kind: String,
    source_name: String,
    source_repo_path: PathBuf,
}

#[derive(Debug, Clone)]
struct PerfProfileCapture {
    data_path: PathBuf,
    sampled_pids: Vec<i32>,
    hot_paths: Vec<PerfHotPath>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunawayInvestigationCheckpoint {
    captured_at: String,
    finding_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DesktopGraphicsStallProfileCheckpoint {
    captured_at: String,
    profile: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawaySyscallStat {
    name: String,
    count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct RunawayHypothesis {
    classification: String,
    confidence: f64,
    explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawayPackageMetadata {
    package_name: String,
    source_package: Option<String>,
    installed_version: Option<String>,
    candidate_version: Option<String>,
    homepage: Option<String>,
    report_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawayBacktraceCaptureStatus {
    status: String,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawayThreadSummary {
    thread_label: String,
    lwp: Option<i32>,
    top_frame: Option<String>,
    frame_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawayRepresentativeBacktrace {
    label: String,
    lwp: Option<i32>,
    thread_count: usize,
    frames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PerlRunawayProcessEvidence {
    detection_signals: Vec<String>,
    suspected_script: Option<String>,
    script_candidates: Vec<String>,
    include_paths: Vec<String>,
    module_options: Vec<String>,
    interpreter_options: Vec<String>,
    evidence_gap: String,
    follow_up_commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct InterpreterRunawayProcessEvidence {
    detection_signals: Vec<String>,
    interpreter: String,
    interpreter_executable: Option<String>,
    entrypoint_kind: String,
    suspected_entrypoint: Option<String>,
    source_kind: Option<String>,
    source_name: Option<String>,
    source_repo_url: Option<String>,
    source_repo_path: Option<String>,
    entrypoint_package_name: Option<String>,
    entrypoint_package_metadata: Option<RunawayPackageMetadata>,
    runtime_package_name: Option<String>,
    runtime_package_metadata: Option<RunawayPackageMetadata>,
    script_candidates: Vec<String>,
    module_options: Vec<String>,
    interpreter_options: Vec<String>,
    evidence_gap: String,
    recommended_next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct NativeExecutableProvenance {
    detection_signals: Vec<String>,
    executable_name: String,
    executable_path: String,
    resolved_executable_path: Option<String>,
    command_line: Option<String>,
    ownership: String,
    source_kind: Option<String>,
    source_name: Option<String>,
    source_repo_url: Option<String>,
    evidence_gap: String,
    recommended_next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RunawayFrameCluster {
    signature: String,
    thread_count: usize,
    frames: Vec<String>,
}

#[derive(Debug, Clone)]
struct GdbBacktraceCapture {
    raw_bt: String,
    maps_excerpt: Option<String>,
    thread_summaries: Vec<RunawayThreadSummary>,
    representative_backtraces: Vec<RunawayRepresentativeBacktrace>,
    common_frame_clusters: Vec<RunawayFrameCluster>,
    lock_contention_signals: Vec<String>,
    log_path: PathBuf,
    full_log_path: Option<PathBuf>,
    maps_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct RunawayInvestigationSummary {
    sampled_pid: i32,
    sampled_pid_count: usize,
    command_line: Option<String>,
    executable: Option<String>,
    process_state: Option<String>,
    wchan: Option<String>,
    top_hot_symbols: Vec<String>,
    top_syscalls: Vec<RunawaySyscallStat>,
    dominant_sequence: Vec<String>,
    strace_line_count: usize,
    strace_excerpt: Vec<String>,
    status_excerpt: Option<String>,
    sched_excerpt: Option<String>,
    stack_excerpt: Option<String>,
    backtrace_capture: RunawayBacktraceCaptureStatus,
    representative_backtraces: Vec<RunawayRepresentativeBacktrace>,
    common_frame_clusters: Vec<RunawayFrameCluster>,
    thread_summaries: Vec<RunawayThreadSummary>,
    lock_contention_signals: Vec<String>,
    thread_backtrace_summary: Option<String>,
    raw_backtrace_excerpt: Option<String>,
    interpreter_process: Option<InterpreterRunawayProcessEvidence>,
    native_executable_provenance: Option<NativeExecutableProvenance>,
    perl_process: Option<PerlRunawayProcessEvidence>,
    hypothesis: RunawayHypothesis,
    raw_artifacts: BTreeMap<String, String>,
    package_metadata: Option<RunawayPackageMetadata>,
}

#[derive(Debug, Clone)]
struct RunawayInvestigationOutcome {
    finding_fingerprint: String,
    created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct StuckProcessInvestigationSummary {
    sampled_pid: i32,
    sampled_pid_count: usize,
    sampled_pids: Vec<i32>,
    command_line: Option<String>,
    executable: Option<String>,
    process_state: Option<String>,
    runtime_seconds: u64,
    wchan: Option<String>,
    cwd: Option<String>,
    root: Option<String>,
    fd_targets: Vec<String>,
    io_excerpt: Option<String>,
    status_excerpt: Option<String>,
    sched_excerpt: Option<String>,
    stack_excerpt: Option<String>,
    hypothesis: RunawayHypothesis,
    storage_wait: Option<StorageWaitEvidence>,
    likely_external_root_cause: bool,
    raw_artifacts: BTreeMap<String, String>,
    package_metadata: Option<RunawayPackageMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StorageWaitEvidence {
    family: String,
    owner_hint: String,
    signals: Vec<String>,
    recommended_next_steps: Vec<String>,
}

#[derive(Debug, Clone)]
struct StraceCapture {
    raw_log: String,
    stderr: Option<String>,
    log_path: PathBuf,
}

fn maybe_record_runaway_investigation(
    config: &FixerConfig,
    store: &Store,
    investigations_dir: &Path,
    target: &PopularBinaryProfile,
    profile: &PerfProfileCapture,
    hot_path: &PerfHotPath,
    source_profile_fingerprint: &str,
    include_richer_evidence: bool,
    gdb_available: bool,
) -> Result<Option<RunawayInvestigationOutcome>> {
    let state_key = runaway_investigation_state_key(source_profile_fingerprint);
    if let Some(checkpoint) = store.get_local_state::<RunawayInvestigationCheckpoint>(&state_key)? {
        if investigation_cooldown_active(
            &checkpoint.captured_at,
            config.service.hotspot_investigation_cooldown_seconds,
        ) {
            return Ok(Some(RunawayInvestigationOutcome {
                finding_fingerprint: checkpoint.finding_fingerprint,
                created: false,
            }));
        }
    }

    let Some(sampled_pid) = sampled_pid_for_hot_path(profile, hot_path, &target.path) else {
        return Ok(None);
    };
    let capture_timestamp = now_rfc3339();
    let capture_dir = investigations_dir.join(format!(
        "{}-{}-{}",
        capture_timestamp.replace(':', "-"),
        safe_perf_name(&target.name),
        abbreviated_hash(source_profile_fingerprint)
    ));
    fs::create_dir_all(&capture_dir)?;

    let proc_snapshot = collect_proc_snapshot(sampled_pid, &capture_dir)?;
    let strace_capture = capture_strace_sample(
        sampled_pid,
        config.service.hotspot_investigation_strace_seconds,
        &capture_dir.join("strace.log"),
    )?;
    let (backtrace_capture, backtrace_capture_status) =
        capture_gdb_backtrace_sample(sampled_pid, &capture_dir, gdb_available, config)?;
    let top_hot_symbols = investigation_hot_symbol_summaries(profile);
    let strace_lines = strace_capture
        .as_ref()
        .map(|capture| normalized_strace_lines(&capture.raw_log))
        .unwrap_or_default();
    let syscall_names = parse_strace_syscall_names(&strace_lines);
    let top_syscalls = summarize_top_syscalls(&syscall_names);
    let dominant_sequence = dominant_syscall_sequence(&syscall_names);
    let timing = syscall_timing(&strace_lines);
    let hypothesis = classify_runaway_loop(
        &strace_lines,
        &timing,
        &top_syscalls,
        &top_hot_symbols,
        backtrace_capture.as_ref(),
    );
    let package_name = target.package_name.clone();
    let package_metadata = package_name
        .as_deref()
        .and_then(|name| package_metadata_for_pid(name, sampled_pid));
    let implicated_package_names = profile
        .hot_paths
        .iter()
        .filter_map(|path| path.package_name.clone())
        .filter(|name| Some(name.as_str()) != target.package_name.as_deref())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    let investigation = build_runaway_investigation_summary(
        sampled_pid,
        profile,
        &top_hot_symbols,
        &top_syscalls,
        &dominant_sequence,
        &hypothesis,
        &proc_snapshot,
        strace_capture.as_ref(),
        backtrace_capture.as_ref(),
        backtrace_capture_status,
        package_metadata,
        include_richer_evidence,
        config,
    );
    let fingerprint = runaway_investigation_fingerprint(
        target,
        &investigation.top_syscalls,
        &investigation.dominant_sequence,
        &investigation.hypothesis,
        &investigation.common_frame_clusters,
    );
    let summary = runaway_investigation_summary_line(target, hot_path, &investigation);
    let artifact = ObservedArtifact {
        kind: "binary".to_string(),
        name: target.name.clone(),
        path: Some(target.path.clone()),
        package_name,
        repo_root: None,
        ecosystem: None,
        metadata: json!({
            "source": "runaway-process-investigation",
            "profile_target_name": target.name,
            "profile_target_path": target.path,
            "profile_target_package_name": target.package_name,
            "sampled_pids": profile.sampled_pids,
        }),
    };
    let mut details = json!({
        "subsystem": RUNAWAY_INVESTIGATION_SUBSYSTEM,
        "source_profile_fingerprint": source_profile_fingerprint,
        "source_hotspot_kind": "perf-profile",
        "profile_duration_seconds": config.service.perf_duration_seconds,
        "strace_duration_seconds": config.service.hotspot_investigation_strace_seconds,
        "profile_target": {
            "name": target.name,
            "path": target.path,
            "package_name": target.package_name,
            "process_count": target.process_count,
            "total_cpu_percent": target.total_cpu_percent,
            "max_cpu_percent": target.max_cpu_percent,
        },
        "sampled_pids": profile.sampled_pids,
        "sampled_pid_count": profile.sampled_pids.len(),
        "sampled_pid": sampled_pid,
        "hot_path_symbol": hot_path.symbol,
        "hot_path_dso": hot_path.dso,
        "hot_path_percent": hot_path.percent,
        "implicated_package_names": implicated_package_names,
        "top_hot_symbols": investigation.top_hot_symbols,
        "top_syscalls": investigation.top_syscalls,
        "dominant_sequence": investigation.dominant_sequence,
        "strace_line_count": investigation.strace_line_count,
        "process_state": investigation.process_state,
        "wchan": investigation.wchan,
        "loop_classification": investigation.hypothesis.classification,
        "loop_confidence": investigation.hypothesis.confidence,
        "loop_explanation": investigation.hypothesis.explanation,
        "package_metadata": investigation.package_metadata,
        "richer_evidence_included": include_richer_evidence,
        "command_line": investigation.command_line,
        "executable": investigation.executable,
        "strace_excerpt": investigation.strace_excerpt,
        "status_excerpt": investigation.status_excerpt,
        "sched_excerpt": investigation.sched_excerpt,
        "stack_excerpt": investigation.stack_excerpt,
        "backtrace_capture_status": investigation.backtrace_capture.status,
        "backtrace_capture_error": investigation.backtrace_capture.error,
        "thread_summaries": investigation.thread_summaries,
        "representative_backtraces": investigation.representative_backtraces,
        "common_frame_clusters": investigation.common_frame_clusters,
        "lock_contention_signals": investigation.lock_contention_signals,
        "thread_backtrace_summary": investigation.thread_backtrace_summary,
        "raw_backtrace_excerpt": investigation.raw_backtrace_excerpt,
        "perl_process": investigation.perl_process,
        "maps_excerpt": backtrace_capture.and_then(|capture| capture.maps_excerpt.clone()),
        "raw_artifacts": investigation.raw_artifacts,
    });
    if include_richer_evidence && !hot_path.callchain.is_empty() {
        details["hot_path_callchain"] = json!(hot_path.callchain);
    }
    details["poll_timing"] = json!(timing.poll);
    details["socket_retry_timing"] = json!(timing.socket_retry);
    details["interpreter_process"] = json!(investigation.interpreter_process);
    details["native_executable_provenance"] = json!(investigation.native_executable_provenance);
    if let Some(version) = investigation.package_metadata.as_ref().and_then(|m| m.installed_version.as_ref()) {
        details["installed_package_version"] = json!(version);
    }
    add_env_context(&mut details);
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title: format!("Runaway CPU investigation for {}", target.name),
        severity: "high".to_string(),
        fingerprint: fingerprint.clone(),
        summary,
        details,
        artifact: Some(artifact),
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    store.set_local_state(
        &state_key,
        &RunawayInvestigationCheckpoint {
            captured_at: capture_timestamp,
            finding_fingerprint: fingerprint.clone(),
        },
    )?;
    Ok(Some(RunawayInvestigationOutcome {
        finding_fingerprint: fingerprint,
        created: true,
    }))
}

fn maybe_record_stuck_process_investigation(
    config: &FixerConfig,
    store: &Store,
    investigations_dir: &Path,
    group: &StuckProcessGroup,
    source_process_fingerprint: &str,
    include_richer_evidence: bool,
) -> Result<Option<RunawayInvestigationOutcome>> {
    let state_key = stuck_process_investigation_state_key(source_process_fingerprint);
    if let Some(checkpoint) = store.get_local_state::<RunawayInvestigationCheckpoint>(&state_key)? {
        if investigation_cooldown_active(
            &checkpoint.captured_at,
            config.service.stuck_process_investigation_cooldown_seconds,
        ) {
            return Ok(Some(RunawayInvestigationOutcome {
                finding_fingerprint: checkpoint.finding_fingerprint,
                created: false,
            }));
        }
    }

    let capture_timestamp = now_rfc3339();
    let capture_dir = investigations_dir.join(format!(
        "{}-{}-{}",
        capture_timestamp.replace(':', "-"),
        safe_perf_name(&group.name),
        abbreviated_hash(source_process_fingerprint)
    ));
    fs::create_dir_all(&capture_dir)?;

    let proc_snapshot = collect_proc_snapshot(group.sample_pid, &capture_dir)?;
    if !process_snapshot_is_still_uninterruptible(&proc_snapshot) {
        let _ = fs::remove_dir_all(&capture_dir);
        return Ok(None);
    }
    let hypothesis = classify_stuck_process(
        proc_snapshot.stack_excerpt.as_deref(),
        proc_snapshot.wchan.as_deref(),
        &proc_snapshot.fd_targets,
    );
    let package_metadata = group
        .package_name
        .as_deref()
        .and_then(|name| package_metadata_for_pid(name, group.sample_pid));
    let investigation = build_stuck_process_investigation_summary(
        group,
        &proc_snapshot,
        &hypothesis,
        package_metadata,
        include_richer_evidence,
    );
    let fingerprint = stuck_process_investigation_fingerprint(group, &investigation);
    let summary = stuck_process_investigation_summary_line(group, &investigation);
    let artifact = ObservedArtifact {
        kind: "binary".to_string(),
        name: group.name.clone(),
        path: group.executable.clone(),
        package_name: group.package_name.clone(),
        repo_root: None,
        ecosystem: None,
        metadata: json!({
            "source": "stuck-process-investigation",
            "profile_target_name": group.name,
            "sampled_pids": group.pids.clone(),
        }),
    };
    let mut details = json!({
        "subsystem": STUCK_PROCESS_INVESTIGATION_SUBSYSTEM,
        "source_process_fingerprint": source_process_fingerprint,
        "blocked_process_kind": "uninterruptible-sleep",
        "profile_target": {
            "name": group.name,
            "path": group.executable.as_ref().map(|path| path.display().to_string()),
            "package_name": group.package_name.clone(),
            "process_count": group.pids.len(),
        },
        "sampled_pids": investigation.sampled_pids,
        "sampled_pid_count": investigation.sampled_pid_count,
        "sampled_pid": group.sample_pid,
        "runtime_seconds": investigation.runtime_seconds,
        "process_state": investigation.process_state,
        "wchan": investigation.wchan,
        "cwd": investigation.cwd,
        "root": investigation.root,
        "fd_targets": investigation.fd_targets,
        "io_excerpt": investigation.io_excerpt,
        "stack_excerpt": investigation.stack_excerpt,
        "status_excerpt": investigation.status_excerpt,
        "sched_excerpt": investigation.sched_excerpt,
        "loop_classification": investigation.hypothesis.classification,
        "loop_confidence": investigation.hypothesis.confidence,
        "loop_explanation": investigation.hypothesis.explanation,
        "storage_wait": investigation.storage_wait,
        "likely_external_root_cause": investigation.likely_external_root_cause,
        "package_metadata": investigation.package_metadata,
        "richer_evidence_included": include_richer_evidence,
        "command_line": investigation.command_line,
        "executable": investigation.executable,
        "raw_artifacts": investigation.raw_artifacts,
    });
    if let Some(version) = investigation.package_metadata.as_ref().and_then(|m| m.installed_version.as_ref()) {
        details["installed_package_version"] = json!(version);
    }
    add_env_context(&mut details);
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title: format!("Stuck D-state investigation for {}", group.name),
        severity: "high".to_string(),
        fingerprint: fingerprint.clone(),
        summary,
        details,
        artifact: Some(artifact),
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    store.set_local_state(
        &state_key,
        &RunawayInvestigationCheckpoint {
            captured_at: capture_timestamp,
            finding_fingerprint: fingerprint.clone(),
        },
    )?;
    Ok(Some(RunawayInvestigationOutcome {
        finding_fingerprint: fingerprint,
        created: true,
    }))
}

fn richer_evidence_enabled(config: &FixerConfig, store: &Store) -> bool {
    if !config.privacy.require_secondary_opt_in_for_richer_evidence {
        return true;
    }
    store
        .load_participation_state()
        .ok()
        .flatten()
        .map(|state| state.richer_evidence_allowed || state.mode.can_submit())
        .unwrap_or(
            config.participation.richer_evidence_allowed || config.participation.mode.can_submit(),
        )
}

fn runaway_investigation_state_key(source_hotspot_fingerprint: &str) -> String {
    format!("runaway-investigation:{source_hotspot_fingerprint}")
}

fn stuck_process_investigation_state_key(source_process_fingerprint: &str) -> String {
    format!("stuck-process-investigation:{source_process_fingerprint}")
}

fn desktop_graphics_stall_profile_state_key(event: &DesktopGraphicsSessionFailureEvent) -> String {
    format!(
        "desktop-graphics-stall:{}",
        hash_text(format!(
            "{}:{}:{}:{}",
            event.current_desktop,
            event.session_type,
            event.compositor.as_deref().unwrap_or("-"),
            event.package_name.as_deref().unwrap_or("-"),
        ))
    )
}

fn investigation_cooldown_active(captured_at: &str, cooldown_seconds: u64) -> bool {
    let Ok(parsed) = DateTime::parse_from_rfc3339(captured_at) else {
        return false;
    };
    Utc::now() - parsed.with_timezone(&Utc) < ChronoDuration::seconds(cooldown_seconds as i64)
}

fn abbreviated_hash(fingerprint: &str) -> &str {
    fingerprint.get(..12).unwrap_or(fingerprint)
}

fn sampled_pid_for_hot_path(
    profile: &PerfProfileCapture,
    hot_path: &PerfHotPath,
    target_path: &Path,
) -> Option<i32> {
    // The report groups by comm, not PID. A comm can belong to a worker
    // thread or an inherited child rather than any of the process leaders.
    if hot_path.comm.contains(',') || hot_path.dso.contains(',') {
        return None; // perf interprets a comma as multiple filter values.
    }
    let output = Command::new("perf")
        .env("LC_ALL", "C")
        .args(["script", "-G", "-i"])
        .arg(&profile.data_path)
        .args(["-F", "pid,period,ip,sym", "--comms", &hot_path.comm, "--dsos", &hot_path.dso])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let pid = hot_path_owner(&String::from_utf8_lossy(&output.stdout), &hot_path.symbol)?;
    if !profile.sampled_pids.contains(&pid) {
        return None;
    }
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    (maybe_canonicalize(&exe) == maybe_canonicalize(target_path)).then_some(pid)
}

fn hot_path_owner(samples: &str, symbol: &str) -> Option<i32> {
    let mut owners = BTreeSet::new();
    let mut periods = BTreeMap::<i32, u128>::new();
    for line in samples.lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(period), Some(_ip)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(pid), Ok(period)) = (pid.parse::<i32>(), period.parse::<u64>()) else {
            continue;
        };
        owners.insert(pid);
        if fields.eq(symbol.split_whitespace()) {
            *periods.entry(pid).or_default() += u128::from(period);
        }
    }
    if owners.len() == 1 {
        // Even when perf report resolved an offset that perf script did not,
        // every sample for this comm and DSO belongs to the same process.
        return owners.first().copied();
    }
    periods.into_iter().max_by_key(|&(_, period)| period).map(|(pid, _)| pid)
}

fn process_comm(pid: i32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn maybe_capture_desktop_graphics_stall_profile(
    config: &FixerConfig,
    store: &Store,
    event: &DesktopGraphicsSessionFailureEvent,
    include_richer_evidence: bool,
) -> Result<Option<Value>> {
    if !event.session_type.eq_ignore_ascii_case("wayland") || !event.has_compositor_stall_marker() {
        return Ok(None);
    }

    let state_key = desktop_graphics_stall_profile_state_key(event);
    let existing = store.get_local_state::<DesktopGraphicsStallProfileCheckpoint>(&state_key)?;
    if let Some(checkpoint) = existing.as_ref().filter(|checkpoint| {
        investigation_cooldown_active(
            &checkpoint.captured_at,
            config.service.hotspot_investigation_cooldown_seconds,
        )
    }) {
        return Ok(Some(checkpoint.profile.clone()));
    }

    let target_names = event.profile_target_names();
    if target_names.is_empty() {
        return Ok(existing.map(|checkpoint| checkpoint.profile));
    }
    let sampled_pids = running_pids_for_process_names(&target_names);
    if sampled_pids.is_empty() {
        return Ok(existing.map(|checkpoint| checkpoint.profile));
    }

    let investigations_dir = config.service.state_dir.join("investigations");
    let perf_dir = config.service.state_dir.join("perf");
    fs::create_dir_all(&investigations_dir)?;
    fs::create_dir_all(&perf_dir)?;
    prune_runaway_investigation_artifacts(
        &investigations_dir,
        config.service.hotspot_investigation_retention_days,
    )?;

    let capture_timestamp = now_rfc3339();
    let sampled_pid = sampled_pids[0];
    let capture_dir = investigations_dir.join(format!(
        "{}-{}-{}",
        capture_timestamp.replace(':', "-"),
        safe_perf_name(event.compositor.as_deref().unwrap_or("wayland-compositor")),
        abbreviated_hash(&state_key)
    ));
    fs::create_dir_all(&capture_dir)?;

    let proc_snapshot = collect_proc_snapshot(sampled_pid, &capture_dir)?;
    let cpu_percents = current_process_cpu_percents();
    let executable = proc_snapshot
        .executable
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/proc/{sampled_pid}/exe")));
    let target = PopularBinaryProfile {
        name: event
            .compositor
            .clone()
            .unwrap_or_else(|| "wayland-compositor".to_string()),
        path: executable.clone(),
        package_name: event.package_name.clone(),
        process_count: sampled_pids.len() as i64,
        total_cpu_percent: sampled_pids
            .iter()
            .map(|pid| cpu_percents.get(pid).copied().unwrap_or_default())
            .sum(),
        max_cpu_percent: sampled_pids
            .iter()
            .map(|pid| cpu_percents.get(pid).copied().unwrap_or_default())
            .fold(0.0, f64::max),
    };
    let perf_profile = if store.capability_available("perf")? {
        profile_popular_binary(config, &perf_dir, &target, &sampled_pids)?
    } else {
        None
    };
    let fallback_profile = PerfProfileCapture {
        data_path: PathBuf::new(),
        sampled_pids: sampled_pids.clone(),
        hot_paths: Vec::new(),
    };
    let profile = perf_profile.as_ref().unwrap_or(&fallback_profile);
    let strace_capture = if store.capability_available("strace")? {
        capture_strace_sample(
            sampled_pid,
            config.service.hotspot_investigation_strace_seconds,
            &capture_dir.join("strace.log"),
        )?
    } else {
        None
    };
    let (backtrace_capture, backtrace_capture_status) = capture_gdb_backtrace_sample(
        sampled_pid,
        &capture_dir,
        store.capability_available("gdb")?,
        config,
    )?;
    let top_hot_symbols = perf_profile
        .as_ref()
        .map(investigation_hot_symbol_summaries)
        .unwrap_or_default();
    let strace_lines = strace_capture
        .as_ref()
        .map(|capture| normalized_strace_lines(&capture.raw_log))
        .unwrap_or_default();
    let syscall_names = parse_strace_syscall_names(&strace_lines);
    let top_syscalls = summarize_top_syscalls(&syscall_names);
    let dominant_sequence = dominant_syscall_sequence(&syscall_names);
    let timing = syscall_timing(&strace_lines);
    let hypothesis = classify_runaway_loop(
        &strace_lines,
        &timing,
        &top_syscalls,
        &top_hot_symbols,
        backtrace_capture.as_ref(),
    );
    let summary = build_runaway_investigation_summary(
        sampled_pid,
        profile,
        &top_hot_symbols,
        &top_syscalls,
        &dominant_sequence,
        &hypothesis,
        &proc_snapshot,
        strace_capture.as_ref(),
        backtrace_capture.as_ref(),
        backtrace_capture_status,
        event
            .package_name
            .as_deref()
            .and_then(|name| package_metadata_for_pid(name, sampled_pid)),
        include_richer_evidence,
        config,
    );
    let root_cause = (hypothesis.classification != "unknown-userspace-loop")
        .then(|| hypothesis.classification.clone());
    let hot_path_percent = perf_profile
        .as_ref()
        .and_then(|profile| profile.hot_paths.first())
        .map(|path| path.percent);
    let hot_symbol = perf_profile
        .as_ref()
        .and_then(|profile| profile.hot_paths.first())
        .map(|path| summarize_hot_symbol(&path.symbol));
    let summary_line = match (
        root_cause.as_deref(),
        hot_symbol.as_deref(),
        hot_path_percent,
    ) {
        (Some(root_cause), Some(symbol), Some(percent)) => format!(
            "Fixer attached a bounded live profile to {} after compositor-stall markers and saw {} ({percent:.2}% of sampled CPU) while classifying the live behavior as `{root_cause}`.",
            target.name, symbol
        ),
        (Some(root_cause), _, _) => format!(
            "Fixer attached a bounded live profile to {} after compositor-stall markers and classified the live behavior as `{root_cause}`.",
            target.name
        ),
        _ => format!(
            "Fixer attached a bounded live profile to {} after compositor-stall markers and captured syscall/backtrace evidence for the next KWin or Mesa investigation step.",
            target.name
        ),
    };

    let mut profile_json = json!({
        "live_profile_kind": "wayland-compositor-stall",
        "live_profile_summary": summary_line,
        "live_profile_captured_at": capture_timestamp,
        "profile_duration_seconds": perf_profile
            .as_ref()
            .map(|_| config.service.perf_duration_seconds)
            .unwrap_or(0),
        "strace_duration_seconds": config.service.hotspot_investigation_strace_seconds,
        "sampled_pids": profile.sampled_pids,
        "sampled_pid_count": summary.sampled_pid_count,
        "sampled_pid": sampled_pid,
        "process_state": summary.process_state,
        "wchan": summary.wchan,
        "top_hot_symbols": summary.top_hot_symbols,
        "top_syscalls": summary.top_syscalls,
        "dominant_sequence": summary.dominant_sequence,
        "strace_line_count": summary.strace_line_count,
        "poll_timing": timing.poll,
        "socket_retry_timing": timing.socket_retry,
        "command_line": summary.command_line,
        "executable": summary.executable,
        "backtrace_capture": summary.backtrace_capture,
        "thread_backtrace_summary": summary.thread_backtrace_summary,
        "representative_backtraces": summary.representative_backtraces,
        "common_frame_clusters": summary.common_frame_clusters,
        "lock_contention_signals": summary.lock_contention_signals,
        "raw_backtrace_excerpt": summary.raw_backtrace_excerpt,
        "raw_artifacts": summary.raw_artifacts,
        "profile_capture_target": {
            "name": target.name,
            "path": executable,
            "package_name": target.package_name,
            "process_count": target.process_count,
            "total_cpu_percent": target.total_cpu_percent,
            "max_cpu_percent": target.max_cpu_percent,
        },
    });
    if let Some(root_cause) = root_cause {
        profile_json["suspected_root_cause"] = json!(root_cause);
        profile_json["suspected_root_cause_explanation"] = json!(hypothesis.explanation);
    }
    if let Some(perf_profile) = perf_profile {
        profile_json["perf_data"] = json!(perf_profile.data_path);
    }

    store.set_local_state(
        &state_key,
        &DesktopGraphicsStallProfileCheckpoint {
            captured_at: capture_timestamp,
            profile: profile_json.clone(),
        },
    )?;
    Ok(Some(profile_json))
}

#[derive(Debug, Clone)]
struct ProcSnapshot {
    command_line: Option<String>,
    command_argv: Vec<String>,
    executable: Option<String>,
    process_state: Option<String>,
    wchan: Option<String>,
    cwd: Option<String>,
    root: Option<String>,
    fd_targets: Vec<String>,
    io_excerpt: Option<String>,
    status_excerpt: Option<String>,
    sched_excerpt: Option<String>,
    stack_excerpt: Option<String>,
    raw_artifacts: BTreeMap<String, String>,
}

fn collect_proc_snapshot(pid: i32, capture_dir: &Path) -> Result<ProcSnapshot> {
    let mut raw_artifacts = BTreeMap::new();
    let command_argv = read_proc_cmdline_argv(pid);
    let command_line = (!command_argv.is_empty()).then(|| command_argv.join(" "));
    if let Some(value) = &command_line {
        let path = capture_dir.join("cmdline.txt");
        fs::write(&path, value)?;
        raw_artifacts.insert("cmdline".to_string(), path.display().to_string());
    }

    let executable = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.display().to_string());
    if let Some(value) = &executable {
        let path = capture_dir.join("exe.txt");
        fs::write(&path, value)?;
        raw_artifacts.insert("exe".to_string(), path.display().to_string());
    }

    let cwd = fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|path| path.display().to_string());
    if let Some(value) = &cwd {
        let path = capture_dir.join("cwd.txt");
        fs::write(&path, value)?;
        raw_artifacts.insert("cwd".to_string(), path.display().to_string());
    }

    let root = fs::read_link(format!("/proc/{pid}/root"))
        .ok()
        .map(|path| path.display().to_string());
    if let Some(value) = &root {
        let path = capture_dir.join("root.txt");
        fs::write(&path, value)?;
        raw_artifacts.insert("root".to_string(), path.display().to_string());
    }

    let status_raw = fs::read_to_string(format!("/proc/{pid}/status")).ok();
    if let Some(raw) = &status_raw {
        let path = capture_dir.join("status.txt");
        fs::write(&path, raw)?;
        raw_artifacts.insert("status".to_string(), path.display().to_string());
    }

    let sched_raw = fs::read_to_string(format!("/proc/{pid}/sched")).ok();
    if let Some(raw) = &sched_raw {
        let path = capture_dir.join("sched.txt");
        fs::write(&path, raw)?;
        raw_artifacts.insert("sched".to_string(), path.display().to_string());
    }

    let io_raw = fs::read_to_string(format!("/proc/{pid}/io")).ok();
    if let Some(raw) = &io_raw {
        let path = capture_dir.join("io.txt");
        fs::write(&path, raw)?;
        raw_artifacts.insert("io".to_string(), path.display().to_string());
    }

    let stack_raw = fs::read_to_string(format!("/proc/{pid}/stack")).ok();
    if let Some(raw) = &stack_raw {
        let path = capture_dir.join("stack.txt");
        fs::write(&path, raw)?;
        raw_artifacts.insert("stack".to_string(), path.display().to_string());
    }

    let wchan = fs::read_to_string(format!("/proc/{pid}/wchan"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if let Some(value) = &wchan {
        let path = capture_dir.join("wchan.txt");
        fs::write(&path, value)?;
        raw_artifacts.insert("wchan".to_string(), path.display().to_string());
    }

    let fd_targets = collect_fd_targets(pid, STUCK_PROCESS_FD_TARGET_LIMIT);
    if !fd_targets.is_empty() {
        let path = capture_dir.join("fd-targets.txt");
        fs::write(&path, fd_targets.join("\n"))?;
        raw_artifacts.insert("fd_targets".to_string(), path.display().to_string());
    }

    Ok(ProcSnapshot {
        command_line,
        command_argv,
        executable,
        process_state: status_raw
            .as_deref()
            .and_then(process_state_from_status)
            .map(ToString::to_string),
        wchan,
        cwd,
        root,
        fd_targets,
        io_excerpt: io_raw
            .as_deref()
            .map(|raw| excerpt_lines(raw, RUNAWAY_STRACE_EXCERPT_LIMIT)),
        status_excerpt: status_raw
            .as_deref()
            .map(|raw| excerpt_lines(raw, RUNAWAY_STRACE_EXCERPT_LIMIT)),
        sched_excerpt: sched_raw
            .as_deref()
            .map(|raw| excerpt_lines(raw, RUNAWAY_STRACE_EXCERPT_LIMIT)),
        stack_excerpt: stack_raw
            .as_deref()
            .map(|raw| excerpt_lines(raw, RUNAWAY_STRACE_EXCERPT_LIMIT)),
        raw_artifacts,
    })
}

fn collect_fd_targets(pid: i32, limit: usize) -> Vec<String> {
    let mut targets = BTreeSet::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let target = target.display().to_string();
        if target.starts_with("anon_inode:")
            || target.starts_with("socket:[")
            || target.starts_with("pipe:[")
        {
            continue;
        }
        targets.insert(target);
        if targets.len() >= limit {
            break;
        }
    }
    targets.into_iter().collect()
}

fn read_proc_cmdline_argv(pid: i32) -> Vec<String> {
    let Some(raw) = fs::read(format!("/proc/{pid}/cmdline")).ok() else {
        return Vec::new();
    };
    raw.split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_string())
        .collect()
}

fn capture_strace_sample(
    pid: i32,
    duration_seconds: u64,
    output_path: &Path,
) -> Result<Option<StraceCapture>> {
    let mut child = match Command::new("strace")
        .env("LC_ALL", "C")
        .args([
            "-ttT",
            "-f",
            "-s",
            "160",
            "-o",
            output_path.to_string_lossy().as_ref(),
            "-p",
            &pid.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return Ok(None),
    };

    thread::sleep(StdDuration::from_secs(duration_seconds.max(1)));
    let _ = child.kill();
    let output = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let raw_log = fs::read_to_string(output_path).unwrap_or_default();
    if raw_log.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(StraceCapture {
        raw_log,
        stderr: (!stderr.is_empty()).then_some(stderr),
        log_path: output_path.to_path_buf(),
    }))
}

fn capture_gdb_backtrace_sample(
    pid: i32,
    capture_dir: &Path,
    gdb_available: bool,
    config: &FixerConfig,
) -> Result<(Option<GdbBacktraceCapture>, RunawayBacktraceCaptureStatus)> {
    if !gdb_available || !config.service.hotspot_investigation_backtrace_enabled {
        return Ok((
            None,
            RunawayBacktraceCaptureStatus {
                status: if config.service.hotspot_investigation_backtrace_enabled {
                    "unavailable".to_string()
                } else {
                    "disabled".to_string()
                },
                error: None,
            },
        ));
    }

    let bt_path = capture_dir.join("gdb-bt.txt");
    let bt_full_path = capture_dir.join("gdb-bt-full.txt");
    let maps_path = capture_dir.join("maps.txt");
    let maps_raw = fs::read_to_string(format!("/proc/{pid}/maps"))
        .ok()
        .filter(|value| !value.trim().is_empty());
    let maps_excerpt = maps_raw.as_ref().map(|value| {
        let excerpt = excerpt_lines(value, RUNAWAY_STRACE_EXCERPT_LIMIT * 2);
        let _ = fs::write(&maps_path, value);
        excerpt
    });
    let commands = gdb_commands_for_hotspot(config);
    let child = match Command::new("gdb")
        .env("LC_ALL", "C")
        .args(["--batch", "-q", "-p", &pid.to_string()])
        .args(
            commands
                .iter()
                .flat_map(|command| ["-ex", command.as_str()]),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            return Ok((
                None,
                RunawayBacktraceCaptureStatus {
                    status: "failed".to_string(),
                    error: Some(sanitize_runtime_detail(&error.to_string())),
                },
            ));
        }
    };
    let output = wait_for_child_output_with_timeout(
        child,
        config
            .service
            .hotspot_investigation_backtrace_timeout_seconds,
    )?;
    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Ok((
            None,
            RunawayBacktraceCaptureStatus {
                status: "failed".to_string(),
                error: (!stderr.is_empty()).then(|| sanitize_runtime_detail(&stderr)),
            },
        ));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if stdout.trim().is_empty() {
        return Ok((
            None,
            RunawayBacktraceCaptureStatus {
                status: "failed".to_string(),
                error: (!stderr.is_empty()).then(|| sanitize_runtime_detail(&stderr)),
            },
        ));
    }

    let raw_bt = symbolize_gdb_backtrace_addresses(
        &extract_marked_gdb_section(&stdout, "FIXER_BT"),
        maps_raw.as_deref(),
    );
    if raw_bt.trim().is_empty() {
        return Ok((
            None,
            RunawayBacktraceCaptureStatus {
                status: "failed".to_string(),
                error: Some("gdb returned no thread backtrace section".to_string()),
            },
        ));
    }
    fs::write(&bt_path, &raw_bt)?;
    if config.service.hotspot_investigation_backtrace_full_enabled {
        let full_backtrace = symbolize_gdb_backtrace_addresses(
            &extract_marked_gdb_section(&stdout, "FIXER_BTFULL"),
            maps_raw.as_deref(),
        );
        if !full_backtrace.trim().is_empty() {
            fs::write(&bt_full_path, &full_backtrace)?;
        }
    }
    let parsed_threads = parse_gdb_thread_backtraces(
        &raw_bt,
        config.service.hotspot_investigation_backtrace_thread_limit,
    );
    let thread_summaries = parsed_threads
        .iter()
        .map(|thread| RunawayThreadSummary {
            thread_label: thread.label.clone(),
            lwp: thread.lwp,
            top_frame: thread.frames.first().cloned(),
            frame_count: thread.frames.len(),
        })
        .collect::<Vec<_>>();
    let representative_backtraces = summarize_representative_backtraces(&parsed_threads);
    let common_frame_clusters = summarize_common_frame_clusters(&parsed_threads);
    let mut lock_contention_signals = summarize_lock_contention_signals(&parsed_threads);
    if !stderr.is_empty() {
        lock_contention_signals.push(format!("gdb-stderr: {}", sanitize_runtime_detail(&stderr)));
    }

    Ok((
        Some(GdbBacktraceCapture {
            raw_bt,
            maps_excerpt,
            thread_summaries,
            representative_backtraces,
            common_frame_clusters,
            lock_contention_signals,
            log_path: bt_path,
            full_log_path: bt_full_path.exists().then_some(bt_full_path),
            maps_path: maps_path.exists().then_some(maps_path),
        }),
        RunawayBacktraceCaptureStatus {
            status: "captured".to_string(),
            error: None,
        },
    ))
}

fn gdb_commands_for_hotspot(config: &FixerConfig) -> Vec<String> {
    let mut commands = vec![
        "set pagination off".to_string(),
        "set height 0".to_string(),
        "set width 0".to_string(),
        "set confirm off".to_string(),
        "set print thread-events off".to_string(),
        "set print frame-arguments none".to_string(),
        "echo __FIXER_BT_BEGIN__\\n".to_string(),
        "thread apply all bt".to_string(),
        "echo \\n__FIXER_BT_END__\\n".to_string(),
    ];
    if config.service.hotspot_investigation_backtrace_full_enabled {
        commands.push("echo __FIXER_BTFULL_BEGIN__\\n".to_string());
        commands.push("thread apply all bt full".to_string());
        commands.push("echo \\n__FIXER_BTFULL_END__\\n".to_string());
    }
    commands.push("detach".to_string());
    commands.push("quit".to_string());
    commands
}

fn wait_for_child_output_with_timeout(
    mut child: std::process::Child,
    timeout_seconds: u64,
) -> Result<Output> {
    let deadline = std::time::Instant::now() + StdDuration::from_secs(timeout_seconds.max(1));
    loop {
        if child.try_wait()?.is_some() {
            return Ok(child.wait_with_output()?);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            return Ok(child.wait_with_output()?);
        }
        thread::sleep(StdDuration::from_millis(100));
    }
}

fn extract_marked_gdb_section(stdout: &str, marker: &str) -> String {
    let begin = format!("__{marker}_BEGIN__");
    let end = format!("__{marker}_END__");
    let Some(start) = stdout.find(&begin) else {
        return String::new();
    };
    let rest = &stdout[start + begin.len()..];
    let Some(end_index) = rest.find(&end) else {
        return String::new();
    };
    rest[..end_index].trim().to_string()
}

#[derive(Debug, Clone)]
struct ParsedGdbThreadBacktrace {
    label: String,
    lwp: Option<i32>,
    frames: Vec<String>,
}

fn parse_gdb_thread_backtraces(raw_bt: &str, thread_limit: usize) -> Vec<ParsedGdbThreadBacktrace> {
    let mut threads = Vec::new();
    let mut current_label: Option<String> = None;
    let mut current_lwp: Option<i32> = None;
    let mut current_frames = Vec::new();

    for line in raw_bt.lines().map(str::trim) {
        if line.starts_with("Thread ") {
            if let Some(label) = current_label.take() {
                if !current_frames.is_empty() {
                    threads.push(ParsedGdbThreadBacktrace {
                        label,
                        lwp: current_lwp,
                        frames: std::mem::take(&mut current_frames),
                    });
                }
            }
            current_label = Some(sanitize_runtime_detail(line));
            current_lwp = parse_gdb_thread_lwp(line);
            continue;
        }
        if !line.starts_with('#') {
            continue;
        }
        let frame = normalize_gdb_frame(line);
        if !frame.is_empty() {
            current_frames.push(frame);
        }
    }

    if let Some(label) = current_label.take() {
        if !current_frames.is_empty() {
            threads.push(ParsedGdbThreadBacktrace {
                label,
                lwp: current_lwp,
                frames: current_frames,
            });
        }
    }
    threads.truncate(thread_limit.max(1));
    threads
}

#[derive(Debug, Clone)]
struct ProcMapEntry {
    start: u64,
    end: u64,
    file_offset: u64,
    path: PathBuf,
}

fn symbolize_gdb_backtrace_addresses(raw_bt: &str, maps_raw: Option<&str>) -> String {
    let Some(maps_raw) = maps_raw else {
        return raw_bt.to_string();
    };
    let maps = parse_proc_maps_for_symbolization(maps_raw);
    if maps.is_empty() || !command_exists("addr2line") {
        return raw_bt.to_string();
    }
    let unresolved_frame_re = Regex::new(
        r"^(?P<prefix>\s*#\d+\s+)(?P<address>0x[0-9a-fA-F]+)(?P<suffix>\s+in\s+)\?\?(?P<tail>.*)$",
    )
    .expect("valid gdb unresolved frame regex");
    raw_bt
        .lines()
        .map(|line| {
            let Some(captures) = unresolved_frame_re.captures(line) else {
                return line.to_string();
            };
            let Some(address) = captures
                .name("address")
                .and_then(|value| parse_hex_u64(value.as_str()))
            else {
                return line.to_string();
            };
            let Some((object, offset)) = file_offset_for_mapped_address(&maps, address) else {
                return line.to_string();
            };
            let Some(symbol) = symbol_from_addr2line(object, offset) else {
                return line.to_string();
            };
            format!(
                "{}{}{}{}{}",
                captures
                    .name("prefix")
                    .map(|value| value.as_str())
                    .unwrap_or(""),
                captures
                    .name("address")
                    .map(|value| value.as_str())
                    .unwrap_or(""),
                captures
                    .name("suffix")
                    .map(|value| value.as_str())
                    .unwrap_or(" in "),
                symbol,
                captures
                    .name("tail")
                    .map(|value| value.as_str())
                    .unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_proc_maps_for_symbolization(raw: &str) -> Vec<ProcMapEntry> {
    raw.lines()
        .filter_map(parse_proc_map_entry_for_symbolization)
        .collect()
}

fn proc_map_path(line: &str) -> Option<&Path> {
    let mut rest = line;
    for _ in 0..5 {
        rest = rest.trim_start().split_once(char::is_whitespace)?.1;
    }
    let path = Path::new(rest.trim_start());
    path.is_absolute().then_some(path)
}

fn parse_proc_map_entry_for_symbolization(line: &str) -> Option<ProcMapEntry> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 6 {
        return None;
    }
    let (start_raw, end_raw) = fields[0].split_once('-')?;
    let start = parse_hex_u64(start_raw)?;
    let end = parse_hex_u64(end_raw)?;
    if start >= end || !fields[1].contains('x') {
        return None;
    }
    let file_offset = parse_hex_u64(fields[2])?;
    let path = proc_map_path(line)?.to_owned();
    path.exists().then_some(ProcMapEntry {
        start,
        end,
        file_offset,
        path,
    })
}

fn file_offset_for_mapped_address(maps: &[ProcMapEntry], address: u64) -> Option<(&Path, u64)> {
    maps.iter()
        .find(|entry| address >= entry.start && address < entry.end)
        .map(|entry| {
            (
                entry.path.as_path(),
                entry.file_offset + address.saturating_sub(entry.start),
            )
        })
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    u64::from_str_radix(raw.trim().trim_start_matches("0x"), 16).ok()
}

fn normalize_gdb_frame(frame: &str) -> String {
    let trimmed = frame.trim();
    let without_prefix = trimmed
        .strip_prefix('#')
        .and_then(|rest| rest.split_once(' '))
        .map(|(_, rest)| rest.trim())
        .unwrap_or(trimmed);
    sanitize_runtime_detail(without_prefix)
}

fn parse_gdb_thread_lwp(header: &str) -> Option<i32> {
    let marker = "(LWP ";
    let start = header.find(marker)? + marker.len();
    let end = header[start..].find(')')? + start;
    header[start..end].trim().parse::<i32>().ok()
}

fn summarize_representative_backtraces(
    threads: &[ParsedGdbThreadBacktrace],
) -> Vec<RunawayRepresentativeBacktrace> {
    let mut counts = HashMap::<String, (usize, ParsedGdbThreadBacktrace)>::new();
    for thread in threads {
        let signature = thread_signature(&thread.frames);
        let entry = counts
            .entry(signature)
            .or_insert_with(|| (0, thread.clone()));
        entry.0 += 1;
    }
    let mut items = counts
        .into_iter()
        .map(
            |(_, (thread_count, thread))| RunawayRepresentativeBacktrace {
                label: thread.label,
                lwp: thread.lwp,
                thread_count,
                frames: thread
                    .frames
                    .into_iter()
                    .take(RUNAWAY_BACKTRACE_FRAME_LIMIT)
                    .collect(),
            },
        )
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        right
            .thread_count
            .cmp(&left.thread_count)
            .then_with(|| left.label.cmp(&right.label))
    });
    items.truncate(RUNAWAY_BACKTRACE_CLUSTER_LIMIT);
    items
}

fn summarize_common_frame_clusters(
    threads: &[ParsedGdbThreadBacktrace],
) -> Vec<RunawayFrameCluster> {
    let mut counts = HashMap::<String, (usize, Vec<String>)>::new();
    for thread in threads {
        let frames = thread.frames.iter().take(3).cloned().collect::<Vec<_>>();
        if frames.is_empty() {
            continue;
        }
        let signature = frames.join(" | ");
        let entry = counts.entry(signature.clone()).or_insert((0, frames));
        entry.0 += 1;
    }
    let mut items = counts
        .into_iter()
        .map(|(signature, (thread_count, frames))| RunawayFrameCluster {
            signature,
            thread_count,
            frames,
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        right
            .thread_count
            .cmp(&left.thread_count)
            .then_with(|| left.signature.cmp(&right.signature))
    });
    items.truncate(RUNAWAY_BACKTRACE_CLUSTER_LIMIT);
    items
}

fn summarize_lock_contention_signals(threads: &[ParsedGdbThreadBacktrace]) -> Vec<String> {
    let frames = threads
        .iter()
        .flat_map(|thread| thread.frames.iter())
        .map(|frame| frame.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut signals = Vec::new();
    if frames
        .iter()
        .any(|frame| frame.contains("lock_next_vma") || frame.contains("mmap_lock"))
    {
        signals.push("memory-map-lock-contention".to_string());
    }
    if frames
        .iter()
        .any(|frame| frame.contains("futex") || frame.contains("pthread_mutex"))
    {
        signals.push("futex-lock-contention".to_string());
    }
    if frames.iter().any(|frame| {
        frame.contains("malloc") || frame.contains("jemalloc") || frame.contains("tcache")
    }) {
        signals.push("allocator-contention".to_string());
    }
    if frames
        .iter()
        .any(|frame| frame.contains("epoll") || frame.contains("poll"))
    {
        signals.push("event-loop-wakeups".to_string());
    }
    signals
}

fn thread_signature(frames: &[String]) -> String {
    frames
        .iter()
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join(" | ")
}

fn build_thread_backtrace_summary(capture: &GdbBacktraceCapture) -> String {
    let representative = capture
        .representative_backtraces
        .iter()
        .take(2)
        .map(|thread| {
            let top = thread
                .frames
                .first()
                .cloned()
                .unwrap_or_else(|| "unknown frame".to_string());
            format!("{} thread(s) around {}", thread.thread_count, top)
        })
        .collect::<Vec<_>>();
    if representative.is_empty() {
        return "thread backtraces were captured, but no stable frame clusters were isolated"
            .to_string();
    }
    format!("thread backtraces show {}", representative.join(" and "))
}

fn truncate_public_backtrace(raw_bt: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw_bt.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut sanitized = sanitize_runtime_detail(trimmed);
    if sanitized.len() > max_chars {
        sanitized.truncate(max_chars);
        sanitized.push_str("\n... [truncated]");
    }
    Some(sanitized)
}

fn sanitize_runtime_detail(raw: &str) -> String {
    let path_re = Regex::new(r"/[A-Za-z0-9._/\-]+").expect("path regex");
    path_re.replace_all(raw, "<path>").to_string()
}

fn normalized_strace_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with("strace:"))
        .map(ToString::to_string)
        .collect()
}

fn parse_strace_syscall_names(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| parse_strace_syscall_name(line))
        .collect()
}

fn parse_strace_syscall_name(line: &str) -> Option<String> {
    let mut text = line.trim();
    loop {
        if let Some(rest) = text.strip_prefix("[pid ") {
            text = rest.split_once(']')?.1.trim_start();
            continue;
        }
        if let Some((prefix, rest)) = text.split_once(' ') {
            if prefix
                .chars()
                .all(|ch| ch.is_ascii_digit() || ch == ':' || ch == '.')
            {
                text = rest.trim_start();
                continue;
            }
        }
        break;
    }
    // Count the entry of a split call. Resumptions and signal records can
    // contain parentheses too, but they do not start with a syscall name.
    let (name, _) = text.split_once('(')?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some(name.to_string())
}

fn summarize_top_syscalls(syscalls: &[String]) -> Vec<RunawaySyscallStat> {
    let mut counts = HashMap::<String, usize>::new();
    for syscall in syscalls {
        *counts.entry(syscall.clone()).or_insert(0) += 1;
    }
    let mut items = counts
        .into_iter()
        .map(|(name, count)| RunawaySyscallStat { name, count })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.name.cmp(&right.name))
    });
    items.truncate(RUNAWAY_TOP_SYSCALL_LIMIT);
    items
}

fn dominant_syscall_sequence(syscalls: &[String]) -> Vec<String> {
    if syscalls.len() < RUNAWAY_SEQUENCE_WINDOW {
        return syscalls.to_vec();
    }
    let mut counts = HashMap::<Vec<String>, usize>::new();
    for window in syscalls.windows(RUNAWAY_SEQUENCE_WINDOW) {
        let key = window.to_vec();
        *counts.entry(key).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|left, right| {
            left.1
                .cmp(&right.1)
                .then_with(|| right.0.join(">").cmp(&left.0.join(">")))
        })
        .map(|(sequence, _)| sequence)
        .unwrap_or_default()
}

#[derive(Debug, Default, Serialize)]
struct CallTiming {
    completed_calls: usize,
    longest_wait_us: u64,
    longest_fast_streak: usize,
}

#[derive(Debug, Default)]
struct SyscallTiming {
    poll: CallTiming,
    socket_retry: CallTiming,
}

// strace -ttT records call entry times and elapsed times. Match a resumed
// call to its entry on the same thread before using it in a burst.
fn syscall_timing(lines: &[String]) -> SyscallTiming {
    static CALL_LINE: OnceLock<Regex> = OnceLock::new();
    let call_line = CALL_LINE.get_or_init(|| {
        Regex::new(concat!(
            r"^(?:(?:\[pid\s+(\d+)\]|(\d+))\s+)?",
            r"(\d{2}:\d{2}:\d{2}\.\d+)\s+(<\.\.\. )?",
            r"(poll|ppoll|epoll_wait|epoll_pwait|epoll_pwait2|select|pselect6|",
            r"recvmsg|sendmsg|recvfrom|sendto|connect|socket|getsockopt)",
            r"(?:\(| resumed>).*(?:<unfinished \.\.\.>|\)\s+= (\S+).* <(\d+\.\d+)>)$",
        ))
        .expect("valid timed syscall regex")
    });
    let mut summary = SyscallTiming::default();
    let mut previous_poll = HashMap::new();
    let mut previous_socket = HashMap::new();
    let mut pending = HashMap::new();
    for line in lines {
        let Some(m) = call_line.captures(line) else {
            continue;
        };
        let Ok(time) = chrono::NaiveTime::parse_from_str(&m[3], "%H:%M:%S%.f") else {
            continue;
        };
        let thread = m.get(1).or_else(|| m.get(2)).map(|v| v.as_str());
        let call = m.get(5).unwrap().as_str();
        let Some(elapsed) = m.get(7) else {
            pending.insert(thread, (call, time));
            continue;
        };
        let is_socket = matches!(call, "recvmsg" | "sendmsg" | "recvfrom" | "sendto" |
            "connect" | "socket" | "getsockopt");
        let (timing, previous) = if is_socket {
            (&mut summary.socket_retry, &mut previous_socket)
        } else {
            (&mut summary.poll, &mut previous_poll)
        };
        let entry = pending.remove(&thread);
        // Successful network traffic breaks the run of failed attempts.
        if is_socket && &m[6] != "-1" {
            previous.remove(&thread);
            continue;
        }
        let Ok(seconds) = elapsed.as_str().parse::<f64>() else {
            continue;
        };
        let wait_us = (seconds * 1_000_000.0).round() as u64;
        timing.completed_calls += 1;
        timing.longest_wait_us = timing.longest_wait_us.max(wait_us);
        let time = if m.get(4).is_some() {
            let Some((_, start)) = entry.filter(|(name, _)| *name == call) else {
                previous.remove(&thread);
                continue;
            };
            start
        } else {
            time
        };

        let streak = if wait_us >= 1000 {
            0
        } else {
            previous.get(&thread).map_or(1, |&(last, n)| {
                let gap = time.signed_duration_since(last);
                if gap >= ChronoDuration::zero() && gap < ChronoDuration::milliseconds(1) {
                    n + 1
                } else {
                    1
                }
            })
        };
        previous.insert(thread, (time, streak));
        timing.longest_fast_streak = timing.longest_fast_streak.max(streak);
    }
    summary
}

fn classify_runaway_loop(
    strace_lines: &[String],
    timing: &SyscallTiming,
    top_syscalls: &[RunawaySyscallStat],
    top_hot_symbols: &[String],
    backtrace_capture: Option<&GdbBacktraceCapture>,
) -> RunawayHypothesis {
    let lower_lines = strace_lines.join("\n").to_ascii_lowercase();
    let lower_symbols = top_hot_symbols.join("\n").to_ascii_lowercase();
    let top_names = top_syscalls
        .iter()
        .map(|item| item.name.as_str())
        .collect::<Vec<_>>();
    let lower_signals = backtrace_capture
        .map(|capture| {
            capture
                .lock_contention_signals
                .join("\n")
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let lower_cluster_frames = backtrace_capture
        .map(|capture| {
            capture
                .common_frame_clusters
                .iter()
                .flat_map(|cluster| cluster.frames.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    if lower_signals.contains("memory-map-lock-contention")
        || lower_cluster_frames.contains("lock_next_vma")
        || lower_cluster_frames.contains("mmap_lock")
        || lower_cluster_frames.contains("vma_")
    {
        return RunawayHypothesis {
            classification: "memory-map-lock-contention".to_string(),
            confidence: 0.83,
            explanation:
                "The captured thread backtraces converge on memory-map locking paths, which suggests VMA or mmap-related lock acquisition contention rather than an isolated leaf symbol."
                    .to_string(),
        };
    }
    if lower_signals.contains("futex-lock-contention")
        || lower_cluster_frames.contains("futex")
        || lower_cluster_frames.contains("pthread_mutex")
    {
        return RunawayHypothesis {
            classification: "futex-lock-contention".to_string(),
            confidence: 0.82,
            explanation:
                "Multiple captured threads converge on futex or pthread mutex paths, which suggests user-space lock contention or a lock convoy."
                    .to_string(),
        };
    }
    if lower_signals.contains("allocator-contention")
        || lower_cluster_frames.contains("malloc")
        || lower_cluster_frames.contains("jemalloc")
        || lower_cluster_frames.contains("tcache")
    {
        return RunawayHypothesis {
            classification: "allocator-contention".to_string(),
            confidence: 0.74,
            explanation:
                "The captured thread backtraces repeatedly hit allocator paths, which suggests allocator churn or allocation-side lock contention."
                    .to_string(),
        };
    }
    // A single dispatch can drain several ready descriptors in quick succession.
    // Require a sustained run before assigning a loop diagnosis.
    if timing.poll.longest_fast_streak >= 32 {
        if lower_symbols.contains("dbus") || lower_symbols.contains("sd_bus_") {
            return RunawayHypothesis {
                classification: "dbus-spin".to_string(),
                confidence: 0.78,
                explanation: format!(
                    "One thread made {} closely spaced sub-millisecond poll calls and D-Bus appears among the sampled hot symbols, suggesting a busy D-Bus event loop.",
                    timing.poll.longest_fast_streak
                ),
            };
        }
        return RunawayHypothesis {
            classification: "busy-poll".to_string(),
            confidence: 0.78,
            explanation: format!(
                "One thread made {} closely spaced sub-millisecond poll calls, suggesting a busy event loop.",
                timing.poll.longest_fast_streak
            ),
        };
    }
    if timing.socket_retry.longest_fast_streak >= 32 {
        return RunawayHypothesis {
            classification: "socket-churn".to_string(),
            confidence: 0.72,
            explanation: format!(
                "One thread made {} closely spaced, sub-millisecond socket calls that returned errors, suggesting a retry loop.",
                timing.socket_retry.longest_fast_streak
            ),
        };
    }
    if top_names.iter().any(|name| {
        matches!(
            *name,
            "timerfd_settime" | "timerfd_gettime" | "clock_nanosleep" | "nanosleep"
        )
    }) || lower_symbols.contains("timer")
    {
        return RunawayHypothesis {
            classification: "timer-churn".to_string(),
            confidence: 0.68,
            explanation:
                "Timer-related syscalls or symbols dominate the sample, which suggests a wakeup timer is firing too aggressively."
                    .to_string(),
        };
    }
    if lower_lines.contains("enoent")
        && top_names.iter().any(|name| {
            matches!(
                *name,
                "openat" | "openat2" | "access" | "faccessat2" | "statx" | "newfstatat"
            )
        })
    {
        return RunawayHypothesis {
            classification: "file-not-found-retry".to_string(),
            confidence: 0.84,
            explanation:
                "The trace keeps retrying file lookups that fail with ENOENT, which suggests a missing-file retry loop."
                    .to_string(),
        };
    }
    RunawayHypothesis {
        classification: "unknown-userspace-loop".to_string(),
        confidence: 0.42,
        explanation:
            "The process is demonstrably CPU-hot, but the current syscall and symbol sample does not point to a single dominant loop family yet."
                .to_string(),
    }
}

fn classify_stuck_process(
    stack_excerpt: Option<&str>,
    wchan: Option<&str>,
    fd_targets: &[String],
) -> RunawayHypothesis {
    let stack = stack_excerpt.unwrap_or_default().to_ascii_lowercase();
    let wchan = wchan.unwrap_or_default().to_ascii_lowercase();
    let fd_targets = fd_targets.join("\n").to_ascii_lowercase();

    if stack.contains("fuse") || wchan.contains("fuse") {
        return RunawayHypothesis {
            classification: "fuse-wait".to_string(),
            confidence: 0.91,
            explanation:
                "The kernel stack and wait channel point to FUSE request handling, so the process is likely blocked behind a userspace filesystem response."
                    .to_string(),
        };
    }
    if stack.contains("nfs") || stack.contains("sunrpc") || wchan.contains("nfs") {
        return RunawayHypothesis {
            classification: "nfs-wait".to_string(),
            confidence: 0.88,
            explanation:
                "The kernel stack points to NFS or RPC wait paths, which suggests the process is blocked on remote filesystem I/O."
                    .to_string(),
        };
    }
    if stack.contains("overlay") || wchan.contains("overlay") {
        return RunawayHypothesis {
            classification: "overlayfs-wait".to_string(),
            confidence: 0.77,
            explanation:
                "The kernel stack references overlayfs paths, which suggests the process is blocked on layered filesystem metadata or backing-store I/O."
                    .to_string(),
        };
    }
    if storage_wait_has_bcachefs_signal(&stack, &wchan, &fd_targets) {
        return RunawayHypothesis {
            classification: "bcachefs-storage-wait".to_string(),
            confidence: 0.86,
            explanation:
                "The kernel stack, wait channel, or file descriptors point at bcachefs or bcache-backed writeback paths, so the D-state process is likely a victim of storage-layer progress rather than a standalone package bug."
                    .to_string(),
        };
    }
    if storage_wait_has_block_writeback_signal(&stack, &wchan, &fd_targets) {
        return RunawayHypothesis {
            classification: "block-writeback-wait".to_string(),
            confidence: 0.79,
            explanation:
                "The kernel stack or wait channel points at journal, writeback, or block-layer throttling paths, so correlate the affected process with the backing device and filesystem before attempting a package patch."
                    .to_string(),
        };
    }
    if stack.contains("ext4")
        || stack.contains("xfs")
        || stack.contains("btrfs")
        || wchan.contains("io_schedule")
        || stack.contains("submit_bio")
        || stack.contains("blk_")
    {
        return RunawayHypothesis {
            classification: "filesystem-io-wait".to_string(),
            confidence: 0.73,
            explanation:
                "The kernel stack points to block or filesystem wait paths, so the process appears to be stuck below user space waiting for storage I/O."
                    .to_string(),
        };
    }
    if fd_targets.contains("/mnt/")
        || fd_targets.contains("/media/")
        || fd_targets.contains("/run/user/")
    {
        return RunawayHypothesis {
            classification: "mount-io-wait".to_string(),
            confidence: 0.58,
            explanation:
                "The process is blocked in `D` state while holding file descriptors on a mount-like path, which suggests a stuck filesystem or mount backend."
                    .to_string(),
        };
    }
    RunawayHypothesis {
        classification: "unknown-uninterruptible-wait".to_string(),
        confidence: 0.38,
        explanation:
            "The process is stuck in `D` state, but the current `/proc` evidence does not yet isolate which kernel or filesystem path is blocking it."
                .to_string(),
    }
}

fn storage_wait_has_bcachefs_signal(stack: &str, wchan: &str, _fd_targets: &str) -> bool {
    stack.contains("bcachefs")
        || stack.contains("bch2_")
        || stack.contains("bcache_allocator")
        || stack.contains("copygc")
        || stack.contains("reconcile")
        || wchan.contains("bcachefs")
        || wchan.contains("bch2_")
        || wchan.contains("bcache_allocator")
        || wchan.contains("copygc")
        || wchan.contains("reconcile")
}

fn storage_wait_has_block_writeback_signal(stack: &str, wchan: &str, _fd_targets: &str) -> bool {
    stack.contains("jbd2")
        || stack.contains("ext4_wait_block_bitmap")
        || stack.contains("do_get_write_access")
        || stack.contains("rq_qos_wait")
        || stack.contains("balance_dirty_pages")
        || stack.contains("inode_switch_wbs")
        || stack.contains("wb_workfn")
        || stack.contains("writeback")
        || stack.contains("submit_bio")
        || stack.contains("blk_")
        || wchan.contains("jbd2")
        || wchan.contains("ext4_wait_block_bitmap")
        || wchan.contains("do_get_write_access")
        || wchan.contains("rq_qos_wait")
        || wchan.contains("balance_dirty_pages")
        || wchan.contains("inode_switch_wbs")
        || wchan.contains("wb_workfn")
        || wchan.contains("writeback")
        || wchan.contains("submit_bio")
        || wchan.contains("blk_")
}

fn stuck_process_storage_wait_evidence(
    hypothesis: &RunawayHypothesis,
    proc_snapshot: &ProcSnapshot,
) -> Option<StorageWaitEvidence> {
    let family = match hypothesis.classification.as_str() {
        "bcachefs-storage-wait" => "bcachefs",
        "block-writeback-wait" | "filesystem-io-wait" | "mount-io-wait" => "block-writeback",
        _ => return None,
    };
    let mut signals = BTreeSet::new();
    collect_storage_wait_signals(
        proc_snapshot.stack_excerpt.as_deref(),
        proc_snapshot.wchan.as_deref(),
        &proc_snapshot.fd_targets,
        &mut signals,
    );
    if signals.is_empty() {
        signals.insert(hypothesis.classification.clone());
    }
    let owner_hint = match family {
        "bcachefs" => "bcachefs or the backing block device".to_string(),
        _ => "backing filesystem or block device".to_string(),
    };
    let mut recommended_next_steps = vec![
        "Map the sampled process fd/cwd/root paths to a mount and backing block device before filing a package bug.".to_string(),
        "Correlate sibling D-state clusters by wait channel, filesystem, and device instead of treating each user process as a separate source patch lead.".to_string(),
    ];
    if family == "bcachefs" {
        recommended_next_steps.push(
            "For bcachefs, check fs usage, moving/copygc/reconcile state, and recent kernel stacks to distinguish moving progress from a stuck pool."
                .to_string(),
        );
    } else {
        recommended_next_steps.push(
            "Check journal/writeback throttling, dirty pages, and block-layer latency for the backing device."
                .to_string(),
        );
    }
    Some(StorageWaitEvidence {
        family: family.to_string(),
        owner_hint,
        signals: signals.into_iter().collect(),
        recommended_next_steps,
    })
}

fn collect_storage_wait_signals(
    stack_excerpt: Option<&str>,
    wchan: Option<&str>,
    fd_targets: &[String],
    signals: &mut BTreeSet<String>,
) {
    let haystack = [
        stack_excerpt.unwrap_or_default(),
        wchan.unwrap_or_default(),
        &fd_targets.join("\n"),
    ]
    .join("\n")
    .to_ascii_lowercase();
    for signal in [
        "bcachefs",
        "bch2_",
        "bcache_allocator",
        "copygc",
        "reconcile",
        "jbd2",
        "ext4_wait_block_bitmap",
        "do_get_write_access",
        "rq_qos_wait",
        "balance_dirty_pages",
        "inode_switch_wbs",
        "submit_bio",
        "blk_",
    ] {
        if haystack.contains(signal) {
            signals.insert(signal.to_string());
        }
    }
}

fn package_metadata_for_pid(name: &str, pid: i32) -> Option<RunawayPackageMetadata> {
    use std::os::unix::fs::MetadataExt;

    let status = PathBuf::from(format!("/proc/{pid}/root/var/lib/dpkg/status"));
    let target = fs::metadata(&status).ok()?;
    if fs::metadata("/var/lib/dpkg/status")
        .is_ok_and(|host| host.dev() == target.dev() && host.ino() == target.ino())
    {
        return resolve_installed_package_metadata_for_investigation(name);
    }
    package_metadata_from_status(name, &fs::read_to_string(status).ok()?)
}

fn package_metadata_from_status(name: &str, status: &str) -> Option<RunawayPackageMetadata> {
    let (package, arch) = name.split_once(':').map_or((name, None), |(p, a)| (p, Some(a)));
    let mut records = status.split("\n\n").filter_map(|stanza| {
        let first = stanza.lines().next()?;
        // Package is normally first in dpkg's status file.
        if first.starts_with("Package: ") && first.strip_prefix("Package: ") != Some(package) {
            return None;
        }
        let fields = stanza.lines().filter(|l| !l.starts_with(char::is_whitespace))
            .filter_map(|l| l.split_once(':')).map(|(k, v)| (k, v.trim()));
        let field = |key: &str| fields.clone().find(|(k, _)| *k == key).map(|(_, v)| v);
        if field("Package") != Some(package)
            || field("Status")?.split_whitespace().last() != Some("installed")
            || arch.is_some_and(|a| field("Architecture") != Some(a))
        {
            return None;
        }
        Some(RunawayPackageMetadata {
            package_name: name.to_string(),
            source_package: Some(field("Source").and_then(|s| s.split_whitespace().next()).unwrap_or(package).to_owned()),
            installed_version: Some(field("Version")?.to_string()),
            candidate_version: None,
            homepage: field("Homepage").map(str::to_owned),
            report_url: None,
        })
    });
    let record = records.next()?;
    records.next().is_none().then_some(record)
}

fn resolve_installed_package_metadata_for_investigation(
    package_name: &str,
) -> Option<RunawayPackageMetadata> {
    let metadata = resolve_installed_package_metadata(package_name).ok()?;
    Some(RunawayPackageMetadata {
        package_name: metadata.package_name,
        source_package: Some(metadata.source_package),
        installed_version: metadata.installed_version,
        candidate_version: metadata.candidate_version,
        homepage: metadata.homepage,
        report_url: metadata.report_url,
    })
}

fn installed_package_metadata_value(package_name: &str) -> Option<Value> {
    resolve_installed_package_metadata(package_name)
        .ok()
        .and_then(|metadata| serde_json::to_value(metadata).ok())
}

fn collect_perl_runaway_process_evidence(
    command_line: Option<&str>,
    command_argv: &[String],
    executable: Option<&str>,
    profile: &PerfProfileCapture,
    top_hot_symbols: &[String],
    top_syscalls: &[RunawaySyscallStat],
    backtrace_capture: Option<&GdbBacktraceCapture>,
) -> Option<PerlRunawayProcessEvidence> {
    let mut detection_signals = BTreeSet::new();
    let executable_lower = executable.unwrap_or_default().to_ascii_lowercase();
    let command_lower = command_line.unwrap_or_default().to_ascii_lowercase();
    let symbols_lower = top_hot_symbols.join("\n").to_ascii_lowercase();
    let backtrace_lower = backtrace_capture
        .map(|capture| capture.raw_bt.to_ascii_lowercase())
        .unwrap_or_default();

    if executable_lower.contains("/perl") || executable_lower.ends_with("perl") {
        detection_signals.insert("executable looks like Perl".to_string());
    }
    if command_lower
        .split_whitespace()
        .next()
        .is_some_and(|token| {
            token.ends_with("perl") || token.ends_with("perl5") || token.contains("/perl")
        })
    {
        detection_signals.insert("command line starts with Perl".to_string());
    }
    if profile.hot_paths.iter().any(|path| {
        path.package_name
            .as_deref()
            .is_some_and(|pkg| pkg.contains("perl"))
    }) {
        detection_signals.insert("hot DSO belongs to a Perl package".to_string());
    }
    if symbols_lower.contains("perl_runops") || symbols_lower.contains("perl_") {
        detection_signals.insert("perf sample contains Perl interpreter frames".to_string());
    }
    if backtrace_lower.contains("perl_runops") || backtrace_lower.contains("perl_") {
        detection_signals.insert("native backtrace contains Perl interpreter frames".to_string());
    }
    if top_syscalls.iter().any(|item| {
        matches!(
            item.name.as_str(),
            "pselect6" | "select" | "poll" | "ppoll" | "epoll_wait"
        )
    }) && (symbols_lower.contains("perl_runops") || command_lower.contains("perl"))
    {
        detection_signals.insert("poll-family syscall loop under Perl".to_string());
    }

    if detection_signals.is_empty() {
        return None;
    }

    let mut script_candidates = Vec::new();
    let mut include_paths = Vec::new();
    let mut module_options = Vec::new();
    let mut interpreter_options = Vec::new();
    if !command_argv.is_empty() {
        parse_perl_command_argv_hints(
            command_argv,
            &mut script_candidates,
            &mut include_paths,
            &mut module_options,
            &mut interpreter_options,
        );
    } else if let Some(command_line) = command_line {
        parse_perl_command_line_hints(
            command_line,
            &mut script_candidates,
            &mut include_paths,
            &mut module_options,
            &mut interpreter_options,
        );
    }
    script_candidates.sort();
    script_candidates.dedup();
    include_paths.sort();
    include_paths.dedup();
    module_options.sort();
    module_options.dedup();
    interpreter_options.sort();
    interpreter_options.dedup();

    let suspected_script = script_candidates.first().cloned();
    let evidence_gap = if suspected_script.is_some() {
        "Fixer saw a Perl interpreter loop and script-level launch hints, but it did not retain a Perl-level stack tying the poll loop to a script line or module call."
    } else {
        "Fixer saw a Perl interpreter loop, but no script path was visible from the retained command-line evidence; this is not enough to justify changing Perl core semantics."
    }
    .to_string();
    let follow_up_commands = vec![
        "ps -p <pid> -o pid,stat,pcpu,etime,wchan,args".to_string(),
        "strace -ttT -f -e trace=pselect6,select,poll,ppoll,epoll_wait,nanosleep,clock_nanosleep -p <pid>".to_string(),
        "gdb --batch -p <pid> -ex 'thread apply all bt full' -ex detach -ex quit".to_string(),
        "Reproduce the visible Perl script with minimal input and capture its Perl-level stack or trace before proposing a source patch.".to_string(),
    ];

    Some(PerlRunawayProcessEvidence {
        detection_signals: detection_signals.into_iter().collect(),
        suspected_script,
        script_candidates,
        include_paths,
        module_options,
        interpreter_options,
        evidence_gap,
        follow_up_commands,
    })
}

fn collect_interpreter_runaway_process_evidence(
    command_line: Option<&str>,
    command_argv: &[String],
    executable: Option<&str>,
    cwd: Option<&str>,
    profile: &PerfProfileCapture,
    top_hot_symbols: &[String],
    backtrace_capture: Option<&GdbBacktraceCapture>,
) -> Option<InterpreterRunawayProcessEvidence> {
    let parsed = parse_interpreter_command_hints(command_line, command_argv, executable)?;
    let mut detection_signals = BTreeSet::new();
    detection_signals.insert(format!(
        "process command resolves to {} interpreter",
        parsed.interpreter
    ));

    let interpreter_lower = parsed.interpreter.to_ascii_lowercase();
    let symbols_lower = top_hot_symbols.join("\n").to_ascii_lowercase();
    let backtrace_lower = backtrace_capture
        .map(|capture| capture.raw_bt.to_ascii_lowercase())
        .unwrap_or_default();
    if profile.hot_paths.iter().any(|path| {
        path.package_name
            .as_deref()
            .is_some_and(|pkg| pkg.to_ascii_lowercase().contains(&interpreter_lower))
    }) {
        detection_signals.insert(format!(
            "hot DSO belongs to a {} runtime package",
            parsed.interpreter
        ));
    }
    if symbols_lower.contains(&interpreter_lower) || backtrace_lower.contains(&interpreter_lower) {
        detection_signals.insert(format!(
            "native samples contain {} runtime frames",
            parsed.interpreter
        ));
    }

    let entrypoint_package_name = parsed
        .suspected_entrypoint
        .as_deref()
        .and_then(|entrypoint| {
            let path = Path::new(entrypoint);
            path.is_absolute()
                .then(|| map_path_to_package(path))
                .flatten()
        });
    let entrypoint_package_metadata = entrypoint_package_name
        .as_deref()
        .and_then(resolve_installed_package_metadata_for_investigation);
    let runtime_package_name = parsed
        .interpreter_executable
        .as_deref()
        .and_then(|runtime| {
            let path = Path::new(runtime);
            path.is_absolute()
                .then(|| map_path_to_package(path))
                .flatten()
        })
        .or_else(|| {
            profile.hot_paths.iter().find_map(|path| {
                path.package_name.as_ref().and_then(|pkg| {
                    pkg.to_ascii_lowercase()
                        .contains(&interpreter_lower)
                        .then(|| pkg.clone())
                })
            })
        });
    let runtime_package_metadata = runtime_package_name
        .as_deref()
        .and_then(resolve_installed_package_metadata_for_investigation);
    let python_module_source = (parsed.interpreter == "python"
        && parsed.entrypoint_kind == "module")
        .then(|| {
            parsed.suspected_entrypoint.as_deref().and_then(|module| {
                python_module_source_hint(parsed.interpreter_executable.as_deref(), cwd, module)
            })
        })
        .flatten();
    if let Some(source) = python_module_source.as_ref() {
        detection_signals.insert(format!(
            "Python distribution metadata identifies module source {}",
            source.distribution_name
        ));
    }
    let python_local_source = (parsed.interpreter == "python"
        && parsed.entrypoint_kind == "module")
        .then(|| {
            parsed
                .suspected_entrypoint
                .as_deref()
                .and_then(|module| python_module_local_source_hint(command_argv, cwd, module))
        })
        .flatten();
    if let Some(source) = python_local_source.as_ref() {
        detection_signals.insert(format!(
            "Retained command-line paths identify local module source {}",
            source.source_name
        ));
    }
    let source_kind = python_local_source
        .as_ref()
        .map(|_| "local-python-workload".to_string())
        .or_else(|| {
            python_module_source
                .as_ref()
                .map(|_| "python-distribution".to_string())
        });
    let source_name = python_local_source
        .as_ref()
        .map(|source| source.source_name.clone())
        .or_else(|| {
            python_module_source
                .as_ref()
                .map(|source| source.distribution_name.clone())
        });
    let source_repo_url = python_module_source
        .as_ref()
        .and_then(|source| source.repo_url.clone());
    let source_repo_path = python_local_source
        .as_ref()
        .map(|source| source.repo_path.display().to_string());

    let evidence_gap = match parsed.entrypoint_kind.as_str() {
        "script" => format!(
            "Fixer saw a {} interpreter loop and a script entrypoint, but it did not prove whether the tight loop comes from script/application logic or from the runtime itself.",
            parsed.interpreter
        ),
        "module" => format!(
            "Fixer saw a {} interpreter loop launched through a module entrypoint, but it did not retain language-level stack evidence tying the loop to a specific module call.",
            parsed.interpreter
        ),
        "inline" | "stdin" => format!(
            "Fixer saw a {} interpreter loop, but the retained command line used inline or stdin code, so there is no patchable script path in the evidence.",
            parsed.interpreter
        ),
        _ => format!(
            "Fixer saw a {} interpreter loop, but no script or module entrypoint was visible from the retained process evidence.",
            parsed.interpreter
        ),
    };
    let mut recommended_next_steps =
        vec!["ps -p <pid> -o pid,stat,pcpu,etime,wchan,args".to_string()];
    if let Some(repo_path) = source_repo_path.as_ref() {
        recommended_next_steps.push(format!(
            "Use the local module source at {repo_path} before proposing runtime changes."
        ));
    } else if let Some(repo_url) = source_repo_url.as_ref() {
        recommended_next_steps.push(format!(
            "Acquire the module source from {repo_url} and rerun Fixer against that repository before proposing a patch."
        ));
    }
    recommended_next_steps.push(format!(
        "Inspect the {} script or module entrypoint first; only patch the interpreter/runtime after proving it mishandles the workload.",
        parsed.interpreter
    ));
    recommended_next_steps.push("Capture a language-level stack, trace, or minimal reproducer that ties the hot loop to the entrypoint before proposing runtime changes.".to_string());
    recommended_next_steps.push("Keep runtime performance fixes in scope only when they also make bad script code run more predictably or cheaply without changing language semantics.".to_string());

    Some(InterpreterRunawayProcessEvidence {
        detection_signals: detection_signals.into_iter().collect(),
        interpreter: parsed.interpreter,
        interpreter_executable: parsed.interpreter_executable,
        entrypoint_kind: parsed.entrypoint_kind,
        suspected_entrypoint: parsed.suspected_entrypoint,
        source_kind,
        source_name,
        source_repo_url,
        source_repo_path,
        entrypoint_package_name,
        entrypoint_package_metadata,
        runtime_package_name,
        runtime_package_metadata,
        script_candidates: parsed.script_candidates,
        module_options: parsed.module_options,
        interpreter_options: parsed.interpreter_options,
        evidence_gap,
        recommended_next_steps,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PythonModuleSourceHint {
    distribution_name: String,
    repo_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PythonModuleLocalSourceHint {
    source_name: String,
    repo_path: PathBuf,
}

fn python_module_source_hint(
    interpreter_executable: Option<&str>,
    cwd: Option<&str>,
    module: &str,
) -> Option<PythonModuleSourceHint> {
    let interpreter = interpreter_executable?;
    let script = r#"
import importlib.metadata as metadata
import sys

module = sys.argv[1].split(".", 1)[0].replace("-", "_")
packages = metadata.packages_distributions().get(module, [])
for distribution_name in packages:
    dist = metadata.distribution(distribution_name)
    meta = dist.metadata
    print("name\t" + distribution_name)
    homepage = meta.get("Home-page")
    if homepage:
        print("url\tHome-page\t" + homepage)
    for item in meta.get_all("Project-URL") or []:
        label, sep, url = item.partition(",")
        if sep:
            print("url\t" + label.strip() + "\t" + url.strip())
    break
"#;
    let args = ["-c", script, module];
    let output = if Path::new(interpreter).is_absolute() || cwd.is_none() {
        command_output_with_timeout(
            interpreter,
            &args,
            StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
        )
    } else {
        command_output_in_dir_with_timeout(
            interpreter,
            &args,
            Path::new(cwd?),
            StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
        )
    }
    .ok()?;
    parse_python_module_source_hint(&output)
}

fn parse_python_module_source_hint(output: &str) -> Option<PythonModuleSourceHint> {
    let mut distribution_name = None;
    let mut repo_url = None;
    for line in output.lines() {
        let mut fields = line.splitn(3, '\t');
        match fields.next()? {
            "name" => {
                distribution_name = fields
                    .next()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(ToString::to_string);
            }
            "url" => {
                let _label = fields.next();
                if repo_url.is_none() {
                    repo_url = fields
                        .next()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .and_then(source_repo_url_from_project_url);
                }
            }
            _ => {}
        }
    }
    Some(PythonModuleSourceHint {
        distribution_name: distribution_name?,
        repo_url,
    })
}

fn python_module_local_source_hint(
    command_argv: &[String],
    cwd: Option<&str>,
    module: &str,
) -> Option<PythonModuleLocalSourceHint> {
    let module_root = module.split('.').next()?.replace('-', "_");
    let mut candidates = Vec::new();
    if let Some(cwd) = cwd {
        candidates.push(PathBuf::from(cwd));
    }
    for arg in command_argv {
        let path = Path::new(arg);
        if path.is_absolute() {
            candidates.push(path.to_path_buf());
        }
    }
    candidates
        .into_iter()
        .filter_map(|candidate| {
            let search_dir = if candidate.is_dir() {
                candidate
            } else {
                candidate.parent()?.to_path_buf()
            };
            let repo_path = git_repo_root_for_path(&search_dir)?;
            python_repo_contains_module(&repo_path, &module_root).then(|| {
                let source_name = repo_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .filter(|value| !value.is_empty())
                    .unwrap_or("python-workload-source")
                    .to_string();
                PythonModuleLocalSourceHint {
                    source_name,
                    repo_path,
                }
            })
        })
        .next()
}

fn git_repo_root_for_path(path: &Path) -> Option<PathBuf> {
    if let Ok(output) = command_output_in_dir_with_timeout(
        "git",
        &["rev-parse", "--show-toplevel"],
        path,
        StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
    ) {
        let repo_path = PathBuf::from(output.trim());
        if repo_path.exists() {
            return Some(maybe_canonicalize(&repo_path));
        }
    }
    filesystem_git_repo_root_for_path(path)
}

fn filesystem_git_repo_root_for_path(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|candidate| {
            let git_marker = candidate.join(".git");
            git_marker.is_dir() || git_marker.is_file()
        })
        .map(maybe_canonicalize)
}

fn python_repo_contains_module(repo_path: &Path, module_root: &str) -> bool {
    repo_path.join(module_root).exists() || repo_path.join("src").join(module_root).exists()
}

fn source_repo_url_from_project_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let https = trimmed
        .strip_prefix("git+")
        .unwrap_or(trimmed)
        .trim_end_matches(".git");
    let mut parts = https.split('/');
    let scheme = parts.next()?;
    if scheme != "https:" && scheme != "http:" {
        return None;
    }
    if parts.next()? != "" {
        return None;
    }
    let host = parts.next()?;
    let owner = parts.next()?;
    let repo = parts.next()?;
    match host {
        "github.com" | "gitlab.com" | "bitbucket.org" => {
            Some(format!("https://{host}/{owner}/{repo}.git"))
        }
        _ => None,
    }
}

fn collect_native_executable_provenance(
    command_line: Option<&str>,
    executable: Option<&str>,
    include_sensitive_process_details: bool,
) -> Option<NativeExecutableProvenance> {
    let executable_path = executable
        .filter(|path| local_non_dpkg_executable_path(path))
        .map(ToString::to_string)
        .or_else(|| {
            command_line
                .and_then(first_command_token)
                .filter(|path| local_non_dpkg_executable_path(path))
                .map(ToString::to_string)
        })?;
    let executable_name = Path::new(&executable_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(executable_path.as_str())
        .to_string();
    let mut detection_signals = if include_sensitive_process_details {
        vec![format!(
            "sampled executable path is outside dpkg-owned system binary directories: {executable_path}"
        )]
    } else {
        vec![format!(
            "sampled executable {executable_name} is outside dpkg-owned system binary directories"
        )]
    };
    if include_sensitive_process_details
        && command_line.is_some_and(|line| line.contains(&executable_path))
    {
        detection_signals.push("retained command line starts with the same executable".to_string());
    }
    let resolved_executable_path = fs::canonicalize(&executable_path)
        .ok()
        .map(|path| path.display().to_string());
    let go_source = go_binary_source_hint(
        resolved_executable_path
            .as_deref()
            .unwrap_or(executable_path.as_str()),
    );
    if let Some(source) = go_source.as_ref() {
        detection_signals.push(format!(
            "Go build metadata identifies module {}",
            source.module_path
        ));
    }
    let source_kind = go_source.as_ref().map(|_| "go-module".to_string());
    let source_name = go_source.as_ref().map(|source| source.module_path.clone());
    let source_repo_url = go_source
        .as_ref()
        .and_then(|source| source.repo_url.clone());
    let mut recommended_next_steps = Vec::new();
    if let Some(repo_url) = source_repo_url.as_ref() {
        recommended_next_steps.push(format!(
            "Acquire the upstream source from {repo_url} and rerun Fixer against that repository before proposing a patch."
        ));
        recommended_next_steps.push(format!(
            "Keep the retained perf/strace/backtrace bundle attached to the {executable_name} source investigation."
        ));
    } else {
        recommended_next_steps.push(format!(
            "Find the upstream project or local checkout that installed {executable_name} before asking Fixer for a source patch."
        ));
        recommended_next_steps.push("Attach that repository as the opportunity workspace or file an upstream issue with the retained perf/strace/backtrace bundle.".to_string());
        recommended_next_steps.push("If the executable came from a container, manual install, or model runtime bundle, record that distribution channel so future runs can acquire the right source.".to_string());
    }
    Some(NativeExecutableProvenance {
        detection_signals,
        executable_name: executable_name.clone(),
        executable_path: if include_sensitive_process_details {
            executable_path.clone()
        } else {
            executable_name.clone()
        },
        resolved_executable_path: include_sensitive_process_details
            .then_some(resolved_executable_path)
            .flatten(),
        command_line: include_sensitive_process_details
            .then(|| command_line.map(ToString::to_string))
            .flatten(),
        ownership: "external-non-dpkg-application".to_string(),
        source_kind,
        source_name,
        source_repo_url,
        evidence_gap: if include_sensitive_process_details {
            format!(
                "Fixer captured a native userspace process at {executable_path}, but no Debian package or source package owns that executable."
            )
        } else {
            format!(
                "Fixer captured native userspace executable {executable_name}, but no Debian package or source package owns that executable."
            )
        },
        recommended_next_steps,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoBinarySourceHint {
    module_path: String,
    repo_url: Option<String>,
}

fn go_binary_source_hint(path: &str) -> Option<GoBinarySourceHint> {
    if command_exists("go") {
        if let Some(hint) = command_output_os_with_timeout(
            "go",
            &[OsStr::new("version"), OsStr::new("-m"), OsStr::new(path)],
            StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
        )
        .ok()
        .and_then(|output| parse_go_binary_source_hint(&output))
        {
            return Some(hint);
        }
    }
    go_binary_source_hint_from_file(path)
}

fn go_binary_source_hint_from_file(path: &str) -> Option<GoBinarySourceHint> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > GO_BUILDINFO_MAX_BINARY_BYTES {
        return None;
    }
    let data = fs::read(path).ok()?;
    parse_go_binary_source_hint_from_bytes(&data)
}

fn parse_go_binary_source_hint_from_bytes(data: &[u8]) -> Option<GoBinarySourceHint> {
    let magic = b"\xff Go buildinf:";
    let start = data
        .windows(magic.len())
        .position(|window| window == magic)?;
    let header = data.get(start..start + 32)?;
    let flags = header[15];
    if flags & 0x2 == 0 {
        return None;
    }
    let mut offset = start + 32;
    let (version_len, version_len_len) = decode_uvarint(data.get(offset..)?)?;
    offset += version_len_len;
    offset = offset.checked_add(version_len as usize)?;
    let (mod_len, mod_len_len) = decode_uvarint(data.get(offset..)?)?;
    offset += mod_len_len;
    let module_info = data.get(offset..offset.checked_add(mod_len as usize)?)?;
    let module_info = std::str::from_utf8(module_info).ok()?;
    let module_info = strip_go_module_info_framing(module_info);
    parse_go_binary_source_hint(module_info)
}

fn decode_uvarint(data: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in data.iter().copied().take(10).enumerate() {
        if byte < 0x80 {
            if index == 9 && byte > 1 {
                return None;
            }
            return Some((value | ((byte as u64) << (7 * index)), index + 1));
        }
        value |= ((byte & 0x7f) as u64) << (7 * index);
    }
    None
}

fn strip_go_module_info_framing(module_info: &str) -> &str {
    if module_info.len() >= 33 && module_info.as_bytes()[module_info.len() - 17] == b'\n' {
        &module_info[16..module_info.len() - 16]
    } else {
        module_info
    }
}

fn parse_go_binary_source_hint(output: &str) -> Option<GoBinarySourceHint> {
    let module_path = output
        .lines()
        .find_map(|line| {
            let line = line.trim();
            line.strip_prefix("mod\t")
                .and_then(|rest| rest.split('\t').next())
                .map(str::trim)
                .filter(|value| plausible_go_main_module_path(value))
                .map(ToString::to_string)
        })
        .or_else(|| {
            output.lines().find_map(|line| {
                let line = line.trim();
                line.strip_prefix("path\t")
                    .map(str::trim)
                    .filter(|value| plausible_go_main_module_path(value))
                    .map(ToString::to_string)
            })
        })?;
    let repo_url = go_module_repo_url(&module_path);
    Some(GoBinarySourceHint {
        module_path,
        repo_url,
    })
}

fn plausible_go_main_module_path(value: &str) -> bool {
    !value.is_empty()
        && value.contains('/')
        && value != "command-line-arguments"
        && !value.starts_with("_/")
        && !value.starts_with("./")
        && !value.starts_with("../")
        && !value.starts_with('/')
}

fn go_module_repo_url(module_path: &str) -> Option<String> {
    let mut parts = module_path.split('/');
    let host = parts.next()?;
    let owner = parts.next()?;
    let repo = parts.next()?;
    match host {
        "github.com" | "gitlab.com" | "bitbucket.org" => {
            Some(format!("https://{host}/{owner}/{repo}.git"))
        }
        _ => None,
    }
}

fn first_command_token(command_line: &str) -> Option<&str> {
    command_line.split_whitespace().next()
}

fn local_non_dpkg_executable_path(path: &str) -> bool {
    let normalized = path
        .trim()
        .trim_start_matches("(deleted) ")
        .trim_end_matches(" (deleted)");
    normalized.starts_with("/usr/local/")
        || normalized.starts_with("/opt/")
        || normalized.starts_with("/home/")
        || normalized.starts_with("/var/lib/flatpak/")
        || normalized.starts_with("/snap/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedInterpreterCommandHints {
    interpreter: String,
    interpreter_executable: Option<String>,
    entrypoint_kind: String,
    suspected_entrypoint: Option<String>,
    script_candidates: Vec<String>,
    module_options: Vec<String>,
    interpreter_options: Vec<String>,
}

fn parse_interpreter_command_hints(
    command_line: Option<&str>,
    command_argv: &[String],
    executable: Option<&str>,
) -> Option<ParsedInterpreterCommandHints> {
    let args = if command_argv.is_empty() {
        command_line?
            .split_whitespace()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    } else {
        command_argv.to_vec()
    };
    let first = args.first().map(String::as_str).or(executable)?;
    let interpreter = normalize_interpreter_name(first)
        .or_else(|| executable.and_then(normalize_interpreter_name))?;
    let interpreter_executable = executable
        .map(ToString::to_string)
        .or_else(|| args.first().cloned());
    let mut parsed = ParsedInterpreterCommandHints {
        interpreter,
        interpreter_executable,
        entrypoint_kind: "unknown".to_string(),
        suspected_entrypoint: None,
        script_candidates: Vec::new(),
        module_options: Vec::new(),
        interpreter_options: Vec::new(),
    };

    match parsed.interpreter.as_str() {
        "perl" => {
            let mut includes = Vec::new();
            parse_perl_command_argv_hints(
                &args,
                &mut parsed.script_candidates,
                &mut includes,
                &mut parsed.module_options,
                &mut parsed.interpreter_options,
            );
            parsed.suspected_entrypoint = parsed.script_candidates.first().cloned();
            parsed.entrypoint_kind = if parsed.suspected_entrypoint.is_some() {
                "script".to_string()
            } else if !parsed.module_options.is_empty() {
                "module".to_string()
            } else if parsed
                .interpreter_options
                .iter()
                .any(|option| option.contains("inline"))
            {
                "inline".to_string()
            } else {
                "unknown".to_string()
            };
        }
        "python" => parse_python_command_hints(&args, &mut parsed),
        "bash" | "sh" | "zsh" | "dash" => parse_shell_command_hints(&args, &mut parsed),
        "node" => parse_node_command_hints(&args, &mut parsed),
        "ruby" | "php" | "lua" => parse_script_first_command_hints(&args, &mut parsed),
        _ => parse_script_first_command_hints(&args, &mut parsed),
    }
    Some(parsed)
}

fn normalize_interpreter_name(value: &str) -> Option<String> {
    let name = Path::new(value)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(value)
        .trim_start_matches('-')
        .to_ascii_lowercase();
    if name.starts_with("python") {
        return Some("python".to_string());
    }
    if name == "perl" || name.starts_with("perl5") {
        return Some("perl".to_string());
    }
    if matches!(name.as_str(), "bash" | "sh" | "zsh" | "dash") {
        return Some(name);
    }
    if name == "node" || name.starts_with("nodejs") {
        return Some("node".to_string());
    }
    if matches!(name.as_str(), "ruby" | "php" | "lua") {
        return Some(name);
    }
    None
}

fn parse_python_command_hints(args: &[String], parsed: &mut ParsedInterpreterCommandHints) {
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            if let Some(script) = args.get(index + 1) {
                parsed.script_candidates.push(script.clone());
                parsed.suspected_entrypoint = Some(script.clone());
                parsed.entrypoint_kind = "script".to_string();
            }
            return;
        }
        if arg == "-c" {
            parsed
                .interpreter_options
                .push("-c <inline Python omitted>".to_string());
            parsed.entrypoint_kind = "inline".to_string();
            return;
        }
        if arg == "-m" {
            if let Some(module) = args.get(index + 1) {
                parsed.module_options.push(module.clone());
                parsed.suspected_entrypoint = Some(module.clone());
                parsed.entrypoint_kind = "module".to_string();
            }
            return;
        }
        if arg == "-" {
            parsed.interpreter_options.push("- <stdin>".to_string());
            parsed.entrypoint_kind = "stdin".to_string();
            return;
        }
        if matches!(arg, "-W" | "-X") {
            if let Some(value) = args.get(index + 1) {
                parsed.interpreter_options.push(format!("{arg} {value}"));
                index += 2;
                continue;
            }
        }
        if arg.starts_with('-') {
            parsed.interpreter_options.push(arg.to_string());
            index += 1;
            continue;
        }
        parsed.script_candidates.push(arg.to_string());
        parsed.suspected_entrypoint = Some(arg.to_string());
        parsed.entrypoint_kind = "script".to_string();
        return;
    }
}

fn parse_shell_command_hints(args: &[String], parsed: &mut ParsedInterpreterCommandHints) {
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            index += 1;
            break;
        }
        if arg == "-c" {
            parsed
                .interpreter_options
                .push("-c <inline shell omitted>".to_string());
            parsed.entrypoint_kind = "inline".to_string();
            return;
        }
        if arg.starts_with('-') {
            parsed.interpreter_options.push(arg.to_string());
            index += 1;
            continue;
        }
        break;
    }
    if let Some(script) = args.get(index) {
        parsed.script_candidates.push(script.clone());
        parsed.suspected_entrypoint = Some(script.clone());
        parsed.entrypoint_kind = "script".to_string();
    }
}

fn parse_node_command_hints(args: &[String], parsed: &mut ParsedInterpreterCommandHints) {
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if matches!(arg, "-e" | "--eval") {
            parsed
                .interpreter_options
                .push(format!("{arg} <inline JavaScript omitted>"));
            parsed.entrypoint_kind = "inline".to_string();
            return;
        }
        if matches!(arg, "-r" | "--require") {
            if let Some(module) = args.get(index + 1) {
                parsed.module_options.push(module.clone());
                index += 2;
                continue;
            }
        }
        if arg == "--" {
            index += 1;
            break;
        }
        if arg.starts_with('-') {
            parsed.interpreter_options.push(arg.to_string());
            index += 1;
            continue;
        }
        break;
    }
    if let Some(script) = args.get(index) {
        parsed.script_candidates.push(script.clone());
        parsed.suspected_entrypoint = Some(script.clone());
        parsed.entrypoint_kind = "script".to_string();
    }
}

fn parse_script_first_command_hints(args: &[String], parsed: &mut ParsedInterpreterCommandHints) {
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if matches!(arg, "-e" | "-E") {
            parsed
                .interpreter_options
                .push(format!("{arg} <inline code omitted>"));
            parsed.entrypoint_kind = "inline".to_string();
            return;
        }
        if arg == "--" {
            index += 1;
            break;
        }
        if arg.starts_with('-') {
            parsed.interpreter_options.push(arg.to_string());
            index += 1;
            continue;
        }
        break;
    }
    if let Some(script) = args.get(index) {
        parsed.script_candidates.push(script.clone());
        parsed.suspected_entrypoint = Some(script.clone());
        parsed.entrypoint_kind = "script".to_string();
    }
}

fn parse_perl_command_line_hints(
    command_line: &str,
    script_candidates: &mut Vec<String>,
    include_paths: &mut Vec<String>,
    module_options: &mut Vec<String>,
    interpreter_options: &mut Vec<String>,
) {
    let args = command_line
        .split_whitespace()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    parse_perl_command_argv_hints(
        &args,
        script_candidates,
        include_paths,
        module_options,
        interpreter_options,
    );
}

fn parse_perl_command_argv_hints(
    args: &[String],
    script_candidates: &mut Vec<String>,
    include_paths: &mut Vec<String>,
    module_options: &mut Vec<String>,
    interpreter_options: &mut Vec<String>,
) {
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            if let Some(script) = args.get(index + 1) {
                script_candidates.push(script.to_string());
            }
            break;
        }
        if arg == "-I" {
            if let Some(path) = args.get(index + 1) {
                include_paths.push(path.to_string());
                index += 2;
                continue;
            }
        }
        if let Some(path) = arg.strip_prefix("-I").filter(|value| !value.is_empty()) {
            include_paths.push(path.to_string());
            index += 1;
            continue;
        }
        if let Some(module) = arg
            .strip_prefix("-M")
            .or_else(|| arg.strip_prefix("-m"))
            .filter(|value| !value.is_empty())
        {
            module_options.push(module.to_string());
            index += 1;
            continue;
        }
        if matches!(arg, "-e" | "-E") {
            interpreter_options.push(format!("{arg} <inline Perl omitted>"));
            break;
        }
        if arg.starts_with('-') {
            interpreter_options.push(arg.to_string());
            index += 1;
            continue;
        }
        script_candidates.push(arg.to_string());
        break;
    }
}

fn build_runaway_investigation_summary(
    sampled_pid: i32,
    profile: &PerfProfileCapture,
    top_hot_symbols: &[String],
    top_syscalls: &[RunawaySyscallStat],
    dominant_sequence: &[String],
    hypothesis: &RunawayHypothesis,
    proc_snapshot: &ProcSnapshot,
    strace_capture: Option<&StraceCapture>,
    backtrace_capture: Option<&GdbBacktraceCapture>,
    backtrace_capture_status: RunawayBacktraceCaptureStatus,
    package_metadata: Option<RunawayPackageMetadata>,
    include_richer_evidence: bool,
    config: &FixerConfig,
) -> RunawayInvestigationSummary {
    let mut raw_artifacts = proc_snapshot.raw_artifacts.clone();
    if let Some(strace_capture) = strace_capture {
        raw_artifacts.insert(
            "strace".to_string(),
            strace_capture.log_path.display().to_string(),
        );
        if let Some(stderr) = &strace_capture.stderr {
            let stderr_path = strace_capture.log_path.with_extension("stderr.txt");
            let _ = fs::write(&stderr_path, stderr);
            raw_artifacts.insert(
                "strace_stderr".to_string(),
                stderr_path.display().to_string(),
            );
        }
    }
    if let Some(backtrace_capture) = backtrace_capture {
        raw_artifacts.insert(
            "gdb_backtrace".to_string(),
            backtrace_capture.log_path.display().to_string(),
        );
        if let Some(path) = &backtrace_capture.full_log_path {
            raw_artifacts.insert("gdb_backtrace_full".to_string(), path.display().to_string());
        }
        if let Some(path) = &backtrace_capture.maps_path {
            raw_artifacts.insert("proc_maps".to_string(), path.display().to_string());
        }
    }
    let excerpt = strace_capture
        .map(|capture| excerpt_list(&capture.raw_log, RUNAWAY_STRACE_EXCERPT_LIMIT))
        .unwrap_or_default();
    let perl_process = include_richer_evidence.then(|| {
        collect_perl_runaway_process_evidence(
            proc_snapshot.command_line.as_deref(),
            &proc_snapshot.command_argv,
            proc_snapshot.executable.as_deref(),
            profile,
            top_hot_symbols,
            top_syscalls,
            backtrace_capture,
        )
    });
    let interpreter_process = include_richer_evidence.then(|| {
        collect_interpreter_runaway_process_evidence(
            proc_snapshot.command_line.as_deref(),
            &proc_snapshot.command_argv,
            proc_snapshot.executable.as_deref(),
            proc_snapshot.cwd.as_deref(),
            profile,
            top_hot_symbols,
            backtrace_capture,
        )
    });
    let native_executable_provenance = collect_native_executable_provenance(
        proc_snapshot.command_line.as_deref(),
        proc_snapshot.executable.as_deref(),
        include_richer_evidence,
    );
    RunawayInvestigationSummary {
        sampled_pid,
        sampled_pid_count: profile.sampled_pids.len(),
        command_line: include_richer_evidence
            .then(|| proc_snapshot.command_line.clone())
            .flatten(),
        executable: include_richer_evidence
            .then(|| proc_snapshot.executable.clone())
            .flatten(),
        process_state: proc_snapshot.process_state.clone(),
        wchan: proc_snapshot.wchan.clone(),
        top_hot_symbols: top_hot_symbols.to_vec(),
        top_syscalls: top_syscalls.to_vec(),
        dominant_sequence: dominant_sequence.to_vec(),
        strace_line_count: strace_capture
            .map(|capture| normalized_strace_lines(&capture.raw_log).len())
            .unwrap_or_default(),
        strace_excerpt: if include_richer_evidence {
            excerpt
        } else {
            Vec::new()
        },
        status_excerpt: if include_richer_evidence {
            proc_snapshot.status_excerpt.clone()
        } else {
            None
        },
        sched_excerpt: if include_richer_evidence {
            proc_snapshot.sched_excerpt.clone()
        } else {
            None
        },
        stack_excerpt: if include_richer_evidence {
            proc_snapshot.stack_excerpt.clone()
        } else {
            None
        },
        backtrace_capture: backtrace_capture_status,
        representative_backtraces: if include_richer_evidence {
            backtrace_capture
                .map(|capture| capture.representative_backtraces.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        common_frame_clusters: if include_richer_evidence {
            backtrace_capture
                .map(|capture| capture.common_frame_clusters.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        thread_summaries: if include_richer_evidence {
            backtrace_capture
                .map(|capture| capture.thread_summaries.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        lock_contention_signals: if include_richer_evidence {
            backtrace_capture
                .map(|capture| capture.lock_contention_signals.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        thread_backtrace_summary: if include_richer_evidence {
            backtrace_capture.map(build_thread_backtrace_summary)
        } else {
            None
        },
        raw_backtrace_excerpt: if include_richer_evidence {
            backtrace_capture.and_then(|capture| {
                truncate_public_backtrace(
                    &capture.raw_bt,
                    config
                        .service
                        .hotspot_investigation_backtrace_public_char_limit,
                )
            })
        } else {
            None
        },
        interpreter_process: interpreter_process.flatten(),
        native_executable_provenance,
        perl_process: perl_process.flatten(),
        hypothesis: hypothesis.clone(),
        raw_artifacts: if include_richer_evidence {
            raw_artifacts
        } else {
            BTreeMap::new()
        },
        package_metadata,
    }
}

fn build_stuck_process_investigation_summary(
    group: &StuckProcessGroup,
    proc_snapshot: &ProcSnapshot,
    hypothesis: &RunawayHypothesis,
    package_metadata: Option<RunawayPackageMetadata>,
    include_richer_evidence: bool,
) -> StuckProcessInvestigationSummary {
    StuckProcessInvestigationSummary {
        sampled_pid: group.sample_pid,
        sampled_pid_count: group.pids.len(),
        sampled_pids: group.pids.clone(),
        command_line: include_richer_evidence
            .then(|| proc_snapshot.command_line.clone())
            .flatten(),
        executable: include_richer_evidence
            .then(|| proc_snapshot.executable.clone())
            .flatten(),
        process_state: proc_snapshot.process_state.clone(),
        runtime_seconds: group.sample_runtime_seconds,
        wchan: proc_snapshot.wchan.clone(),
        cwd: if include_richer_evidence {
            proc_snapshot.cwd.clone()
        } else {
            None
        },
        root: if include_richer_evidence {
            proc_snapshot.root.clone()
        } else {
            None
        },
        fd_targets: if include_richer_evidence {
            proc_snapshot.fd_targets.clone()
        } else {
            Vec::new()
        },
        io_excerpt: if include_richer_evidence {
            proc_snapshot.io_excerpt.clone()
        } else {
            None
        },
        status_excerpt: if include_richer_evidence {
            proc_snapshot.status_excerpt.clone()
        } else {
            None
        },
        sched_excerpt: if include_richer_evidence {
            proc_snapshot.sched_excerpt.clone()
        } else {
            None
        },
        stack_excerpt: if include_richer_evidence {
            proc_snapshot.stack_excerpt.clone()
        } else {
            None
        },
        hypothesis: hypothesis.clone(),
        storage_wait: stuck_process_storage_wait_evidence(hypothesis, proc_snapshot),
        likely_external_root_cause: !matches!(
            hypothesis.classification.as_str(),
            "unknown-uninterruptible-wait"
        ),
        raw_artifacts: if include_richer_evidence {
            proc_snapshot.raw_artifacts.clone()
        } else {
            BTreeMap::new()
        },
        package_metadata,
    }
}

fn stuck_process_investigation_fingerprint(
    group: &StuckProcessGroup,
    investigation: &StuckProcessInvestigationSummary,
) -> String {
    hash_text(format!(
        "stuck-process:{}:{}:{}:{}",
        group
            .executable
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| normalize_stuck_process_target_name(&group.name)),
        investigation.hypothesis.classification,
        investigation.wchan.as_deref().unwrap_or("unknown"),
        investigation
            .stack_excerpt
            .as_deref()
            .and_then(|excerpt| excerpt.lines().next())
            .unwrap_or("no-stack"),
    ))
}

fn stuck_process_investigation_summary_line(
    group: &StuckProcessGroup,
    investigation: &StuckProcessInvestigationSummary,
) -> String {
    let wait_point = investigation
        .wchan
        .as_deref()
        .unwrap_or("an unknown wait point");
    format!(
        "{}: observed {} process(es) in `D` state. The sampled process was {}s old at capture. Wait classification: {}. Wait point: {}.",
        group.name,
        investigation.sampled_pid_count,
        investigation.runtime_seconds,
        investigation.hypothesis.classification.replace('-', " "),
        wait_point,
    )
}

fn runaway_investigation_source_fingerprint(target: &PopularBinaryProfile) -> String {
    hash_text(format!(
        "runaway-process-source:{}:{}:{}",
        target.name,
        target.path.display(),
        target.package_name.as_deref().unwrap_or("unknown"),
    ))
}

// The sampled hot symbols are deliberately absent from the identity. Whichever
// kernel frame a 3-second profile happens to land on changes from run to run,
// so including it split one runaway process into a separate investigation --
// and a separate Codex-authored patch -- per sample: sshd-auth alone reached
// the public board five times with the same timer-churn loop.
fn runaway_investigation_fingerprint(
    target: &PopularBinaryProfile,
    top_syscalls: &[RunawaySyscallStat],
    dominant_sequence: &[String],
    hypothesis: &RunawayHypothesis,
    common_frame_clusters: &[RunawayFrameCluster],
) -> String {
    hash_text(format!(
        "runaway-process:{}:{}:{}:{}:{}:{}:{}",
        target.name,
        target.path.display(),
        target.package_name.as_deref().unwrap_or("unknown"),
        top_syscalls
            .iter()
            .take(3)
            .map(|item| item.name.as_str())
            .collect::<Vec<_>>()
            .join("|"),
        dominant_sequence.join(">"),
        hypothesis.classification,
        common_frame_clusters
            .iter()
            .take(2)
            .map(|cluster| cluster.signature.as_str())
            .collect::<Vec<_>>()
            .join("|"),
    ))
}

fn runaway_investigation_summary_line(
    target: &PopularBinaryProfile,
    hot_path: &PerfHotPath,
    investigation: &RunawayInvestigationSummary,
) -> String {
    let syscall_summary = if let Some(summary) = investigation.thread_backtrace_summary.as_deref() {
        summary.to_string()
    } else if investigation.top_syscalls.is_empty() {
        "no dominant syscall sample was captured".to_string()
    } else {
        investigation
            .top_syscalls
            .iter()
            .take(3)
            .map(|item| format!("{} x{}", item.name, item.count))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} is stuck in a likely {} loop: {:.2}% of sampled CPU passed through {}, with repeated {}.",
        target.name,
        investigation.hypothesis.classification.replace('-', " "),
        hot_path.percent,
        summarize_hot_symbol(&hot_path.symbol),
        syscall_summary,
    )
}

fn investigation_hot_symbol_summaries(profile: &PerfProfileCapture) -> Vec<String> {
    profile
        .hot_paths
        .iter()
        .take(5)
        .map(|hot_path| {
            let dso = hot_path
                .dso_path
                .as_ref()
                .and_then(|path| path.file_name())
                .and_then(|value| value.to_str())
                .unwrap_or(&hot_path.dso);
            format!("{} ({:.2}% in {})", hot_path.symbol, hot_path.percent, dso)
        })
        .collect()
}

fn process_state_from_status(status: &str) -> Option<&str> {
    status.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "State").then(|| value.trim())
    })
}

fn process_state_is_uninterruptible(state: &str) -> bool {
    state.trim_start().starts_with('D')
}

fn process_snapshot_is_still_uninterruptible(snapshot: &ProcSnapshot) -> bool {
    snapshot
        .process_state
        .as_deref()
        .is_some_and(process_state_is_uninterruptible)
}

fn excerpt_lines(raw: &str, line_limit: usize) -> String {
    excerpt_list(raw, line_limit).join("\n")
}

fn excerpt_list(raw: &str, line_limit: usize) -> Vec<String> {
    raw.lines()
        .take(line_limit)
        .map(ToString::to_string)
        .collect()
}

fn prune_runaway_investigation_artifacts(root: &Path, retention_days: u64) -> Result<()> {
    if retention_days == 0 || !root.exists() {
        return Ok(());
    }
    let cutoff = std::time::SystemTime::now()
        .checked_sub(StdDuration::from_secs(
            retention_days.saturating_mul(24 * 60 * 60),
        ))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified_at) = metadata.modified() else {
            continue;
        };
        if modified_at < cutoff {
            let _ = fs::remove_dir_all(path);
        }
    }
    Ok(())
}

fn is_profile_candidate(target: &PopularBinaryProfile) -> bool {
    target.process_count > 0 && !is_internal_repair_profile_target(target)
}

fn is_internal_repair_profile_target(target: &PopularBinaryProfile) -> bool {
    is_internal_repair_process_name(&target.name)
        || target
            .path
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(is_internal_repair_process_name)
}

fn is_internal_repair_process_name(raw: &str) -> bool {
    let normalized = raw
        .trim()
        .trim_start_matches("(deleted) ")
        .trim_end_matches(" (deleted)");
    matches!(
        normalized,
        "codex" | "perf" | "fixer" | "fixerd" | "fixer-server"
    )
}

fn running_pids_for_binary(target_path: &Path) -> Vec<i32> {
    let mut pids = Vec::new();
    let canonical_target = maybe_canonicalize(target_path);
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        let exe_link = entry.path().join("exe");
        let Ok(path) = fs::read_link(&exe_link) else {
            continue;
        };
        if maybe_canonicalize(&path) == canonical_target {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

fn running_pids_for_process_names(names: &[&str]) -> Vec<i32> {
    let wanted = names.iter().copied().collect::<BTreeSet<_>>();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if wanted.contains(comm.trim()) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn profile_popular_binary(
    config: &FixerConfig,
    perf_dir: &Path,
    target: &PopularBinaryProfile,
    sampled_pids: &[i32],
) -> Result<Option<PerfProfileCapture>> {
    let timestamp = now_rfc3339().replace(':', "-");
    let safe_name = safe_perf_name(&target.name);
    let data_path = perf_dir.join(format!("{timestamp}-{safe_name}.data"));
    let pid_list = sampled_pids
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let record = Command::new("perf")
        .env("LC_ALL", "C")
        .args([
            "record",
            "-g",
            "-o",
            data_path.to_string_lossy().as_ref(),
            "-p",
            pid_list.as_str(),
            "--",
            "sleep",
            &config.service.perf_duration_seconds.to_string(),
        ])
        .output()?;
    if !record.status.success() {
        return Ok(None);
    }

    let report = Command::new("perf")
        .env("LC_ALL", "C")
        .args([
            "report",
            "--stdio",
            "-i",
            data_path.to_string_lossy().as_ref(),
            // perf record also captures inherited events. Rank only the
            // selected processes, including samples from their worker threads.
            "--pid",
            pid_list.as_str(),
            "--percentage",
            "relative",
            "--call-graph",
            "folded,0.5,callee,1",
            "--field-separator",
            PERF_FIELD_SEPARATOR,
            "--sort",
            "comm,dso,symbol",
            "--percent-limit",
            "1",
            "--no-children",
        ])
        .output()?;
    if !report.status.success() {
        return Ok(None);
    }
    let dso_paths = observed_dso_paths(sampled_pids, &target.path);
    let hot_paths =
        parse_perf_hot_paths(&String::from_utf8_lossy(&report.stdout), target, &dso_paths);
    if hot_paths.is_empty() {
        return Ok(None);
    }
    Ok(Some(PerfProfileCapture {
        data_path,
        sampled_pids: sampled_pids.to_vec(),
        hot_paths,
    }))
}

fn observed_dso_paths(sampled_pids: &[i32], target_path: &Path) -> HashMap<String, PathBuf> {
    let mut paths = HashMap::new();
    remember_dso_path(&mut paths, target_path);
    for pid in sampled_pids {
        let maps_path = PathBuf::from(format!("/proc/{pid}/maps"));
        let Ok(raw) = fs::read_to_string(&maps_path) else {
            continue;
        };
        for line in raw.lines() {
            let Some(path) = proc_map_path(line) else {
                continue;
            };
            remember_dso_path(&mut paths, path);
        }
    }
    paths
}

fn remember_dso_path(paths: &mut HashMap<String, PathBuf>, candidate: &Path) {
    let canonical = maybe_canonicalize(candidate);
    let full = canonical.to_string_lossy().to_string();
    paths.entry(full).or_insert_with(|| canonical.clone());
    if let Some(name) = canonical.file_name().and_then(|value| value.to_str()) {
        paths.entry(name.to_string()).or_insert(canonical);
    }
}

fn parse_perf_hot_paths(
    report: &str,
    target: &PopularBinaryProfile,
    dso_paths: &HashMap<String, PathBuf>,
) -> Vec<PerfHotPath> {
    let mut hot_paths = Vec::new();
    let mut lines = report.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(PERF_FIELD_SEPARATOR).map(str::trim);
        let (Some(overhead), Some(comm), Some(dso), Some(symbol)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some(percent) = overhead.strip_suffix('%').and_then(|s| s.parse::<f64>().ok()) else {
            continue;
        };
        if comm.is_empty() || dso.is_empty() {
            continue;
        }
        let raw_symbol = symbol.split_once(' ').map_or(symbol, |(tag, name)| {
            if tag.len() == 3 && tag.starts_with('[') && tag.ends_with(']') {
                name
            } else {
                symbol
            }
        });
        let (dso_path, package_name) = resolve_perf_dso_owner(dso, dso_paths, target);
        let source_hint = perf_dso_local_source_hint(dso_path.as_deref(), package_name.as_deref());
        let symbol = normalize_perf_symbol_with_dso(raw_symbol, dso_path.as_deref());
        if symbol.is_empty() {
            continue;
        }
        let callchain = lines
            .peek()
            .and_then(|line| folded_perf_callchain(line))
            .unwrap_or_default();
        hot_paths.push(PerfHotPath {
            percent,
            comm: comm.to_string(),
            dso: dso.to_string(),
            dso_path,
            package_name,
            source_hint,
            symbol,
            callchain,
        });
    }
    hot_paths.sort_by(|left, right| right.percent.total_cmp(&left.percent));
    hot_paths.dedup_by(|left, right| left.dso == right.dso && left.symbol == right.symbol);
    hot_paths.truncate(PERF_REPORT_LIMIT);
    hot_paths
}

// A folded stack has a space after its share; a histogram row has a field
// separator there (possibly after padding). Frames are ordered leaf first.
fn folded_perf_callchain(line: &str) -> Option<Vec<String>> {
    let (share, frames) = line.trim_start().split_once("% ")?;
    share.parse::<f64>().ok()?;
    let frames = frames.trim_start();
    if frames.is_empty() || frames.starts_with(PERF_FIELD_SEPARATOR) {
        return None;
    }
    Some(frames.split(PERF_FIELD_SEPARATOR).take(12).map(|frame| {
        let frame = frame.trim();
        if frame == "0" || frame.strip_prefix("0x").is_some_and(|addr| {
            !addr.is_empty() && addr.bytes().all(|c| c.is_ascii_hexdigit())
        }) {
            "[unknown]".to_string()
        } else {
            frame.chars().take(256).collect()
        }
    }).collect())
}

#[cfg(test)]
fn normalize_perf_symbol(symbol: &str) -> String {
    normalize_perf_symbol_with_dso(symbol, None)
}

fn normalize_perf_symbol_with_dso(symbol: &str, dso_path: Option<&Path>) -> String {
    let mut normalized = symbol.split_whitespace().collect::<Vec<_>>().join(" ");
    while let Some(stripped) = normalized.strip_suffix(" - -") {
        normalized = stripped.trim_end().to_string();
    }
    if let Some(stripped) = normalized.strip_prefix("(deleted) [.] ") {
        normalized = stripped.trim_start().to_string();
    }
    if let Some(offset) = perf_raw_symbol_offset(&normalized) {
        if let Some(symbol) = dso_path.and_then(|path| symbolize_perf_offset(path, offset)) {
            return symbol;
        }
        return "unresolved offset".to_string();
    }
    normalized
}

fn perf_raw_symbol_offset(symbol: &str) -> Option<u64> {
    let bare_address_re = Regex::new(r"^0x[0-9a-fA-F]+$").expect("valid perf address regex");
    let thread_address_re =
        Regex::new(r"^tid\s+\d+\s+\[.\]\s+0x[0-9a-fA-F]+$").expect("valid perf JIT address regex");
    let deleted_address_re =
        Regex::new(r"\(deleted\)\s+\[.\]\s+0x[0-9a-fA-F]+$").expect("valid deleted address regex");
    if bare_address_re.is_match(symbol) {
        return parse_hex_u64(symbol);
    }
    if thread_address_re.is_match(symbol) || deleted_address_re.is_match(symbol) {
        return symbol.split_whitespace().last().and_then(parse_hex_u64);
    }
    None
}

fn symbolize_perf_offset(dso_path: &Path, offset: u64) -> Option<String> {
    if dso_path.exists() {
        if command_exists("addr2line") {
            if let Some(symbol) = symbol_from_addr2line(dso_path, offset) {
                return Some(symbol);
            }
        }
        if command_exists("go") {
            return symbol_from_go_addr2line(dso_path, offset);
        }
    }
    None
}

fn resolve_perf_dso_owner(
    dso: &str,
    dso_paths: &HashMap<String, PathBuf>,
    target: &PopularBinaryProfile,
) -> (Option<PathBuf>, Option<String>) {
    if dso == "[kernel.kallsyms]" {
        if let Some(release) = running_kernel_release() {
            return (
                kernel_reference_path(&release),
                Some(format!("linux-image-{release}")),
            );
        }
        return (None, None);
    }
    let dso_path = resolve_perf_dso_path(dso, dso_paths, &target.path);
    let package_name = dso_path
        .as_deref()
        .and_then(map_path_to_package)
        .or_else(|| {
            perf_dso_can_inherit_target_package(dso_path.as_deref(), target)
                .then(|| target.package_name.clone())
                .flatten()
        });
    (dso_path, package_name)
}

fn perf_dso_can_inherit_target_package(
    dso_path: Option<&Path>,
    target: &PopularBinaryProfile,
) -> bool {
    dso_path.is_some_and(|path| maybe_canonicalize(path) == maybe_canonicalize(&target.path))
}

fn perf_dso_local_source_hint(
    dso_path: Option<&Path>,
    package_name: Option<&str>,
) -> Option<PerfDsoSourceHint> {
    if package_name.is_some() {
        return None;
    }
    let path = dso_path?;
    let search_dir = if path.is_dir() { path } else { path.parent()? };
    let repo_path = git_repo_root_for_path(search_dir)?;
    let source_name = repo_path
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("perf-dso-source")
        .to_string();
    Some(PerfDsoSourceHint {
        source_kind: "local-perf-dso-repo".to_string(),
        source_name,
        source_repo_path: repo_path,
    })
}

fn resolve_perf_dso_path(
    dso: &str,
    dso_paths: &HashMap<String, PathBuf>,
    target_path: &Path,
) -> Option<PathBuf> {
    if dso.starts_with('/') {
        return Some(maybe_canonicalize(Path::new(dso)));
    }
    dso_paths.get(dso).cloned().or_else(|| {
        target_path
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| *value == dso)
            .map(|_| target_path.to_path_buf())
    })
}

fn running_kernel_release() -> Option<String> {
    static CACHED: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            fs::read_to_string("/proc/sys/kernel/osrelease")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .clone()
}

fn distro_info() -> (Option<String>, Option<String>) {
    static CACHED: std::sync::OnceLock<(Option<String>, Option<String>)> =
        std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let Ok(text) = fs::read_to_string("/etc/os-release") else {
                return (None, None);
            };
            let id = text.lines().find_map(|line| {
                let (k, v) = line.split_once('=')?;
                (k == "ID").then(|| v.trim_matches('"').to_string())
            });
            let version_id = text.lines().find_map(|line| {
                let (k, v) = line.split_once('=')?;
                (k == "VERSION_ID").then(|| v.trim_matches('"').to_string())
            });
            (id, version_id)
        })
        .clone()
}

fn installed_version_for_package(package: &str) -> Option<String> {
    command_output_with_timeout(
        "dpkg-query",
        &["-W", "-f=${Version}", package],
        StdDuration::from_secs(PACKAGE_LOOKUP_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
}

fn add_env_context(details: &mut Value) {
    let Some(map) = details.as_object_mut() else {
        return;
    };
    if let Some(release) = running_kernel_release() {
        map.entry("kernel_release").or_insert(json!(release));
    }
    let (distro_id, distro_version_id) = distro_info();
    if let Some(id) = distro_id {
        map.entry("distro_id").or_insert(json!(id));
    }
    if let Some(version) = distro_version_id {
        map.entry("distro_version_id").or_insert(json!(version));
    }
    if let Ok(session_type) = std::env::var("XDG_SESSION_TYPE") {
        if !session_type.trim().is_empty() {
            map.entry("env_session_type")
                .or_insert(json!(session_type.trim().to_string()));
        }
    }
    if let Ok(current_desktop) = std::env::var("XDG_CURRENT_DESKTOP") {
        if !current_desktop.trim().is_empty() {
            map.entry("env_current_desktop")
                .or_insert(json!(current_desktop.trim().to_string()));
        }
    }
}

fn kernel_reference_path(release: &str) -> Option<PathBuf> {
    let boot_image = PathBuf::from(format!("/boot/vmlinuz-{release}"));
    if boot_image.exists() {
        return Some(boot_image);
    }
    let modules_dir = PathBuf::from(format!("/lib/modules/{release}"));
    modules_dir.exists().then_some(modules_dir)
}

fn safe_perf_name(name: &str) -> String {
    let sanitized = name
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect::<String>();
    sanitized.trim_matches('-').to_string()
}

fn summarize_hot_symbol(symbol: &str) -> String {
    let compact = symbol.trim();
    if compact.chars().count() <= 64 {
        return compact.to_string();
    }
    let shortened = compact.chars().take(61).collect::<String>();
    format!("{shortened}...")
}

fn collect_bpftrace(config: &FixerConfig, store: &Store) -> Result<usize> {
    if !store.capability_available("bpftrace")? {
        return Ok(0);
    }
    let Some(script) = &config.service.bpftrace_script else {
        return Ok(0);
    };
    let output = command_output_with_timeout(
        "bpftrace",
        &["-e", script],
        StdDuration::from_secs(config.service.bpftrace_timeout_seconds),
    )
    .unwrap_or_default();
    if output.trim().is_empty() {
        return Ok(0);
    }
    let finding = FindingInput {
        kind: "hotspot".to_string(),
        title: "eBPF trace result".to_string(),
        severity: "medium".to_string(),
        fingerprint: hash_text(format!("bpftrace:{output}")),
        summary: "Optional eBPF trace produced a result.".to_string(),
        details: json!({ "output": output }),
        artifact: None,
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    Ok(1)
}

fn map_path_to_package(path: &Path) -> Option<String> {
    let lookup_path = package_lookup_path(path);
    if !package_lookup_path_is_dpkg_candidate(&lookup_path) {
        return None;
    }
    let cache = PATH_PACKAGE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(package_name) = cache
        .lock()
        .expect("path package cache poisoned")
        .get(&lookup_path)
        .cloned()
    {
        return package_name;
    }
    let package_name = map_lookup_path_to_package(&lookup_path);
    cache
        .lock()
        .expect("path package cache poisoned")
        .insert(lookup_path, package_name.clone());
    package_name
}

fn package_lookup_path_is_dpkg_candidate(path: &Path) -> bool {
    let path = path.to_string_lossy();
    if path.is_empty() {
        return false;
    }
    [
        "/dev/",
        "/home/",
        "/proc/",
        "/root/",
        "/run/",
        "/snap/",
        "/sys/",
        "/tmp/",
        "/usr/local/",
        "/var/tmp/",
    ]
    .iter()
    .all(|prefix| {
        let dir = prefix.trim_end_matches('/');
        path != dir && !path.starts_with(prefix)
    })
}

fn map_lookup_path_to_package(lookup_path: &Path) -> Option<String> {
    let output = command_output_os_with_timeout(
        "dpkg-query",
        &[OsStr::new("-S"), lookup_path.as_os_str()],
        StdDuration::from_secs(PACKAGE_LOOKUP_COMMAND_TIMEOUT_SECONDS),
    )
    .ok()?;
    output
        .lines()
        .next()
        .and_then(|line| line.split_once(':'))
        .map(|(pkg, _)| pkg.to_string())
        .filter(|package_name| !path_is_obsolete_conffile(package_name, lookup_path))
}

fn path_is_obsolete_conffile(package_name: &str, lookup_path: &Path) -> bool {
    if !lookup_path.starts_with("/etc/") {
        return false;
    }
    let Ok(status) = command_output_with_timeout(
        "dpkg-query",
        &["-s", package_name],
        StdDuration::from_secs(PACKAGE_LOOKUP_COMMAND_TIMEOUT_SECONDS),
    ) else {
        return false;
    };
    package_status_marks_obsolete_conffile(&status, lookup_path)
}

fn package_status_marks_obsolete_conffile(status: &str, lookup_path: &Path) -> bool {
    let lookup = lookup_path.to_string_lossy();
    let mut in_conffiles = false;
    for line in status.lines() {
        if line == "Conffiles:" {
            in_conffiles = true;
            continue;
        }
        if in_conffiles && !line.starts_with(' ') {
            break;
        }
        if !in_conffiles {
            continue;
        }
        let mut fields = line.split_whitespace();
        if fields.next() == Some(lookup.as_ref()) && fields.any(|field| field == "obsolete") {
            return true;
        }
    }
    false
}

fn package_lookup_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .trim_start_matches("(deleted) ")
        .trim_end_matches(" (deleted)");
    if trimmed == raw {
        path.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    }
}

fn looks_like_warning(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("warning") || lower.contains("error") || lower.contains("panic")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCoredumpInfo {
    pid: Option<i64>,
    process_name: Option<String>,
    signal_number: Option<i64>,
    signal_name: Option<String>,
    timestamp: Option<String>,
    command_line: Option<String>,
    executable: Option<String>,
    storage: Option<String>,
    stack_threads: Vec<ParsedCoredumpThread>,
    stack_thread_count: usize,
    total_stack_frame_count: usize,
    useful_stack_frame_count: usize,
    primary_stack: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ParsedCoredumpThread {
    thread_id: String,
    frames: Vec<String>,
    #[serde(skip_serializing)]
    frame_details: Vec<ParsedStackFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedStackFrame {
    raw: String,
    normalized: String,
    symbol: String,
    object: Option<String>,
    offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SymbolizationReport {
    total_frames: usize,
    improved_frames: usize,
    unresolved_frames: usize,
    suggested_debug_packages: Vec<String>,
    available_debug_packages: Vec<String>,
    suggested_debuginfod_urls: Vec<String>,
    resolver_hits: Vec<ResolvedStackFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ResolvedStackFrame {
    thread_id: String,
    frame_index: usize,
    object: String,
    original_symbol: String,
    resolved_symbol: String,
    source: String,
}

fn parse_coredump_info(raw: &str) -> Option<ParsedCoredumpInfo> {
    let mut pid = None;
    let mut process_name = None;
    let mut signal_number = None;
    let mut signal_name = None;
    let mut timestamp = None;
    let mut command_line = None;
    let mut executable = None;
    let mut storage = None;
    let mut stack_threads = Vec::new();
    let mut current_thread: Option<ParsedCoredumpThread> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PID:") {
            let rest = rest.trim();
            if let Some((pid_text, name_text)) = rest.split_once('(') {
                pid = pid_text.trim().parse::<i64>().ok();
                process_name = Some(name_text.trim_end_matches(')').trim().to_string());
            } else {
                pid = rest.parse::<i64>().ok();
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Signal:") {
            let rest = rest.trim();
            if let Some((number, name_text)) = rest.split_once('(') {
                signal_number = number.trim().parse::<i64>().ok();
                signal_name = Some(name_text.trim_end_matches(')').trim().to_string());
            } else {
                signal_number = rest.parse::<i64>().ok();
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Timestamp:") {
            timestamp = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Command Line:") {
            command_line = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Executable:") {
            executable = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Storage:") {
            storage = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Stack trace of thread ") {
            if let Some(thread) = current_thread.take() {
                if !thread.frames.is_empty() {
                    stack_threads.push(thread);
                }
            }
            current_thread = Some(ParsedCoredumpThread {
                thread_id: rest.trim_end_matches(':').trim().to_string(),
                frames: Vec::new(),
                frame_details: Vec::new(),
            });
            continue;
        }
        if trimmed.starts_with('#') {
            if let Some(thread) = current_thread.as_mut() {
                let frame = parse_stack_frame(trimmed);
                thread.frames.push(frame.normalized.clone());
                thread.frame_details.push(frame);
            }
            continue;
        }
        if let Some(thread) = current_thread.take() {
            if !thread.frames.is_empty() {
                stack_threads.push(thread);
            }
        }
    }

    if let Some(thread) = current_thread.take() {
        if !thread.frames.is_empty() {
            stack_threads.push(thread);
        }
    }

    if stack_threads.is_empty() {
        return None;
    }

    let mut parsed = ParsedCoredumpInfo {
        pid,
        process_name,
        signal_number,
        signal_name,
        timestamp,
        command_line,
        executable,
        storage,
        stack_threads,
        stack_thread_count: 0,
        total_stack_frame_count: 0,
        useful_stack_frame_count: 0,
        primary_stack: Vec::new(),
    };
    refresh_stack_summary(&mut parsed);
    Some(parsed)
}

fn parse_stack_frame(frame: &str) -> ParsedStackFrame {
    let trimmed = frame.trim();
    let Some(after_index) = trimmed.split_once(' ') else {
        return ParsedStackFrame {
            raw: trimmed.to_string(),
            normalized: trimmed.to_string(),
            symbol: trimmed.to_string(),
            object: None,
            offset: None,
        };
    };
    let remainder = after_index.1.trim_start();
    let Some(after_addr) = remainder.split_once(' ') else {
        return ParsedStackFrame {
            raw: trimmed.to_string(),
            normalized: trimmed.to_string(),
            symbol: trimmed.to_string(),
            object: None,
            offset: None,
        };
    };
    let rest = after_addr.1.trim_start();
    let mut symbol = rest.to_string();
    let mut object = None;
    let mut offset = None;
    if let Some(paren_start) = rest.rfind(" (") {
        symbol = rest[..paren_start].trim().to_string();
        let raw_object = rest[paren_start + 2..].trim_end_matches(')').to_string();
        if let Some((candidate_object, candidate_offset)) = raw_object.split_once(" + ") {
            object = Some(candidate_object.trim().to_string());
            offset = candidate_offset
                .trim()
                .trim_start_matches("0x")
                .parse::<u64>()
                .ok()
                .or_else(|| {
                    u64::from_str_radix(candidate_offset.trim().trim_start_matches("0x"), 16).ok()
                });
        } else if !raw_object.trim().is_empty() {
            object = Some(raw_object.trim().to_string());
        }
    }
    ParsedStackFrame {
        raw: trimmed.to_string(),
        normalized: format_stack_frame(&symbol, object.as_deref())
            .unwrap_or_else(|| rest.to_string()),
        symbol,
        object,
        offset,
    }
}

fn format_stack_frame(symbol: &str, object: Option<&str>) -> Option<String> {
    let symbol = symbol.trim();
    let object = object.map(str::trim).filter(|value| !value.is_empty());
    if symbol.is_empty() {
        return object.map(ToString::to_string);
    }
    object.map(|object| format!("{symbol} [{object}]"))
}

fn refresh_stack_summary(parsed: &mut ParsedCoredumpInfo) {
    parsed.stack_thread_count = parsed.stack_threads.len();
    parsed.total_stack_frame_count = parsed
        .stack_threads
        .iter()
        .map(|thread| thread.frames.len())
        .sum();
    parsed.primary_stack = parsed
        .stack_threads
        .iter()
        .max_by_key(|thread| (count_useful_frames(&thread.frames), thread.frames.len()))
        .map(|thread| thread.frames.clone())
        .unwrap_or_default();
    parsed.useful_stack_frame_count = count_useful_frames(&parsed.primary_stack);
}

fn improve_stack_symbols(parsed: &mut ParsedCoredumpInfo) -> SymbolizationReport {
    let mut improved_frames = 0usize;
    let mut unresolved_frames = 0usize;
    let mut resolver_hits = Vec::new();
    let mut suggested_debug_packages = BTreeSet::new();
    let mut available_debug_packages = BTreeSet::new();
    let mut package_hint_cache = HashMap::<String, Vec<String>>::new();
    let mut available_package_cache = HashMap::<String, Vec<String>>::new();
    let mut nm_cache = HashMap::<String, Vec<(u64, String)>>::new();

    for thread in &mut parsed.stack_threads {
        for (frame_index, frame) in thread.frame_details.iter_mut().enumerate() {
            let Some(object) = frame
                .object
                .as_deref()
                .filter(|object| *object != "n/a" && Path::new(object).exists())
            else {
                if frame.symbol.trim() == "n/a" {
                    unresolved_frames += 1;
                }
                continue;
            };

            if frame.symbol.trim() == "n/a" {
                if let Some((resolved_symbol, source)) =
                    resolve_frame_symbol(Path::new(object), frame.offset, &mut nm_cache)
                {
                    let original_symbol = frame.symbol.clone();
                    frame.symbol = resolved_symbol.clone();
                    frame.normalized = format_stack_frame(&resolved_symbol, Some(object))
                        .unwrap_or_else(|| resolved_symbol.clone());
                    if let Some(serialized_frame) = thread.frames.get_mut(frame_index) {
                        *serialized_frame = frame.normalized.clone();
                    }
                    resolver_hits.push(ResolvedStackFrame {
                        thread_id: thread.thread_id.clone(),
                        frame_index,
                        object: object.to_string(),
                        original_symbol,
                        resolved_symbol,
                        source,
                    });
                    improved_frames += 1;
                }
            }

            if frame.symbol.trim() == "n/a" {
                unresolved_frames += 1;
                if let Some(package_name) = map_path_to_package(Path::new(object)) {
                    for candidate in package_hint_cache
                        .entry(package_name.clone())
                        .or_insert_with(|| candidate_debug_packages(&package_name))
                    {
                        suggested_debug_packages.insert(candidate.clone());
                    }
                    for package in available_package_cache
                        .entry(package_name)
                        .or_insert_with(|| available_debug_packages_for(object))
                    {
                        available_debug_packages.insert(package.clone());
                    }
                }
            }
        }
    }

    refresh_stack_summary(parsed);

    SymbolizationReport {
        total_frames: parsed.total_stack_frame_count,
        improved_frames,
        unresolved_frames,
        suggested_debug_packages: suggested_debug_packages.into_iter().collect(),
        available_debug_packages: available_debug_packages.into_iter().collect(),
        suggested_debuginfod_urls: suggested_debuginfod_urls(unresolved_frames),
        resolver_hits,
    }
}

fn resolve_frame_symbol(
    object: &Path,
    offset: Option<u64>,
    nm_cache: &mut HashMap<String, Vec<(u64, String)>>,
) -> Option<(String, String)> {
    let offset = offset?;
    if command_exists("addr2line") {
        if let Some(symbol) = symbol_from_addr2line(object, offset) {
            return Some((symbol, "addr2line".to_string()));
        }
    }
    if command_exists("go") {
        if let Some(symbol) = symbol_from_go_addr2line(object, offset) {
            return Some((symbol, "go-addr2line".to_string()));
        }
    }
    if command_exists("nm") {
        if let Some(symbol) = nearest_dynamic_symbol(object, offset, nm_cache) {
            return Some((symbol, "nm-dynamic".to_string()));
        }
    }
    None
}

fn symbol_from_addr2line(object: &Path, offset: u64) -> Option<String> {
    let output = Command::new("addr2line")
        .args(["-Cfipe"])
        .arg(object)
        .arg(format!("0x{offset:x}"))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let rendered = String::from_utf8_lossy(&output.stdout);
    let line = rendered.lines().next().map(str::trim).unwrap_or("");
    if line.is_empty() || line.starts_with("??") {
        return None;
    }
    Some(line.split(" at ").next().unwrap_or(line).trim().to_string())
}

fn symbol_from_go_addr2line(object: &Path, offset: u64) -> Option<String> {
    let mut child = Command::new("go")
        .args(["tool", "addr2line"])
        .arg(object)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    {
        let stdin = child.stdin.as_mut()?;
        writeln!(stdin, "0x{offset:x}").ok()?;
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let rendered = String::from_utf8_lossy(&output.stdout);
    let mut lines = rendered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && *line != "?" && !line.starts_with("?:"));
    let function = lines.next()?;
    if function == "??" {
        return None;
    }
    Some(function.to_string())
}

fn nearest_dynamic_symbol(
    object: &Path,
    offset: u64,
    nm_cache: &mut HashMap<String, Vec<(u64, String)>>,
) -> Option<String> {
    let cache_key = object.to_string_lossy().to_string();
    let symbols = nm_cache
        .entry(cache_key.clone())
        .or_insert_with(|| load_dynamic_symbols(object));
    let (symbol_offset, symbol_name) = symbols
        .iter()
        .take_while(|(candidate_offset, _)| *candidate_offset <= offset)
        .last()
        .cloned()?;
    let delta = offset.saturating_sub(symbol_offset);
    if delta == 0 {
        Some(symbol_name)
    } else {
        Some(format!("{symbol_name}+0x{delta:x}"))
    }
}

fn load_dynamic_symbols(object: &Path) -> Vec<(u64, String)> {
    let output = Command::new("nm").args(["-D", "-n"]).arg(object).output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.len() < 3 {
                return None;
            }
            let offset = u64::from_str_radix(parts[0], 16).ok()?;
            Some((offset, parts[2].to_string()))
        })
        .collect()
}

fn candidate_debug_packages(package_name: &str) -> Vec<String> {
    let mut candidates = vec![
        format!("{package_name}-dbgsym"),
        format!("{package_name}-dbg"),
    ];
    candidates.sort();
    candidates.dedup();
    candidates
}

fn available_debug_packages_for(object: &str) -> Vec<String> {
    let Some(package_name) = map_path_to_package(Path::new(object)) else {
        return Vec::new();
    };
    if !command_exists("apt-cache") {
        return Vec::new();
    }
    candidate_debug_packages(&package_name)
        .into_iter()
        .filter(|candidate| {
            command_output_with_timeout(
                "apt-cache",
                &["search", "--names-only", &format!("^{candidate}$")],
                StdDuration::from_secs(BASIC_COMMAND_TIMEOUT_SECONDS),
            )
            .map(|output| {
                output
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(candidate.as_str()))
            })
            .unwrap_or(false)
        })
        .collect()
}

fn suggested_debuginfod_urls(unresolved_frames: usize) -> Vec<String> {
    if unresolved_frames == 0 || std::env::var_os("DEBUGINFOD_URLS").is_some() {
        return Vec::new();
    }
    vec![
        "https://debuginfod.debian.net".to_string(),
        "https://debuginfod.elfutils.org".to_string(),
    ]
}

fn count_useful_frames(frames: &[String]) -> usize {
    frames.iter().filter(|frame| frame_is_useful(frame)).count()
}

fn frame_is_useful(frame: &str) -> bool {
    let trimmed = frame.trim();
    !trimmed.is_empty() && trimmed != "n/a [n/a]"
}

#[cfg(test)]
mod tests {
    use super::{
        KernelOomKillEvent, ProcSnapshot, RunawayFrameCluster, RunawayHypothesis,
        RunawaySyscallStat, StuckProcessGroup,
        StuckProcessInvestigationSummary, apparmor_finding_from_kernel_line,
        apparmor_profile_path_candidates, classify_runaway_loop, classify_stuck_process,
        collect_interpreter_runaway_process_evidence, collect_native_executable_provenance,
        collect_perl_runaway_process_evidence, complaint_mentions_keyboard_layout_issue,
        coredump_debugger_arguments, coredump_debugger_skip_reason, crash_event_executable,
        crash_event_label, crash_event_process_name, csv_config_values,
        current_kernel_image_package_name, dominant_syscall_sequence, extend_unique_log_lines,
        file_offset_for_mapped_address, git_repo_root_for_path, investigation_cooldown_active,
        is_low_signal_kernel_warning, is_profile_candidate, kernel_module_lookup_names,
        kernel_module_package_hint, kernel_thread_package_name, kernel_warning_identity,
        kernel_warning_module_candidates, looks_like_warning, netdev_watchdog_driver,
        normalize_oom_task_memcg_target, normalize_perf_symbol,
        normalize_stuck_process_target_name, oom_cgroup_package_candidates, package_lookup_path,
        package_lookup_path_is_dpkg_candidate, parse_apparmor_denial, parse_coredump_info,
        group_journal_entries, hung_task_pids_from_kernel_log, is_kernel_thread,
        parse_desktop_graphics_session_failure, parse_dkms_status_line,
        parse_go_binary_source_hint, parse_go_binary_source_hint_from_bytes, parse_ini_sections,
        parse_interpreter_command_hints, parse_kernel_oom_kill_events,
        parse_latest_desktop_resume_failure, parse_network_driver_hang_events,
        parse_perf_hot_paths, parse_perl_command_line_hints,
        parse_postgres_collation_mismatch_rows, parse_proc_maps_for_symbolization,
        parse_python_module_source_hint, parse_strace_syscall_name, prioritize_coredump_events,
        process_runtime_seconds, process_state_is_uninterruptible, python_module_local_source_hint,
        richer_evidence_enabled, safe_perf_name, shell_assignment_csv_value,
        runaway_investigation_fingerprint, stable_apparmor_denial_name,
        stuck_process_investigation_fingerprint,
        stuck_process_source_fingerprint, stuck_process_storage_wait_evidence,
        summarize_top_syscalls, symbolize_gdb_backtrace_addresses, system_uptime_seconds,
        truncate_for_json_field,
    };
    use crate::config::FixerConfig;
    use crate::models::{ParticipationMode, ParticipationState, PopularBinaryProfile};
    use crate::storage::Store;
    use crate::util::{command_exists, maybe_canonicalize};
    use chrono::Utc;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    #[test]
    fn warning_detection_handles_common_keywords() {
        assert!(looks_like_warning("warning: something happened"));
        assert!(looks_like_warning("ERROR: boom"));
        assert!(!looks_like_warning("all good"));
    }

    #[test]
    fn complaint_keyboard_layout_hint_matches_caps_lock_reports() {
        assert!(complaint_mentions_keyboard_layout_issue(
            "KDE keyboard switcher on Wayland breaks Spare Layouts when Caps Lock is the language switch"
        ));
        assert!(!complaint_mentions_keyboard_layout_issue(
            "Spectacle crashes on Wayland when taking a screenshot"
        ));
    }

    #[test]
    fn parses_ini_sections_for_kde_keyboard_layout_config() {
        let raw = "\
[Layout]
LayoutList=us,ru,by
LayoutLoopCount=2
Options=grp_led:scroll,grp:caps_toggle
";
        let ini = parse_ini_sections(raw);
        assert_eq!(
            ini.get("Layout")
                .and_then(|section| section.get("LayoutList"))
                .map(String::as_str),
            Some("us,ru,by")
        );
        assert_eq!(
            ini.get("Layout")
                .and_then(|section| section.get("LayoutLoopCount"))
                .map(String::as_str),
            Some("2")
        );
    }

    #[test]
    fn parses_csv_values_from_shell_assignments() {
        let raw = "XKBLAYOUT=\"us,ru\"\nXKBOPTIONS=\"grp:caps_toggle,grp_led:scroll\"\n";
        assert_eq!(csv_config_values("us,ru,by"), vec!["us", "ru", "by"]);
        assert_eq!(
            shell_assignment_csv_value(raw, "XKBLAYOUT"),
            vec!["us", "ru"]
        );
        assert_eq!(
            shell_assignment_csv_value(raw, "XKBOPTIONS"),
            vec!["grp:caps_toggle", "grp_led:scroll"]
        );
    }

    #[test]
    fn parses_apparmor_denial_lines() {
        let line = "Mar 28 18:59:23 smallcat kernel: audit: type=1400 audit(1774709963.724:166286): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"/usr/sbin/cupsd\" name=\"/etc/paperspecs\" pid=934836 comm=\"cupsd\" requested_mask=\"r\" denied_mask=\"r\" fsuid=0 ouid=0";
        let parsed = parse_apparmor_denial(line).expect("AppArmor line should parse");
        assert_eq!(parsed.profile, "/usr/sbin/cupsd");
        assert_eq!(parsed.comm.as_deref(), Some("cupsd"));
        assert_eq!(parsed.operation.as_deref(), Some("open"));
        assert_eq!(parsed.class.as_deref(), Some("file"));
        assert_eq!(parsed.name.as_deref(), Some("/etc/paperspecs"));
    }

    #[test]
    fn apparmor_denials_become_structured_warning_findings() {
        let line = "Mar 28 18:58:46 smallcat kernel: audit: type=1400 audit(1774709926.444:166268): apparmor=\"DENIED\" operation=\"create\" class=\"net\" info=\"failed protocol match\" error=-13 profile=\"rsyslogd\" pid=928892 comm=\"rsyslogd\" family=\"unix\" sock_type=\"dgram\" protocol=0 requested=\"create\" denied=\"create\" addr=none";
        let finding =
            apparmor_finding_from_kernel_line(line).expect("AppArmor finding should be created");
        assert_eq!(finding.title, "AppArmor denial in rsyslogd");
        assert_eq!(
            finding.summary,
            "AppArmor denied rsyslogd: create net unix/dgram"
        );
        assert_eq!(
            finding.details.get("subsystem").and_then(Value::as_str),
            Some("apparmor")
        );
    }

    #[test]
    fn ignores_low_signal_kernel_suppression_lines() {
        let line = "Mar 28 18:59:23 smallcat kernel: kauditd_printk_skb: 4 callbacks suppressed";
        assert!(is_low_signal_kernel_warning(line));
        assert!(apparmor_finding_from_kernel_line(line).is_none());
    }

    #[test]
    fn apparmor_summary_surfaces_mediating_command_when_it_differs() {
        let line = "Mar 28 18:59:23 smallcat kernel: audit: type=1400 audit(1774709963.724:166286): apparmor=\"DENIED\" operation=\"create\" class=\"net\" info=\"failed protocol match\" error=-13 profile=\"/usr/sbin/cupsd\" pid=934836 comm=\"dbus\" family=\"unix\" sock_type=\"stream\" protocol=0 requested=\"create\" denied=\"create\" addr=none";
        let finding =
            apparmor_finding_from_kernel_line(line).expect("AppArmor finding should be created");
        assert_eq!(
            finding.summary,
            "AppArmor denied cupsd via dbus: create net unix/stream"
        );
    }

    #[test]
    fn apparmor_profile_path_candidates_cover_named_and_absolute_profiles() {
        assert_eq!(
            apparmor_profile_path_candidates("lsusb"),
            vec![PathBuf::from("/etc/apparmor.d/lsusb")]
        );
        assert_eq!(
            apparmor_profile_path_candidates("/usr/sbin/cupsd"),
            vec![
                PathBuf::from("/etc/apparmor.d/usr.sbin.cupsd"),
                PathBuf::from("/etc/apparmor.d/cupsd"),
            ]
        );
    }

    #[test]
    fn apparmor_proc_pid_names_are_stable_in_summary_and_fingerprint() {
        let a = "May 01 03:30:42 nucat kernel: audit: type=1400 audit(1777591842.603:1): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"snap.telegram-desktop.telegram-desktop\" name=\"/proc/4232/mountinfo\" pid=4232 comm=\"snapctl\" requested_mask=\"r\" denied_mask=\"r\" fsuid=1000 ouid=1000";
        let b = "May 01 03:30:43 nucat kernel: audit: type=1400 audit(1777591843.603:2): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"snap.telegram-desktop.telegram-desktop\" name=\"/proc/213534/mountinfo\" pid=213534 comm=\"snapctl\" requested_mask=\"r\" denied_mask=\"r\" fsuid=1000 ouid=1000";
        let first = apparmor_finding_from_kernel_line(a).expect("AppArmor finding should parse");
        let second = apparmor_finding_from_kernel_line(b).expect("AppArmor finding should parse");

        assert_eq!(
            first.summary,
            "AppArmor denied snap.telegram-desktop.telegram-desktop via snapctl: open /proc/<pid>/mountinfo"
        );
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(
            stable_apparmor_denial_name("/proc/213534/mountinfo"),
            "/proc/<pid>/mountinfo"
        );
        assert_eq!(
            stable_apparmor_denial_name(
                "/home/kom/snap/telegram-desktop/6934/.local/share/TelegramDesktop/tdata/user_data/cache/0/07/6286595C8BA9"
            ),
            "$SNAP_USER_DATA/TelegramDesktop/tdata/user_data/cache/<entry>"
        );
    }

    #[test]
    fn normalize_stuck_process_target_name_collapses_kworker_slots() {
        assert_eq!(
            normalize_stuck_process_target_name("kworker/u33:2+i915_flip"),
            "kworker+i915_flip"
        );
        assert_eq!(
            normalize_stuck_process_target_name("kworker/0:1-events"),
            "kworker"
        );
        assert_eq!(normalize_stuck_process_target_name("postgres"), "postgres");
    }

    #[test]
    fn kernel_thread_package_name_uses_running_kernel_image() {
        let status = "\
Name:\tkswapd0\n\
State:\tD (disk sleep)\n\
Kthread:\t1\n";
        assert_eq!(
            kernel_thread_package_name(status, None, "kswapd0"),
            Some(current_kernel_image_package_name())
        );
        assert_eq!(
            kernel_thread_package_name("", None, "irq/138-rmi4_smbus"),
            Some(current_kernel_image_package_name())
        );
    }

    #[test]
    fn user_process_without_executable_is_not_treated_as_kernel_thread() {
        let status = "\
Name:\trg\n\
State:\tD (disk sleep)\n\
Kthread:\t0\n";
        assert_eq!(kernel_thread_package_name(status, None, "rg"), None);
    }

    #[test]
    fn stuck_process_snapshot_must_still_be_uninterruptible() {
        assert!(process_state_is_uninterruptible("D (disk sleep)"));
        assert!(!process_state_is_uninterruptible("I (idle)"));
        assert!(!process_state_is_uninterruptible("R (running)"));
    }

    #[test]
    fn stuck_process_fingerprint_ignores_kworker_slot_noise() {
        let base_investigation = StuckProcessInvestigationSummary {
            sampled_pid: 42,
            sampled_pid_count: 1,
            sampled_pids: vec![42],
            command_line: None,
            executable: None,
            process_state: Some("D".to_string()),
            runtime_seconds: 900,
            wchan: Some("drm_atomic_helper_wait_for_flip_done".to_string()),
            cwd: None,
            root: None,
            fd_targets: Vec::new(),
            io_excerpt: None,
            status_excerpt: None,
            sched_excerpt: None,
            stack_excerpt: Some("drm_atomic_helper_wait_for_flip_done\n__schedule".to_string()),
            hypothesis: RunawayHypothesis {
                classification: "unknown-uninterruptible-wait".to_string(),
                confidence: 0.5,
                explanation: "kernel worker is blocked in flip wait".to_string(),
            },
            storage_wait: None,
            likely_external_root_cause: false,
            raw_artifacts: BTreeMap::new(),
            package_metadata: None,
        };
        let a = StuckProcessGroup {
            name: "kworker+i915_flip".to_string(),
            executable: None,
            package_name: None,
            pids: vec![1001],
            sample_pid: 1001,
            sample_runtime_seconds: 900,
            comm: "kworker/u33:0+i915_flip".to_string(),
        };
        let b = StuckProcessGroup {
            name: "kworker+i915_flip".to_string(),
            executable: None,
            package_name: None,
            pids: vec![1002],
            sample_pid: 1002,
            sample_runtime_seconds: 1800,
            comm: "kworker/u33:3+i915_flip".to_string(),
        };

        let summary = super::stuck_process_investigation_summary_line(&a, &base_investigation);
        assert!(summary.contains("observed 1 process(es) in `D` state"));
        assert!(summary.contains("sampled process was 900s old at capture"));
        assert_eq!(
            stuck_process_source_fingerprint(&a),
            stuck_process_source_fingerprint(&b)
        );
        assert_eq!(
            stuck_process_investigation_fingerprint(&a, &base_investigation),
            stuck_process_investigation_fingerprint(&b, &base_investigation)
        );
    }

    #[test]
    fn merged_kernel_log_streams_dedupe_and_preserve_order() {
        let mut lines = Vec::new();
        let mut seen = BTreeSet::new();
        extend_unique_log_lines(&mut lines, &mut seen, "a\nb\n");
        extend_unique_log_lines(&mut lines, &mut seen, "b\nc\n");
        assert_eq!(lines, vec!["a", "b", "c"]);
    }

    #[test]
    fn low_signal_kernel_warning_filters_show_signal_callback_spam() {
        assert!(is_low_signal_kernel_warning(
            "Mar 29 14:50:11 nucat kernel: show_signal_msg: 666 callbacks suppressed"
        ));
        assert!(is_low_signal_kernel_warning(
            "Mar 29 12:41:59 nucat kernel: show_signal: 666 callbacks suppressed"
        ));
    }

    #[test]
    fn low_signal_kernel_warning_filters_register_dump_lines() {
        assert!(is_low_signal_kernel_warning(
            "сак 29 23:54:45 nucat kernel: RIP: 0033:0x7fbe387eee62"
        ));
        assert!(is_low_signal_kernel_warning(
            "сак 29 23:54:45 nucat kernel: R10: 0000000000000000 R11: 0000000000000202 R12: 00005636e34924f0"
        ));
    }

    #[test]
    fn low_signal_kernel_warning_filters_trace_context_lines() {
        assert!(is_low_signal_kernel_warning(
            "кра 05 22:52:25 nucat kernel: ---[ end trace 0000000000000000 ]---"
        ));
        assert!(is_low_signal_kernel_warning(
            "кра 05 22:52:25 nucat kernel:  </TASK>"
        ));
        assert!(is_low_signal_kernel_warning(
            "кра 05 22:52:25 nucat kernel: Code: 88 4c 8b 45 80 <0f> 85 ce fe ff ff"
        ));
        assert!(is_low_signal_kernel_warning(
            "кра 05 22:35:35 nucat kernel:  ? do_syscall_64+0xbe/0x600"
        ));
        assert!(is_low_signal_kernel_warning(
            "кра 05 22:35:35 nucat kernel:  drm_release+0x5c/0xe0 [drm]"
        ));
    }

    #[test]
    fn kernel_warning_identity_ignores_journal_prefix() {
        assert_eq!(
            kernel_warning_identity("May 01 03:31:13 nucat kernel: VFS: Mount too revealing"),
            "VFS: Mount too revealing"
        );
        assert_eq!(
            kernel_warning_identity(
                "сак 31 23:59:49 nucat kernel: usb 1-4.2.2-port4: disabled by hub (EMI?), re-enabling..."
            ),
            "usb 1-4.2.2-port4: disabled by hub (EMI?), re-enabling..."
        );
    }

    #[test]
    fn kernel_warning_identity_stabilizes_iwlwifi_missed_beacon_counters() {
        assert_eq!(
            kernel_warning_identity(
                "мая 01 00:16:23 nucat kernel: iwlwifi 0000:04:00.0: missed_beacons:43, missed_beacons_since_rx:3"
            ),
            kernel_warning_identity(
                "мая 01 00:12:21 nucat kernel: iwlwifi 0000:04:00.0: missed_beacons:138, missed_beacons_since_rx:1"
            )
        );
        assert_eq!(
            kernel_warning_identity(
                "kernel: iwlwifi 0000:04:00.0: missed_beacons:43, missed_beacons_since_rx:3"
            ),
            "iwlwifi 0000:04:00.0: missed_beacons:<n>, missed_beacons_since_rx:<n>"
        );
    }

    #[test]
    fn kernel_warning_identity_stabilizes_usb_retry_addresses() {
        assert_eq!(
            kernel_warning_identity(
                "сак 30 19:44:05 nucat kernel: usb 1-4.2.4.1: device not accepting address 73, error -71"
            ),
            kernel_warning_identity(
                "сак 30 21:44:04 nucat kernel: usb 1-4.2.4.1: device not accepting address 122, error -71"
            )
        );
        assert_eq!(
            kernel_warning_identity(
                "kernel: usb 1-4.2.4.1: device not accepting address 73, error -71"
            ),
            "usb 1-4.2.4.1: device not accepting address <n>, error -71"
        );
    }

    #[test]
    fn kernel_warning_identity_stabilizes_i915_atomic_update_counters() {
        assert_eq!(
            kernel_warning_identity(
                "кра 30 16:45:43 nucat kernel: i915 0000:00:02.0: [drm] *ERROR* Atomic update failure on pipe A (start=685295 end=685296) time 139 us, min 2146, max 2159, scanline start 2141, end 2160"
            ),
            kernel_warning_identity(
                "кра 30 16:35:55 nucat kernel: i915 0000:00:02.0: [drm] *ERROR* Atomic update failure on pipe A (start=649999 end=650000) time 140 us, min 2146, max 2159, scanline start 2142, end 2161"
            )
        );
        assert_eq!(
            kernel_warning_identity(
                "kernel: i915 0000:00:02.0: [drm] *ERROR* Atomic update failure on pipe A (start=685295 end=685296) time 139 us"
            ),
            "i915 0000:00:02.0: [drm] *ERROR* Atomic update failure on pipe A"
        );
    }

    #[test]
    fn kernel_warning_identity_stabilizes_nouveau_fifo_channel_and_pid() {
        assert_eq!(
            kernel_warning_identity(
                "кра 24 22:39:07 nucat kernel: nouveau 0000:02:00.0: fifo: PBDMA0: 01000000 [] ch 3 [007fe80000 chrome[1572791]] subc 0 mthd 0008 data 00000000"
            ),
            kernel_warning_identity(
                "кра 24 22:30:48 nucat kernel: nouveau 0000:02:00.0: fifo: PBDMA0: 01000000 [] ch 7 [007fe81000 chrome[1564909]] subc 0 mthd 0008 data 00000000"
            )
        );
        assert_eq!(
            kernel_warning_identity(
                "kernel: nouveau 0000:02:00.0: fifo: PBDMA0: 01000000 [] ch 3 [007fe80000 chrome[1572791]] subc 0 mthd 0008 data 00000000"
            ),
            "nouveau 0000:02:00.0: fifo: PBDMA0: 01000000 [] ch <n> [<channel> chrome[<n>]] subc 0 mthd 0008 data 00000000"
        );
    }

    #[test]
    fn parses_kernel_oom_kill_events_into_structured_investigations() {
        let raw = "\
Mar 29 23:54:40 nucat kernel: Out of memory: Killed process 2415866 (element-desktop) total-vm:1464797676kB, anon-rss:204948kB, file-rss:164kB, shmem-rss:15408kB, UID:1000 pgtables:1996kB oom_score_adj:300\n\
Mar 29 23:54:40 nucat kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=user.slice,mems_allowed=0,global_oom,task_memcg=/user.slice/user-1000.slice/user@1000.service/app.slice/app-element\\x2ddesktop@1cf7c2c7954847c9a04e1e68b4e8e95b.service,task=element-desktop,pid=2415866,uid=1000\n\
Mar 29 23:54:37 nucat kernel: MainThread invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj=200\n";
        let events = parse_kernel_oom_kill_events(raw);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].process_name, "element-desktop");
        assert_eq!(events[0].pid, 2415866);
        assert_eq!(events[0].anon_rss_kb, 204948);
        assert_eq!(events[0].cgroup_target.as_deref(), Some("element-desktop"));
        assert_eq!(events[0].invoker.as_deref(), Some("MainThread"));
    }

    #[test]
    fn parses_desktop_resume_failures_into_structured_investigations() {
        let raw = "\
Mar 30 00:41:39 tinycat systemd-logind[953]: The system will suspend now!\n\
Mar 30 00:41:40 tinycat kernel: PM: suspend entry (deep)\n\
Mar 30 01:38:57 tinycat kernel: radeon 0000:01:05.0: ring 0 stalled for more than 10240msec\n\
Mar 30 01:38:57 tinycat kernel: [drm:r600_ib_test [radeon]] *ERROR* radeon: fence wait failed (-35).\n\
Mar 30 01:38:57 tinycat kernel: [drm:radeon_resume_kms [radeon]] *ERROR* ib ring test failed (-35).\n\
Mar 30 01:38:58 tinycat kernel: PM: suspend exit\n\
Mar 30 01:38:58 tinycat ksmserver[1174]: radeon: The kernel rejected CS, see dmesg for more information.\n\
Mar 30 01:38:58 tinycat plasmashell[1176]: radeon: The kernel rejected CS, see dmesg for more information.\n\
Mar 30 01:38:58 tinycat systemd-coredump[1695]: Process 853 (Xorg) of user 0 terminated abnormally with signal 7/BUS, processing...\n\
Mar 30 01:38:58 tinycat systemd-coredump[1696]: Process 1213 (kwin_x11) of user 1000 terminated abnormally with signal 7/BUS, processing...\n\
Mar 30 01:38:59 tinycat kwin_x11[1702]: qt.qpa.xcb: could not connect to display :0\n\
Mar 30 01:38:59 tinycat sddm[829]: Display server stopping...\n\
Mar 30 01:38:59 tinycat sddm[829]: Display server stopped.\n\
Mar 30 01:38:59 tinycat sddm[829]: Adding new display...\n\
Mar 30 01:39:00 tinycat sddm[829]: Failed to read display number from pipe\n\
Mar 30 01:39:00 tinycat sddm[829]: Attempt 1 starting the Display server on vt 1 failed\n";
        let event = parse_latest_desktop_resume_failure(raw).expect("desktop resume event");
        assert_eq!(event.driver, "radeon");
        assert_eq!(event.session_type, "x11");
        assert_eq!(event.display_manager, "sddm");
        assert_eq!(event.crashed_processes, vec!["Xorg", "kwin_x11"]);
        assert!(
            event
                .gpu_error_lines
                .iter()
                .any(|line| line.contains("ring 0 stalled"))
        );
        assert!(
            event
                .session_error_lines
                .iter()
                .any(|line| line.contains("Failed to read display number from pipe"))
        );
        assert_eq!(event.display_target(), "radeon X11 desktop");
        assert!(event.public_summary().contains("Xorg, kwin_x11 crashed"));
    }

    #[test]
    fn parses_desktop_graphics_session_failures_into_structured_investigations() {
        let raw = "\
Apr 03 14:00:01 nucat spectacle[1144]: libEGL warning: failed to get driver name for fd -1\n\
Apr 03 14:00:01 nucat spectacle[1144]: libEGL warning: MESA-LOADER: failed to retrieve device information\n\
Apr 03 14:00:01 nucat spectacle[1144]: QThreadStorage: entry 2 destroyed before end of thread 0x557a74f6cf70\n\
Apr 03 14:00:02 nucat dolphin[1300]: libEGL warning: failed to get driver name for fd -1\n\
Apr 03 14:00:02 nucat kate[1400]: libEGL warning: MESA-LOADER: failed to retrieve device information\n\
Apr 03 14:00:03 nucat kwin_wayland_wrapper[1500]: kwin_wayland_drm: The main thread was hanging temporarily!\n\
Apr 03 14:00:03 nucat kwin_wayland_wrapper[1500]: kwin_core: Key repeat discarded, Wayland compositor doesn't seem to be processing events fast enough!\n\
Apr 03 14:00:04 nucat systemd-coredump[1600]: Process 1144 (spectacle) of user 1000 terminated abnormally with signal 6/ABRT, processing...\n";
        let event =
            parse_desktop_graphics_session_failure(raw).expect("desktop graphics session event");
        assert_eq!(event.session_type, "wayland");
        assert_eq!(event.current_desktop, "KDE");
        assert_eq!(event.driver.as_deref(), None);
        assert_eq!(event.compositor.as_deref(), Some("kwin_wayland"));
        assert!(event.affected_apps.contains(&"spectacle".to_string()));
        assert!(event.affected_apps.contains(&"dolphin".to_string()));
        assert!(event.crashed_processes.contains(&"spectacle".to_string()));
        assert!(event.marker_kinds.contains(&"egl-mesa".to_string()));
        assert!(event.marker_kinds.contains(&"wayland-session".to_string()));
        assert_eq!(event.package_name.as_deref(), Some("kwin-wayland"));
    }

    #[test]
    fn normalizes_oom_memcg_targets_from_systemd_app_units() {
        assert_eq!(
            normalize_oom_task_memcg_target(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@22ccba5c949444b6969fe39ce4794260.service"
            ),
            Some("google-chrome".to_string())
        );
        assert_eq!(
            normalize_oom_task_memcg_target(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.yakuake-12836.scope/tab(595051).scope"
            ),
            Some("org.kde.yakuake".to_string())
        );
    }

    #[test]
    fn oom_events_do_not_blame_terminal_host_for_killed_child() {
        let event = KernelOomKillEvent {
            process_name: "codex".to_string(),
            pid: 378391,
            uid: 1000,
            total_vm_kb: 13_892_040,
            anon_rss_kb: 7_258_780,
            file_rss_kb: 8,
            shmem_rss_kb: 0,
            oom_score_adj: 200,
            constraint: Some("CONSTRAINT_NONE".to_string()),
            cpuset: Some("user.slice".to_string()),
            task_memcg: Some("/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.yakuake-6061.scope/tab(378319).scope".to_string()),
            cgroup_target: Some("org.kde.yakuake".to_string()),
            invoker: Some("ThreadPoolServi".to_string()),
            killed_line: "Out of memory: Killed process 378391 (codex)".to_string(),
            oom_kill_line: None,
            invoker_line: None,
        };

        assert_eq!(event.package_name(), None);
        assert_eq!(event.resolved_package_name(), None);
        assert!(event.public_summary().contains("codex was killed"));
        assert!(
            event
                .public_summary()
                .contains("inside terminal scope `org.kde.yakuake`")
        );
    }

    #[test]
    fn oom_cgroup_package_candidates_include_common_desktop_aliases() {
        assert_eq!(
            oom_cgroup_package_candidates("google-chrome"),
            vec![
                "google-chrome".to_string(),
                "google-chrome-stable".to_string(),
                "google-chrome-desktop".to_string(),
            ]
        );
        assert_eq!(
            oom_cgroup_package_candidates("org.kde.yakuake"),
            vec![
                "org.kde.yakuake".to_string(),
                "yakuake".to_string(),
                "org.kde.yakuake-stable".to_string(),
                "org.kde.yakuake-desktop".to_string(),
            ]
        );
        assert_eq!(
            oom_cgroup_package_candidates("slack"),
            vec![
                "slack".to_string(),
                "slack-stable".to_string(),
                "slack-desktop".to_string(),
            ]
        );
    }

    #[test]
    fn kernel_warning_candidates_extract_module_from_device_warning() {
        let line = "Mar 28 18:47:22 nucat kernel: iwlwifi 0000:04:00.0: missed_beacons:21, missed_beacons_since_rx:3";
        assert_eq!(kernel_warning_module_candidates(line), vec!["iwlwifi"]);
    }

    #[test]
    fn kernel_warning_candidates_map_nvrm_to_nvidia() {
        let line =
            "Mar 28 19:30:47 geocint kernel: NVRM: GPU 0000:3b:00.0 is already bound to nouveau.";
        assert_eq!(kernel_warning_module_candidates(line), vec!["nvidia"]);
    }

    #[test]
    fn kernel_warning_candidates_extract_bracketed_module_names() {
        let line = "Mar 28 19:17:57 geocint kernel: RIP: 0010:nvkm_gr_units+0x9/0x30 [nouveau]";
        assert_eq!(kernel_warning_module_candidates(line), vec!["nouveau"]);
    }

    #[test]
    fn kernel_module_lookup_names_include_debian_nvidia_aliases() {
        assert_eq!(
            kernel_module_lookup_names("nvidia_uvm"),
            vec!["nvidia_uvm", "nvidia-current-uvm"]
        );
        assert_eq!(
            kernel_module_lookup_names("nvidia"),
            vec!["nvidia", "nvidia-current"]
        );
    }

    #[test]
    fn kernel_module_package_hint_uses_running_kernel_image_for_in_tree_modules() {
        let path = Path::new(
            "/lib/modules/6.19.8+deb14-amd64/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.xz",
        );
        assert_eq!(
            kernel_module_package_hint(path, "iwlwifi"),
            Some("linux-image-6.19.8+deb14-amd64".to_string())
        );
    }

    #[test]
    fn kernel_module_package_hint_maps_nvidia_dkms_modules_to_nvidia_kernel_dkms() {
        let path = Path::new("/lib/modules/6.17.10+deb14-amd64/updates/dkms/nvidia-current.ko.xz");
        assert_eq!(
            kernel_module_package_hint(path, "nvidia"),
            Some("nvidia-kernel-dkms".to_string())
        );
    }

    #[test]
    fn parses_dkms_status_entries() {
        let entry = parse_dkms_status_line(
            "nvidia-current/550.163.01, 6.17.10+deb14-amd64, x86_64: installed",
        )
        .expect("dkms status line should parse");
        assert_eq!(entry.module_name, "nvidia-current");
        assert_eq!(entry.version, "550.163.01");
        assert_eq!(entry.kernel_release, "6.17.10+deb14-amd64");
        assert_eq!(entry.status, "installed");
    }

    #[test]
    fn parses_postgres_collation_mismatch_rows_from_tsv() {
        let rows = parse_postgres_collation_mismatch_rows(
            "batumarket\t2.42\t2.43\npostgres\t2.42\t2.43\nfixer\t2.43\t2.43\n",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].database_name, "batumarket");
        assert_eq!(rows[0].stored_collation_version, "2.42");
        assert_eq!(rows[0].actual_collation_version, "2.43");
        assert_eq!(rows[1].database_name, "postgres");
    }

    #[test]
    fn parses_coredump_stack_traces() {
        let raw = "\
PID: 1173642 (nl)\n\
Signal: 6 (ABRT)\n\
Timestamp: Fri 2026-02-06 04:17:30 +04\n\
Command Line: nl -ba scripts/render_longfast_animation.py\n\
Executable: /usr/bin/coreutils\n\
Storage: /var/lib/systemd/coredump/core.nl.zst (missing)\n\
Message: Process 1173642 (nl) of user 1000 dumped core.\n\
\n\
Stack trace of thread 1173642:\n\
#0  0x00007fedbc47d16c __pthread_kill_implementation (libc.so.6 + 0x9716c)\n\
#1  0x00007fedbc426702 __GI_raise (libc.so.6 + 0x40702)\n\
#2  0x000055723de68a2a n/a (/usr/bin/coreutils + 0x2c6a2a)\n\
ELF object binary architecture: AMD x86-64\n";
        let parsed = parse_coredump_info(raw).expect("stack trace should parse");
        assert_eq!(parsed.process_name.as_deref(), Some("nl"));
        assert_eq!(parsed.executable.as_deref(), Some("/usr/bin/coreutils"));
        assert_eq!(parsed.primary_stack.len(), 3);
        assert_eq!(
            parsed.primary_stack[0],
            "__pthread_kill_implementation [libc.so.6]"
        );
        assert_eq!(parsed.useful_stack_frame_count, 3);
    }

    #[test]
    fn coredump_debugger_arguments_request_full_backtraces() {
        let args = coredump_debugger_arguments();
        assert!(args.contains("thread apply all bt full"));
        assert!(args.contains("set print frame-arguments all"));
        assert!(args.contains("info sharedlibrary"));
    }

    #[test]
    fn coredump_debugger_output_truncates_on_char_boundary() {
        let (short, short_truncated) = truncate_for_json_field("abc", 10);
        assert_eq!(short, "abc");
        assert!(!short_truncated);

        let (long, long_truncated) = truncate_for_json_field("aébcdef", 3);
        assert!(long.starts_with("aé"));
        assert!(long.contains("truncated by Fixer"));
        assert!(long_truncated);
    }

    #[test]
    fn coredump_debugger_capture_is_limited_to_recent_small_present_cores() {
        let now = Utc::now().timestamp_micros();
        assert!(
            coredump_debugger_skip_reason(&json!({
                "corefile": "present",
                "size": 1024,
                "time": now,
            }))
            .is_none()
        );

        let old = coredump_debugger_skip_reason(&json!({
            "corefile": "present",
            "size": 1024,
            "time": now - (2 * 60 * 60 * 1_000_000),
        }))
        .unwrap();
        assert!(old.contains("older"));

        let large = coredump_debugger_skip_reason(&json!({
            "corefile": "present",
            "size": 128 * 1024 * 1024,
            "time": now,
        }))
        .unwrap();
        assert!(large.contains("too large"));

        let missing = coredump_debugger_skip_reason(&json!({
            "corefile": "missing",
            "size": 1024,
            "time": now,
        }))
        .unwrap();
        assert!(missing.contains("not present"));
    }

    #[test]
    fn upload_opt_in_enables_richer_crash_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let mut config = FixerConfig::default();
        config.privacy.require_secondary_opt_in_for_richer_evidence = true;
        assert!(!richer_evidence_enabled(&config, &store));

        store
            .save_participation_state(&ParticipationState {
                mode: ParticipationMode::Submitter,
                richer_evidence_allowed: false,
                ..ParticipationState::default()
            })
            .unwrap();

        assert!(richer_evidence_enabled(&config, &store));
    }

    #[test]
    fn rejects_stackless_coredumps() {
        let raw = "\
PID: 3917413 (ZoomWebviewHost)\n\
Signal: 11 (SEGV)\n\
Executable: /opt/zoom/ZoomWebviewHost\n\
        Message: Process 3917413 (ZoomWebviewHost) of user 1000 dumped core.\n";
        assert!(parse_coredump_info(raw).is_none());
    }

    #[test]
    fn keeps_n_a_only_stack_traces_as_low_signal() {
        let raw = "\
PID: 3917412 (ZoomWebviewHost)\n\
Signal: 11 (SEGV)\n\
Executable: /opt/zoom/ZoomWebviewHost\n\
Message: Process 3917412 (ZoomWebviewHost) of user 1000 dumped core.\n\
\n\
Stack trace of thread 3917506:\n\
#0  0x00007efec319bdb4 n/a (n/a + 0x0)\n";
        let parsed = parse_coredump_info(raw).expect("frame-only trace should still parse");
        assert_eq!(parsed.useful_stack_frame_count, 0);
        assert_eq!(parsed.primary_stack, vec!["n/a [n/a]".to_string()]);
    }

    #[test]
    fn prefers_most_informative_thread() {
        let raw = "\
PID: 3917405 (ZoomWebviewHost)\n\
Signal: 11 (SEGV)\n\
Executable: /opt/zoom/ZoomWebviewHost\n\
Message: Process 3917405 (ZoomWebviewHost) of user 1000 dumped core.\n\
\n\
Stack trace of thread 111:\n\
#0  0x00007efec319bdb4 n/a (n/a + 0x0)\n\
\n\
Stack trace of thread 222:\n\
#0  0x00007efec319bdb4 n/a (/opt/zoom/cef/libcef.so + 0x8d9bdb4)\n\
#1  0x00007efeb824b830 __restore_rt (/usr/lib/x86_64-linux-gnu/libc.so.6 + 0x40830)\n";
        let parsed = parse_coredump_info(raw).expect("informative thread should be selected");
        assert_eq!(parsed.stack_thread_count, 2);
        assert_eq!(parsed.total_stack_frame_count, 3);
        assert_eq!(parsed.useful_stack_frame_count, 2);
        assert_eq!(parsed.primary_stack[0], "n/a [/opt/zoom/cef/libcef.so]");
    }

    #[test]
    fn prioritize_coredumps_prefers_desktop_shells_over_helper_noise() {
        let events = vec![
            json!({"pid": 1, "time": 100, "exe": "/usr/lib/x86_64-linux-gnu/libexec/drkonqi", "comm": "drkonqi"}),
            json!({"pid": 2, "time": 101, "exe": "/usr/bin/plasmashell", "comm": "plasmashell"}),
            json!({"pid": 3, "time": 102, "exe": "/usr/bin/kwin_x11", "comm": "kwin_x11"}),
            json!({"pid": 4, "time": 103, "exe": "/usr/lib/x86_64-linux-gnu/libexec/drkonqi", "comm": "drkonqi"}),
        ];

        let prioritized = prioritize_coredump_events(events, 2);
        let labels = prioritized
            .iter()
            .map(|event| {
                crash_event_label(
                    crash_event_executable(event).as_deref(),
                    crash_event_process_name(event).as_deref(),
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            labels,
            vec!["kwin_x11".to_string(), "plasmashell".to_string()]
        );
    }

    #[test]
    fn prioritize_coredumps_dedupes_same_executable_to_newest_event() {
        let events = vec![
            json!({"pid": 10, "time": 100, "exe": "/usr/bin/plasmashell", "comm": "plasmashell"}),
            json!({"pid": 11, "time": 200, "exe": "/usr/bin/plasmashell", "comm": "plasmashell"}),
            json!({"pid": 12, "time": 150, "exe": "/usr/bin/kded6", "comm": "kded6"}),
        ];

        let prioritized = prioritize_coredump_events(events, 2);
        assert_eq!(prioritized.len(), 2);
        assert_eq!(prioritized[0].get("pid").and_then(Value::as_i64), Some(11));
        assert_eq!(prioritized[1].get("pid").and_then(Value::as_i64), Some(12));
    }

    #[test]
    fn one_runaway_loop_keeps_one_identity_across_samples() {
        let target = PopularBinaryProfile {
            name: "sshd-auth".to_string(),
            path: PathBuf::from("/usr/sbin/sshd"),
            package_name: Some("openssh-server".to_string()),
            process_count: 4,
            total_cpu_percent: 41.0,
            max_cpu_percent: 22.5,
        };
        let syscalls = vec![RunawaySyscallStat {
            name: "clock_nanosleep".to_string(),
            count: 120,
        }];
        let sequence = vec!["clock_nanosleep".to_string(), "futex".to_string()];
        let timer_churn = RunawayHypothesis {
            classification: "timer-churn".to_string(),
            confidence: 0.7,
            explanation: "repeated short sleeps".to_string(),
        };
        let clusters = vec![RunawayFrameCluster {
            signature: "sshd-auth:wait".to_string(),
            thread_count: 2,
            frames: vec!["ppoll".to_string()],
        }];

        // Two profiles of the same loop land on different kernel frames --
        // apparmor_socket_recvmsg one cycle, dequeue_task_fair the next. The
        // frame is not part of the identity, so this stays one investigation.
        let first =
            runaway_investigation_fingerprint(&target, &syscalls, &sequence, &timer_churn, &clusters);
        let second =
            runaway_investigation_fingerprint(&target, &syscalls, &sequence, &timer_churn, &clusters);
        assert_eq!(first, second);

        let busy_poll = RunawayHypothesis {
            classification: "busy-poll".to_string(),
            ..timer_churn.clone()
        };
        assert_ne!(
            first,
            runaway_investigation_fingerprint(&target, &syscalls, &sequence, &busy_poll, &clusters)
        );
    }

    #[test]
    fn selects_the_process_that_contributed_the_hot_samples() {
        let samples = "101 9000 aa other_function\n404 50 bb hot symbol\n202 80 bc hot symbol\n404 40 bd hot symbol";
        assert_eq!(super::hot_path_owner(samples, "hot symbol"), Some(404));
        assert_eq!(super::hot_path_owner(samples, "unresolved offset"), None);
        assert_eq!(super::hot_path_owner("404 10 ab [unknown]", "resolved"), Some(404));
        assert_eq!(super::hot_path_owner("", "symbol"), None);
    }

    #[test]
    fn uses_installed_metadata_from_the_sampled_package_database() {
        let one = "Package: xsltproc\nStatus: hold ok installed\nArchitecture: amd64\nSource: libxslt (1.1.34)\nVersion: 1.1.34-1";
        let two = one.replace("amd64", "arm64");
        let both = format!("{one}\n\n{two}");
        let metadata = super::package_metadata_from_status("xsltproc:amd64", &both).unwrap();
        assert_eq!(metadata.source_package.as_deref(), Some("libxslt"));
        assert_eq!(metadata.installed_version.as_deref(), Some("1.1.34-1"));
        assert!(metadata.candidate_version.is_none());
        assert!(super::package_metadata_from_status("xsltproc", &both).is_none());
        assert!(super::package_metadata_from_status("xsltproc", &one.replace("ok installed", "ok config-files")).is_none());
        assert!(super::package_metadata_from_status("unrelated", one).is_none());
    }

    #[test]
    fn perf_report_parser_extracts_hot_paths_for_profiled_binary() {
        let report = "\
  37.42% \x1fFS API TIMER\x1flibc.so.6  \x1f[.] memcpy   \x1f-    -\n\
26.00% memcpy\x1fimport rows\x1f0x7fff\x1fmain\n\
  18.10%\x1fchrome\x1fchrome\x1f[.] Blink::run\n\
";
        let target = PopularBinaryProfile {
            name: "chrome".to_string(),
            path: PathBuf::from("/opt/google/chrome/chrome"),
            package_name: Some("google-chrome-stable".to_string()),
            process_count: 9,
            total_cpu_percent: 23.4,
            max_cpu_percent: 19.8,
        };
        let mut dso_paths = HashMap::new();
        dso_paths.insert(
            "chrome".to_string(),
            PathBuf::from("/opt/google/chrome/chrome"),
        );
        dso_paths.insert(
            "libc.so.6".to_string(),
            PathBuf::from("/usr/lib/x86_64-linux-gnu/libc.so.6"),
        );

        let hot_paths = parse_perf_hot_paths(report, &target, &dso_paths);
        assert_eq!(hot_paths.len(), 2);
        assert_eq!(hot_paths[0].comm, "FS API TIMER");
        assert_eq!(hot_paths[0].symbol, "memcpy");
        assert_eq!(hot_paths[0].callchain, ["memcpy", "import rows", "[unknown]", "main"]);
        assert!(hot_paths[1].callchain.is_empty());
        assert!(serde_json::to_value(&hot_paths[0]).unwrap().get("callchain").is_none());
        assert_eq!(
            hot_paths[0].dso_path.as_deref(),
            Some(Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6"))
        );
        assert_eq!(hot_paths[1].symbol, "Blink::run");
        assert_eq!(
            hot_paths[1].dso_path.as_deref(),
            Some(Path::new("/opt/google/chrome/chrome"))
        );
    }

    #[test]
    fn perf_report_parser_does_not_blame_target_package_for_local_dso() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("audio-worker");
        let dso_path = repo
            .join(".venv")
            .join("lib")
            .join("python3.13")
            .join("site-packages")
            .join("numpy.libs")
            .join("libopenblas test.so");
        fs::create_dir_all(dso_path.parent().unwrap()).unwrap();
        fs::write(
            repo.join("pyproject.toml"),
            "[project]\nname = \"audio-worker\"\n",
        )
        .unwrap();
        fs::write(&dso_path, "").unwrap();
        Command::new("git")
            .args(["init"])
            .arg(&repo)
            .output()
            .unwrap();
        let report = "  12.99%\x1fhome-audio-mesh\x1flibopenblas test.so\x1f[.] blas_thread_server\n";
        let target = PopularBinaryProfile {
            name: "python3.13".to_string(),
            path: PathBuf::from("/usr/bin/python3.13"),
            package_name: Some("python3.13-minimal".to_string()),
            process_count: 1,
            total_cpu_percent: 12.99,
            max_cpu_percent: 12.99,
        };
        let mut dso_paths = HashMap::new();
        dso_paths.insert("libopenblas test.so".to_string(), dso_path.clone());

        let hot_paths = parse_perf_hot_paths(report, &target, &dso_paths);

        assert_eq!(hot_paths.len(), 1);
        assert_eq!(hot_paths[0].package_name, None);
        assert_eq!(hot_paths[0].dso_path.as_deref(), Some(dso_path.as_path()));
        let source_hint = hot_paths[0]
            .source_hint
            .as_ref()
            .expect("local DSO should retain its repo source");
        assert_eq!(source_hint.source_kind, "local-perf-dso-repo");
        assert_eq!(source_hint.source_name, "audio-worker");
        assert_eq!(source_hint.source_repo_path, maybe_canonicalize(&repo));
    }

    #[test]
    fn git_repo_root_falls_back_to_filesystem_marker() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("source-tree");
        let nested = repo.join(".venv").join("lib").join("python3.13");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&nested).unwrap();

        let root = git_repo_root_for_path(&nested).expect("git marker should identify repo root");

        assert_eq!(root, maybe_canonicalize(&repo));
    }

    #[test]
    fn perf_report_parser_keeps_target_package_for_target_binary_dso() {
        let report = "  18.10%\x1fpython3.13\x1fpython3.13\x1f[.] _PyEval_EvalFrameDefault\n";
        let target = PopularBinaryProfile {
            name: "python3.13".to_string(),
            path: PathBuf::from("/usr/bin/python3.13"),
            package_name: Some("python3.13-minimal".to_string()),
            process_count: 1,
            total_cpu_percent: 18.10,
            max_cpu_percent: 18.10,
        };
        let mut dso_paths = HashMap::new();
        dso_paths.insert(
            "python3.13".to_string(),
            PathBuf::from("/usr/bin/python3.13"),
        );

        let hot_paths = parse_perf_hot_paths(report, &target, &dso_paths);

        assert_eq!(hot_paths.len(), 1);
        assert_eq!(
            hot_paths[0].package_name.as_deref(),
            Some("python3.13-minimal")
        );
        assert!(hot_paths[0].source_hint.is_none());
    }

    #[test]
    fn perf_report_parser_symbolizes_raw_dso_offsets() {
        let Some(object_path) = std::env::current_exe().ok() else {
            return;
        };
        let Some(symbol_offset) = first_addr2line_resolvable_symbol_offset(&object_path) else {
            return;
        };
        let report = format!("  12.50%\x1ffixer\x1ffixer-tests\x1f[.] 0x{symbol_offset:016x}\n");
        let target = PopularBinaryProfile {
            name: "fixer".to_string(),
            path: object_path.clone(),
            package_name: Some("fixer".to_string()),
            process_count: 1,
            total_cpu_percent: 12.5,
            max_cpu_percent: 12.5,
        };
        let mut dso_paths = HashMap::new();
        dso_paths.insert("fixer-tests".to_string(), object_path);

        let hot_paths = parse_perf_hot_paths(&report, &target, &dso_paths);

        assert_eq!(hot_paths.len(), 1);
        assert_ne!(hot_paths[0].symbol, "unresolved offset");
    }

    #[test]
    fn perf_report_parser_symbolizes_stripped_go_offsets() {
        if !command_exists("go") || !command_exists("strip") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("main.go");
        fs::write(
            &source_path,
            "package main\nfunc hotspot() {}\nfunc main() { hotspot() }\n",
        )
        .unwrap();
        let binary_path = dir.path().join("go-hotspot");
        let build = Command::new("go")
            .args(["build", "-o"])
            .arg(&binary_path)
            .arg(&source_path)
            .output()
            .unwrap();
        if !build.status.success() {
            return;
        }
        let nm = Command::new("go")
            .args(["tool", "nm"])
            .arg(&binary_path)
            .output()
            .unwrap();
        if !nm.status.success() {
            return;
        }
        let Some(symbol_offset) = String::from_utf8_lossy(&nm.stdout)
            .lines()
            .find_map(|line| {
                let parts = line.split_whitespace().collect::<Vec<_>>();
                if parts.len() < 3 || parts[2] != "main.main" {
                    return None;
                }
                u64::from_str_radix(parts[0], 16).ok()
            })
        else {
            return;
        };
        let strip = Command::new("strip")
            .arg("-s")
            .arg(&binary_path)
            .output()
            .unwrap();
        if !strip.status.success() {
            return;
        }
        let report = format!("  12.50%\x1fgo-hotspot\x1fgo-hotspot\x1f[.] 0x{symbol_offset:016x}\n");
        let target = PopularBinaryProfile {
            name: "go-hotspot".to_string(),
            path: binary_path.clone(),
            package_name: None,
            process_count: 1,
            total_cpu_percent: 12.5,
            max_cpu_percent: 12.5,
        };
        let mut dso_paths = HashMap::new();
        dso_paths.insert("go-hotspot".to_string(), binary_path);

        let hot_paths = parse_perf_hot_paths(&report, &target, &dso_paths);

        assert_eq!(hot_paths.len(), 1);
        assert_ne!(hot_paths[0].symbol, "unresolved offset");
        assert!(hot_paths[0].symbol.contains("main.main"));
    }

    fn first_addr2line_resolvable_symbol_offset(object_path: &Path) -> Option<u64> {
        let nm_output = Command::new("nm")
            .args(["-n"])
            .arg(object_path)
            .output()
            .ok()?;
        if !nm_output.status.success() {
            return None;
        }
        String::from_utf8_lossy(&nm_output.stdout)
            .lines()
            .filter_map(|line| {
                let parts = line.split_whitespace().collect::<Vec<_>>();
                if parts.len() < 3 || !matches!(parts[1], "T" | "t") {
                    return None;
                }
                let offset = u64::from_str_radix(parts[0], 16).ok()?;
                super::symbol_from_addr2line(object_path, offset).map(|_| offset)
            })
            .find(|offset| *offset > 0)
    }

    #[test]
    fn profile_candidates_skip_fixer_binaries_and_zero_counts() {
        assert!(!is_profile_candidate(&PopularBinaryProfile {
            name: "fixerd".to_string(),
            path: PathBuf::from("/usr/bin/fixerd"),
            package_name: Some("fixer".to_string()),
            process_count: 1,
            total_cpu_percent: 1.0,
            max_cpu_percent: 1.0,
        }));
        assert!(!is_profile_candidate(&PopularBinaryProfile {
            name: "codex".to_string(),
            path: PathBuf::from("/home/kom/.codex/bin/codex"),
            package_name: None,
            process_count: 1,
            total_cpu_percent: 8.0,
            max_cpu_percent: 8.0,
        }));
        assert!(!is_profile_candidate(&PopularBinaryProfile {
            name: "firefox".to_string(),
            path: PathBuf::from("/usr/bin/firefox"),
            package_name: Some("firefox-esr".to_string()),
            process_count: 0,
            total_cpu_percent: 0.0,
            max_cpu_percent: 0.0,
        }));
        assert!(is_profile_candidate(&PopularBinaryProfile {
            name: "firefox".to_string(),
            path: PathBuf::from("/usr/bin/firefox"),
            package_name: Some("firefox-esr".to_string()),
            process_count: 3,
            total_cpu_percent: 15.0,
            max_cpu_percent: 15.0,
        }));
    }

    #[test]
    fn safe_perf_name_normalizes_binary_names() {
        assert_eq!(
            safe_perf_name("google-chrome-stable"),
            "google-chrome-stable"
        );
        assert_eq!(safe_perf_name("code - oss"), "code---oss");
    }

    #[test]
    fn normalize_perf_symbol_trims_trailing_perf_source_markers() {
        assert_eq!(normalize_perf_symbol("memcpy - -"), "memcpy");
        assert_eq!(
            normalize_perf_symbol("std::__foo<int> - - - -"),
            "std::__foo<int>"
        );
    }

    #[test]
    fn normalize_perf_symbol_collapses_raw_offsets() {
        assert_eq!(
            normalize_perf_symbol("0x000000000017c318"),
            "unresolved offset"
        );
        assert_eq!(
            normalize_perf_symbol("(deleted) [.] 0x00000000003c23ce"),
            "unresolved offset"
        );
        assert_eq!(
            normalize_perf_symbol("tid 1310 [.] 0x000071d33b3f2f00"),
            "unresolved offset"
        );
        assert_eq!(
            normalize_perf_symbol("codex (deleted) [.] 0x00000000014a11a1"),
            "unresolved offset"
        );
    }

    #[test]
    fn package_lookup_path_strips_deleted_executable_marker() {
        assert_eq!(
            package_lookup_path(Path::new("/usr/bin/containerd-shim-runc-v2 (deleted)")),
            PathBuf::from("/usr/bin/containerd-shim-runc-v2")
        );
        assert_eq!(
            package_lookup_path(Path::new("(deleted) /usr/bin/codex")),
            PathBuf::from("/usr/bin/codex")
        );
        assert_eq!(
            package_lookup_path(Path::new("/usr/bin/bash")),
            PathBuf::from("/usr/bin/bash")
        );
    }

    #[test]
    fn package_lookup_candidates_skip_non_dpkg_local_paths() {
        assert!(!package_lookup_path_is_dpkg_candidate(Path::new(
            "/usr/local/bin/ollama"
        )));
        assert!(!package_lookup_path_is_dpkg_candidate(Path::new(
            "/home/kom/.local/bin/tool"
        )));
        assert!(!package_lookup_path_is_dpkg_candidate(Path::new(
            "/run/user/1000/app"
        )));
        assert!(package_lookup_path_is_dpkg_candidate(Path::new(
            "/usr/bin/bash"
        )));
        assert!(package_lookup_path_is_dpkg_candidate(Path::new(
            "/opt/google/chrome/chrome"
        )));
    }

    #[test]
    fn package_status_detects_obsolete_conffiles() {
        let status = "\
Package: apparmor
Status: install ok installed
Conffiles:
 /etc/apparmor.d/lsb_release e658932af849b5084d780d69b792d6f6
 /etc/apparmor.d/lsusb e0b2a40a7f321065a99a684f576f598a obsolete
 /etc/apparmor.d/lsblk abb3e20c7baecf2177b3b72b0e1a3409 obsolete
Description: user-space parser utility for AppArmor
";

        assert!(super::package_status_marks_obsolete_conffile(
            status,
            Path::new("/etc/apparmor.d/lsusb")
        ));
        assert!(!super::package_status_marks_obsolete_conffile(
            status,
            Path::new("/etc/apparmor.d/lsb_release")
        ));
        assert!(!super::package_status_marks_obsolete_conffile(
            status,
            Path::new("/etc/apparmor.d/not-present")
        ));
    }

    #[test]
    fn parses_strace_syscall_names_with_attached_pid_prefixes() {
        assert_eq!(
            parse_strace_syscall_name(
                "[pid 12454] 12:00:01.123456 recvmsg(8, 0x7ffc, 0) = 48 <0.000012>"
            ),
            Some("recvmsg".to_string())
        );
        assert_eq!(
            parse_strace_syscall_name(
                "2047604 18:19:19.100524 clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, {tv_sec=1, tv_nsec=2}, NULL) = 0 <0.432673>"
            ),
            Some("clock_nanosleep".to_string())
        );
        assert_eq!(
            parse_strace_syscall_name(
                "12:00:01.123456 ppoll([{fd=8, events=POLLIN}], 1, NULL, NULL, 8) = 1 <0.000010>"
            ),
            Some("ppoll".to_string())
        );
    }

    #[test]
    fn counts_syscall_entries_once_across_resumed_lines() {
        let lines = [
            "17 12:00:00.000010 newfstatat(AT_FDCWD, ... <unfinished ...>",
            "[pid 18] 12:00:00.000012 read(3, ..., 8) = 8 <0.000001>",
            "17 12:00:00.000014 <... newfstatat resumed>, 0x7ffd94a23de0, 0) = -1 ENOENT (No such file or directory) <0.000004>",
            "17 12:00:00.000020 +++ killed by SIGTERM (Terminated) +++",
        ].map(str::to_string);
        assert_eq!(
            super::parse_strace_syscall_names(&lines),
            ["newfstatat", "read"]
        );
    }

    #[test]
    fn blocking_packagekit_poll_sample_is_not_a_busy_loop() {
        let lines = [
            "103 20:34:07.532519 ppoll([], 0, NULL, NULL, 8 <unfinished ...>",
            "102 20:34:07.533475 ppoll([], 0, NULL, NULL, 8 <unfinished ...>",
            "101 20:34:07.533495 futex(0x1234, FUTEX_WAIT_PRIVATE, 1, NULL <unfinished ...>",
            "100 20:34:07.533504 ppoll([], 0, {tv_sec=0, tv_nsec=192424511}, NULL, 8) = 0 (Timeout) <0.192693>",
            "100 20:34:07.726312 ppoll([], 0, {tv_sec=4, tv_nsec=998526000}, NULL, 8",
        ].map(str::to_string);
        let top = summarize_top_syscalls(&super::parse_strace_syscall_names(&lines));
        let timing = super::syscall_timing(&lines);
        assert_eq!(timing.poll.completed_calls, 1);
        assert_eq!(timing.poll.longest_wait_us, 192693);
        assert_eq!(timing.poll.longest_fast_streak, 0);
        let hypothesis = classify_runaway_loop(&lines, &timing, &top, &[], None);
        assert_eq!(hypothesis.classification, "unknown-userspace-loop");
    }

    #[test]
    fn busy_poll_requires_a_burst_on_one_thread() {
        let lines = [
            "11 12:00:00.000010 poll([], 0, 0) = 0 (Timeout) <0.000009>",
            "12 12:00:00.000020 poll([], 0, 0) = 0 (Timeout) <0.000009>",
            "11 12:00:00.200030 poll([], 0, 0) = 0 (Timeout) <0.000009>",
            "11 12:00:00.200042 poll([], 0, 0 <unfinished ...>",
            "[pid 11] 12:00:00.200050 <... poll resumed>) = 0 (Timeout) <0.000008>",
            "11 12:00:00.200070 poll([], 0, 0) = 0 (Timeout) <0.000009>",
        ].map(str::to_string);
        let top = summarize_top_syscalls(&super::parse_strace_syscall_names(&lines));
        let classify = |lines: &[String]| {
            classify_runaway_loop(lines, &super::syscall_timing(lines), &top, &[], None).classification
        };
        assert_eq!(super::syscall_timing(&lines).poll.longest_fast_streak, 3);
        assert_eq!(classify(&lines), "unknown-userspace-loop");

        let mut spinning: Vec<_> = (0..31)
            .map(|i| format!("11 12:00:01.{:06} poll([], 0, 0) = 0 (Timeout) <0.000009>", i * 100))
            .collect();
        spinning.push("11 12:00:01.003100 poll([], 0, 0 <unfinished ...>".into());
        spinning.push("12 12:00:01.003300 poll([], 0, 0) = 0 (Timeout) <0.000009>".into());
        spinning.push("11 12:00:01.004050 <... poll resumed>) = 0 (Timeout) <0.000950>".into());
        assert_eq!(classify(&spinning), "busy-poll");
    }

    #[test]
    fn ranks_in_git_fetch_report_are_not_socket_retry_evidence() {
        let top = [("mmap", 776), ("read", 593), ("munmap", 503), ("rt_sigaction", 464),
                   ("open", 211), ("recvfrom", 157)]
            .map(|(name, count)| RunawaySyscallStat { name: name.into(), count });
        let lines: Vec<_> = (0..40)
            .map(|i| format!("7 12:00:00.{:06} recvfrom(3, ..., 16, 0, NULL, NULL) = 16 <0.000010>", i * 100))
            .collect();
        let outcome = classify_runaway_loop(&lines, &super::syscall_timing(&lines), &top, &[], None);
        assert_ne!(outcome.classification, "socket-churn");
    }

    #[test]
    fn socket_retry_evidence_requires_a_burst_of_errors_on_one_thread() {
        let error = |tid, us| format!(
            "{tid} 12:00:00.{us:06} recvfrom(3, ..., 1, 0, NULL, NULL) = -1 EAGAIN (Resource temporarily unavailable) <0.000010>"
        );
        let mut lines: Vec<_> = (0..31).map(|i| error(7, i * 100)).collect();
        lines.push(error(8, 3100));
        lines.push("7 12:00:00.003200 recvfrom(3, ... <unfinished ...>".into());
        lines.push("7 12:00:00.003250 <... recvfrom resumed>, NULL) = -1 EAGAIN (Resource temporarily unavailable) <0.000050>".into());
        let classify = |lines: &[String]| {
            let timing = super::syscall_timing(lines);
            let result = classify_runaway_loop(lines, &timing, &[], &[], None);
            (timing.socket_retry.longest_fast_streak, result.classification)
        };
        assert_eq!(classify(&lines[..32]).0, 31);
        assert_eq!(classify(&lines), (32, "socket-churn".into()));

        lines[16] = r#"7 12:00:00.001600 recvfrom(3, ") = -1 EAGAIN", 16, 0, NULL, NULL) = 12 <0.000010>"#.into();
        assert_eq!(classify(&lines).0, 16);
        let slow: Vec<_> = (0..40).map(|i| error(7, i * 2000)).collect();
        assert_eq!(classify(&slow).0, 1);
    }

    #[test]
    fn identifies_repeated_syscall_sequence() {
        let syscalls = ["recvmsg", "sendmsg", "ppoll", "recvmsg", "sendmsg", "ppoll"]
            .map(str::to_string);
        assert_eq!(dominant_syscall_sequence(&syscalls), ["recvmsg", "sendmsg", "ppoll"]);
    }

    #[test]
    fn a_dbus_reference_does_not_prove_a_spinning_event_loop() {
        let lines = [
            "12:00:00.000001 newfstatat(AT_FDCWD, \"/run/dbus\", ...) = 0 <0.000010>",
            "12:00:00.000100 ppoll([], 0, NULL, NULL, 8) = 0 (Timeout) <1.000000>",
        ].map(str::to_string);
        let top = summarize_top_syscalls(&super::parse_strace_syscall_names(&lines));
        let timing = super::syscall_timing(&lines);
        for symbol in ["CppDeallocPtr<Configuration*>", "QDBusConnection::send"] {
            let result = classify_runaway_loop(&lines, &timing, &top, &[symbol.into()], None);
            assert_ne!(result.classification, "dbus-spin");
        }
    }

    #[test]
    fn classifies_dbus_spin_from_timed_poll_burst_and_hot_symbol() {
        let lines: Vec<_> = (0..32)
            .map(|i| format!("11 12:00:00.{:06} poll([], 0, 0) = 0 (Timeout) <0.000010>", i * 100))
            .collect();
        let timing = super::syscall_timing(&lines);
        let top = summarize_top_syscalls(&super::parse_strace_syscall_names(&lines));
        let classify = |symbol: &str| {
            classify_runaway_loop(&lines, &timing, &top, &[symbol.into()], None).classification
        };
        assert_eq!(classify("QDBusConnection::send"), "dbus-spin");
        assert_eq!(classify("sd_bus_process"), "dbus-spin");
        assert_eq!(classify("CppDeallocPtr<Configuration*>"), "busy-poll");
    }

    #[test]
    fn classifies_missing_file_retry_loops() {
        let syscalls = vec![
            "openat".to_string(),
            "statx".to_string(),
            "openat".to_string(),
            "statx".to_string(),
        ];
        let top_syscalls = summarize_top_syscalls(&syscalls);
        let hypothesis = classify_runaway_loop(
            &[
                "12:00:01 openat(AT_FDCWD, \"/tmp/missing\", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000009>".to_string(),
                "12:00:01 statx(AT_FDCWD, \"/tmp/missing\", 0, STATX_ALL, 0x7fff) = -1 ENOENT (No such file or directory) <0.000008>".to_string(),
            ],
            &super::SyscallTiming::default(),
            &top_syscalls,
            &[],
            None,
        );
        assert_eq!(hypothesis.classification, "file-not-found-retry");
        assert!(hypothesis.confidence > 0.8);
    }

    #[test]
    fn parses_perl_command_line_hints_without_inline_code() {
        let mut scripts = Vec::new();
        let mut includes = Vec::new();
        let mut modules = Vec::new();
        let mut options = Vec::new();

        parse_perl_command_line_hints(
            "/usr/bin/perl -Ilib -MTime::HiRes=time -w ./worker.pl --queue hot",
            &mut scripts,
            &mut includes,
            &mut modules,
            &mut options,
        );

        assert_eq!(scripts, vec!["./worker.pl"]);
        assert_eq!(includes, vec!["lib"]);
        assert_eq!(modules, vec!["Time::HiRes=time"]);
        assert_eq!(options, vec!["-w"]);

        let mut scripts = Vec::new();
        let mut includes = Vec::new();
        let mut modules = Vec::new();
        let mut options = Vec::new();
        parse_perl_command_line_hints(
            "/usr/bin/perl -E 'say secret'",
            &mut scripts,
            &mut includes,
            &mut modules,
            &mut options,
        );

        assert!(scripts.is_empty());
        assert_eq!(options, vec!["-E <inline Perl omitted>"]);
    }

    #[test]
    fn parses_python_interpreter_script_and_module_hints() {
        let parsed = parse_interpreter_command_hints(
            Some("/usr/bin/python3 -X dev /opt/app/worker.py --queue hot"),
            &[
                "/usr/bin/python3".to_string(),
                "-X".to_string(),
                "dev".to_string(),
                "/opt/app/worker.py".to_string(),
                "--queue".to_string(),
                "hot".to_string(),
            ],
            Some("python3"),
        )
        .expect("python command should parse as interpreter");

        assert_eq!(parsed.interpreter, "python");
        assert_eq!(parsed.entrypoint_kind, "script");
        assert_eq!(
            parsed.suspected_entrypoint.as_deref(),
            Some("/opt/app/worker.py")
        );
        assert_eq!(parsed.script_candidates, vec!["/opt/app/worker.py"]);
        assert_eq!(parsed.interpreter_options, vec!["-X dev"]);

        let parsed = parse_interpreter_command_hints(
            Some("/usr/bin/python3 -m fixer.worker"),
            &[
                "/usr/bin/python3".to_string(),
                "-m".to_string(),
                "fixer.worker".to_string(),
            ],
            Some("python3"),
        )
        .expect("python -m command should parse as interpreter");

        assert_eq!(parsed.entrypoint_kind, "module");
        assert_eq!(parsed.suspected_entrypoint.as_deref(), Some("fixer.worker"));
        assert_eq!(parsed.module_options, vec!["fixer.worker"]);
    }

    #[test]
    fn parses_shell_interpreter_script_hint_without_inline_code() {
        let parsed = parse_interpreter_command_hints(
            Some("/bin/bash -e ./scripts/build.sh"),
            &[
                "/bin/bash".to_string(),
                "-e".to_string(),
                "./scripts/build.sh".to_string(),
            ],
            Some("/bin/bash"),
        )
        .expect("bash command should parse as interpreter");

        assert_eq!(parsed.interpreter, "bash");
        assert_eq!(parsed.entrypoint_kind, "script");
        assert_eq!(
            parsed.suspected_entrypoint.as_deref(),
            Some("./scripts/build.sh")
        );
        assert_eq!(parsed.interpreter_options, vec!["-e"]);

        let parsed = parse_interpreter_command_hints(
            Some("/bin/bash -c 'while true; do :; done'"),
            &[
                "/bin/bash".to_string(),
                "-c".to_string(),
                "while true; do :; done".to_string(),
            ],
            Some("/bin/bash"),
        )
        .expect("bash inline command should parse as interpreter");

        assert_eq!(parsed.entrypoint_kind, "inline");
        assert!(parsed.suspected_entrypoint.is_none());
        assert_eq!(
            parsed.interpreter_options,
            vec!["-c <inline shell omitted>"]
        );
    }

    #[test]
    fn interpreter_runaway_evidence_prefers_entrypoint_over_runtime() {
        let profile = super::PerfProfileCapture {
            data_path: PathBuf::from("/tmp/perf.data"),
            sampled_pids: vec![123],
            hot_paths: vec![super::PerfHotPath {
                callchain: Vec::new(),
                percent: 100.0,
                comm: "python3".to_string(),
                dso: "python3.13".to_string(),
                dso_path: Some(PathBuf::from("/usr/bin/python3")),
                package_name: Some("python3.13-minimal".to_string()),
                source_hint: None,
                symbol: "PyEval_EvalFrameDefault".to_string(),
            }],
        };
        let evidence = collect_interpreter_runaway_process_evidence(
            Some("/usr/bin/python3 /opt/app/worker.py"),
            &[
                "/usr/bin/python3".to_string(),
                "/opt/app/worker.py".to_string(),
            ],
            Some("python3"),
            None,
            &profile,
            &["PyEval_EvalFrameDefault (90.00% in python3.13)".to_string()],
            None,
        )
        .expect("python interpreter evidence should be collected");

        assert_eq!(evidence.interpreter, "python");
        assert_eq!(evidence.entrypoint_kind, "script");
        assert_eq!(
            evidence.suspected_entrypoint.as_deref(),
            Some("/opt/app/worker.py")
        );
        assert_eq!(
            evidence.runtime_package_name.as_deref(),
            Some("python3.13-minimal")
        );
        assert!(
            evidence
                .evidence_gap
                .contains("script/application logic or from the runtime")
        );
    }

    #[test]
    fn python_module_metadata_maps_module_to_upstream_source() {
        let hint = parse_python_module_source_hint(
            "name\twyoming-faster-whisper\n\
             url\tHomepage\thttps://github.com/rhasspy/wyoming-faster-whisper\n",
        )
        .expect("distribution metadata should name the source distribution");

        assert_eq!(hint.distribution_name, "wyoming-faster-whisper");
        assert_eq!(
            hint.repo_url.as_deref(),
            Some("https://github.com/rhasspy/wyoming-faster-whisper.git")
        );
    }

    #[test]
    fn python_module_local_source_uses_retained_repo_path_argument() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("audio-worker");
        fs::create_dir_all(repo.join("home_audio_mesh")).unwrap();
        fs::write(repo.join("home_audio_mesh").join("__init__.py"), "").unwrap();
        Command::new("git")
            .args(["init"])
            .arg(&repo)
            .output()
            .unwrap();
        let argv = vec![
            "/venv/bin/python".to_string(),
            "-m".to_string(),
            "home_audio_mesh.ml.live_enricher".to_string(),
            "--worker-workdir".to_string(),
            repo.display().to_string(),
        ];

        let hint = python_module_local_source_hint(
            &argv,
            Some(dir.path().to_str().unwrap()),
            "home_audio_mesh.ml.live_enricher",
        )
        .expect("retained workdir should identify local module source");

        assert_eq!(hint.source_name, "audio-worker");
        assert_eq!(hint.repo_path, maybe_canonicalize(&repo));
    }

    #[test]
    fn native_executable_provenance_records_local_non_dpkg_target() {
        let evidence = collect_native_executable_provenance(
            Some("/usr/local/bin/synthetic-llm serve --model test"),
            Some("/usr/local/bin/synthetic-llm"),
            true,
        )
        .expect("local native executable provenance should be retained");

        assert_eq!(evidence.executable_name, "synthetic-llm");
        assert_eq!(evidence.executable_path, "/usr/local/bin/synthetic-llm");
        assert_eq!(evidence.ownership, "external-non-dpkg-application");
        assert_eq!(evidence.source_kind, None);
        assert!(
            evidence
                .recommended_next_steps
                .iter()
                .any(|step| step.contains("upstream project or local checkout"))
        );

        assert!(
            collect_native_executable_provenance(
                Some("/usr/bin/synthetic-llm serve"),
                Some("/usr/bin/synthetic-llm"),
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn native_executable_provenance_can_keep_source_without_sensitive_process_details() {
        let dir = tempfile::Builder::new()
            .prefix("fixer-go-provenance-")
            .tempdir_in(std::env::current_dir().unwrap())
            .unwrap();
        let binary_path = dir.path().join("synthetic-llm");
        let mut blob = vec![0u8; 16];
        blob.extend_from_slice(b"\xff Go buildinf:");
        blob.push(8);
        blob.push(2);
        blob.extend_from_slice(&[0u8; 16]);
        push_uvarint(&mut blob, "go1.26.0".len() as u64);
        blob.extend_from_slice(b"go1.26.0");
        let module_info = "path\tgithub.com/example/synthetic-llm\nmod\tgithub.com/example/synthetic-llm\t(devel)\t\n";
        push_uvarint(&mut blob, module_info.len() as u64);
        blob.extend_from_slice(module_info.as_bytes());
        std::fs::write(&binary_path, blob).unwrap();
        let binary = binary_path.to_string_lossy().into_owned();

        let evidence = collect_native_executable_provenance(
            Some(&format!("{binary} serve --model /home/user/private-model")),
            Some(&binary),
            false,
        )
        .expect("local native executable provenance should survive privacy filtering");

        assert_eq!(evidence.executable_name, "synthetic-llm");
        assert_eq!(evidence.executable_path, "synthetic-llm");
        assert_eq!(evidence.resolved_executable_path, None);
        assert_eq!(evidence.command_line, None);
        assert_eq!(evidence.source_kind.as_deref(), Some("go-module"));
        assert_eq!(
            evidence.source_name.as_deref(),
            Some("github.com/example/synthetic-llm")
        );
        assert_eq!(
            evidence.source_repo_url.as_deref(),
            Some("https://github.com/example/synthetic-llm.git")
        );
        assert!(
            evidence
                .detection_signals
                .iter()
                .all(|signal| !signal.contains(dir.path().to_string_lossy().as_ref()))
        );
    }

    #[test]
    fn go_build_metadata_maps_local_binary_to_upstream_source() {
        let hint = parse_go_binary_source_hint(
            "/usr/local/bin/ollama: go1.26.0\n\
             \tpath\tgithub.com/ollama/ollama\n\
             \tmod\tgithub.com/ollama/ollama\t(devel)\t\n",
        )
        .expect("go build metadata should identify the module source");

        assert_eq!(hint.module_path, "github.com/ollama/ollama");
        assert_eq!(
            hint.repo_url.as_deref(),
            Some("https://github.com/ollama/ollama.git")
        );
    }

    #[test]
    fn go_build_metadata_prefers_module_root_over_command_path() {
        let hint = parse_go_binary_source_hint(
            "/tmp/tool: go1.26.0\n\
             \tpath\tgithub.com/example/project/cmd/tool\n\
             \tmod\tgithub.com/example/project\tv1.2.3\th1:abc\n\
             \tdep\tgithub.com/other/library\tv0.1.0\th1:def\n",
        )
        .expect("Go module metadata should identify the repository root");

        assert_eq!(hint.module_path, "github.com/example/project");
        assert_eq!(
            hint.repo_url.as_deref(),
            Some("https://github.com/example/project.git")
        );
    }

    #[test]
    fn go_build_metadata_rejects_local_or_stdlib_main_paths() {
        assert!(
            parse_go_binary_source_hint(
                "/tmp/local: go1.26.0\n\
                 \tpath\tcommand-line-arguments\n\
                 \tmod\t_/home/kom/private/tool\t(devel)\t\n",
            )
            .is_none()
        );
    }

    #[test]
    fn inline_go_buildinfo_maps_binary_to_upstream_without_go_tool() {
        let mut blob = vec![0u8; 16];
        blob.extend_from_slice(b"\xff Go buildinf:");
        blob.push(8);
        blob.push(2);
        blob.extend_from_slice(&[0u8; 16]);
        push_uvarint(&mut blob, "go1.26.0".len() as u64);
        blob.extend_from_slice(b"go1.26.0");
        let module_info =
            "path\tgithub.com/ollama/ollama\nmod\tgithub.com/ollama/ollama\t(devel)\t\n";
        push_uvarint(&mut blob, module_info.len() as u64);
        blob.extend_from_slice(module_info.as_bytes());

        let hint = parse_go_binary_source_hint_from_bytes(&blob)
            .expect("inline Go build info should identify module source");

        assert_eq!(hint.module_path, "github.com/ollama/ollama");
        assert_eq!(
            hint.repo_url.as_deref(),
            Some("https://github.com/ollama/ollama.git")
        );
    }

    #[test]
    fn proc_maps_symbolization_translates_pie_address_to_file_offset() {
        let dir = tempfile::tempdir().unwrap();
        let binary_path = dir.path().join("render  worker");
        fs::write(&binary_path, []).unwrap();
        let maps = format!(
            "55c5c3942000-55c5c4e21000 r-xp 0034f000 fe:00 70254595                   {}\n",
            binary_path.display()
        );
        let entries = parse_proc_maps_for_symbolization(&maps);

        let (_, offset) = file_offset_for_mapped_address(&entries, 0x55c5c39ed143)
            .expect("address should map through executable text segment");

        assert_eq!(offset, 0x3fa143);
    }

    #[test]
    fn gdb_backtrace_symbolization_replaces_unresolved_pie_frame_when_symbols_exist() {
        let binary_path = std::env::current_exe().unwrap();
        let Ok(nm_output) = Command::new("nm").args(["-n"]).arg(&binary_path).output() else {
            return;
        };
        if !nm_output.status.success() {
            return;
        }
        let Some(symbol_offset) = String::from_utf8_lossy(&nm_output.stdout)
            .lines()
            .filter_map(|line| {
                let parts = line.split_whitespace().collect::<Vec<_>>();
                if parts.len() < 3 || !matches!(parts[1], "T" | "t") {
                    return None;
                }
                u64::from_str_radix(parts[0], 16).ok()
            })
            .find(|offset| *offset > 0)
        else {
            return;
        };
        let load_start = 0x7000_0000_0000u64;
        let raw_bt = format!("#0  0x{:x} in ?? ()", load_start + symbol_offset);
        let maps = format!(
            "{:x}-{:x} r-xp 00000000 fe:00 1                   {}\n",
            load_start,
            load_start + symbol_offset + 0x1000,
            binary_path.display()
        );

        let symbolized = symbolize_gdb_backtrace_addresses(&raw_bt, Some(&maps));

        assert!(!symbolized.contains("??"));
        assert!(symbolized.contains(" in "));
    }

    fn push_uvarint(output: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            output.push((value as u8 & 0x7f) | 0x80);
            value >>= 7;
        }
        output.push(value as u8);
    }

    #[test]
    fn perl_runaway_evidence_records_gap_for_interpreter_busy_poll() {
        let profile = super::PerfProfileCapture {
            data_path: PathBuf::from("/tmp/perf.data"),
            sampled_pids: vec![123],
            hot_paths: vec![super::PerfHotPath {
                callchain: Vec::new(),
                percent: 100.0,
                comm: "perl".to_string(),
                dso: "perl".to_string(),
                dso_path: Some(PathBuf::from("/usr/bin/perl")),
                package_name: Some("perl-base".to_string()),
                source_hint: None,
                symbol: "Perl_runops_standard".to_string(),
            }],
        };
        let top_syscalls = vec![super::RunawaySyscallStat {
            name: "pselect6".to_string(),
            count: 4,
        }];
        let evidence = collect_perl_runaway_process_evidence(
            Some("/usr/bin/perl -Ilib -MAnyEvent ./daemon.pl"),
            &[
                "/usr/bin/perl".to_string(),
                "-Ilib".to_string(),
                "-MAnyEvent".to_string(),
                "./daemon.pl".to_string(),
            ],
            Some("/usr/bin/perl"),
            &profile,
            &["Perl_runops_standard (100.00% in perl)".to_string()],
            &top_syscalls,
            None,
        )
        .expect("Perl evidence should be collected");

        assert_eq!(evidence.suspected_script.as_deref(), Some("./daemon.pl"));
        assert!(evidence.include_paths.contains(&"lib".to_string()));
        assert!(evidence.module_options.contains(&"AnyEvent".to_string()));
        assert!(
            evidence
                .evidence_gap
                .contains("did not retain a Perl-level stack")
        );
        assert!(
            evidence
                .follow_up_commands
                .iter()
                .any(|command| command.contains("pselect6"))
        );
    }

    #[test]
    fn cooldown_only_blocks_recent_investigations() {
        assert!(investigation_cooldown_active(
            &chrono::Utc::now().to_rfc3339(),
            3600
        ));
        assert!(!investigation_cooldown_active(
            &(chrono::Utc::now() - chrono::Duration::hours(3)).to_rfc3339(),
            3600
        ));
    }

    #[test]
    fn classifies_stuck_processes_waiting_on_fuse() {
        let hypothesis = classify_stuck_process(
            Some("fuse_wait_answer\nrequest_wait_answer\n"),
            Some("fuse_wait_answer"),
            &["/mnt/problematic-tree".to_string()],
        );
        assert_eq!(hypothesis.classification, "fuse-wait");
        assert!(hypothesis.confidence > 0.8);
    }

    #[test]
    fn classifies_stuck_processes_waiting_on_bcachefs_progress() {
        let hypothesis = classify_stuck_process(
            Some("bch2_move_ratelimit\nbch2_rebalance_work\nschedule\n"),
            Some("bch2_move_ratelimit"),
            &["/mnt/synthetic-bcachefs-pool/project/build.log".to_string()],
        );
        assert_eq!(hypothesis.classification, "bcachefs-storage-wait");
        assert!(hypothesis.confidence > 0.8);
        assert!(hypothesis.explanation.contains("storage-layer"));
    }

    #[test]
    fn classifies_stuck_processes_waiting_on_block_writeback() {
        let hypothesis = classify_stuck_process(
            Some("balance_dirty_pages\nrq_qos_wait\nsubmit_bio_wait\n"),
            Some("rq_qos_wait"),
            &["/var/lib/synthetic-db/base/123".to_string()],
        );
        assert_eq!(hypothesis.classification, "block-writeback-wait");
        assert!(hypothesis.confidence > 0.7);
        assert!(hypothesis.explanation.contains("backing device"));
    }

    #[test]
    fn stuck_process_storage_wait_evidence_records_signals_and_followup() {
        let hypothesis = RunawayHypothesis {
            classification: "bcachefs-storage-wait".to_string(),
            confidence: 0.86,
            explanation: "bcachefs wait".to_string(),
        };
        let snapshot = ProcSnapshot {
            command_line: None,
            command_argv: Vec::new(),
            executable: None,
            process_state: Some("D (disk sleep)".to_string()),
            wchan: Some("bch2_move_ratelimit".to_string()),
            cwd: Some("/mnt/synthetic-bcachefs-pool/work".to_string()),
            root: Some("/".to_string()),
            fd_targets: vec!["/mnt/synthetic-bcachefs-pool/work/item".to_string()],
            io_excerpt: None,
            status_excerpt: None,
            sched_excerpt: None,
            stack_excerpt: Some("bch2_move_ratelimit\ncopygc_wait\n".to_string()),
            raw_artifacts: BTreeMap::new(),
        };
        let storage_wait =
            stuck_process_storage_wait_evidence(&hypothesis, &snapshot).expect("storage evidence");

        assert_eq!(storage_wait.family, "bcachefs");
        assert_eq!(
            storage_wait.owner_hint,
            "bcachefs or the backing block device"
        );
        assert!(storage_wait.signals.contains(&"bch2_".to_string()));
        assert!(storage_wait.signals.contains(&"copygc".to_string()));
        assert!(
            storage_wait
                .recommended_next_steps
                .iter()
                .any(|step| step.contains("moving/copygc/reconcile"))
        );
    }

    #[test]
    fn process_runtime_uses_proc_stat_start_time() {
        let runtime =
            process_runtime_seconds(std::process::id() as i32, system_uptime_seconds(), 100.0);
        assert!(runtime.is_some());
    }

    #[test]
    fn parses_e1000e_hardware_unit_hang_into_investigation() {
        let raw = "\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0: Detected Hardware Unit Hang:\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0:   TDH                  <0x41>\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0:   TDT                  <0x41>\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0:   next_to_use          <0x41>\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0:   next_to_clean        <0x40>\n\
Mar 30 10:12:35 host kernel: e1000e 0000:00:19.0 eth0: Reset adapter unexpectedly\n";
        let events = parse_network_driver_hang_events(raw);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].driver, "e1000e");
        assert_eq!(events[0].interface, "eth0");
        assert_eq!(events[0].pci_address.as_deref(), Some("0000:00:19.0"));
        assert_eq!(events[0].hang_type, "hardware-unit-hang");
        assert_eq!(events[0].hang_lines.len(), 2);
        assert_eq!(events[0].register_dump.len(), 4);
        assert!(events[0].register_dump[0].contains("TDH"));
        assert!(events[0].register_dump[3].contains("next_to_clean"));
    }

    #[test]
    fn parses_netdev_watchdog_tx_timeout_into_investigation() {
        let raw = "Mar 30 10:12:34 host kernel: NETDEV WATCHDOG: eth0 (e1000e): transmit queue 0 timed out 10280 ms\n";
        let events = parse_network_driver_hang_events(raw);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].driver, "e1000e");
        assert_eq!(events[0].interface, "eth0");
        assert_eq!(events[0].hang_type, "tx-timeout");
        assert_eq!(events[0].hang_lines.len(), 1);
        assert!(events[0].register_dump.is_empty());
    }

    #[test]
    fn hardware_unit_hang_takes_precedence_over_tx_timeout() {
        let raw = "\
Mar 30 10:12:33 host kernel: NETDEV WATCHDOG: eth0 (e1000e): transmit queue 0 timed out 10280 ms\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0: Detected Hardware Unit Hang:\n";
        let events = parse_network_driver_hang_events(raw);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].hang_type, "hardware-unit-hang");
    }

    #[test]
    fn link_events_are_correlated_with_hang_events() {
        let raw = "\
Mar 30 10:12:00 host kernel: e1000e: eth0 NIC Link is Down\n\
Mar 30 10:12:01 host kernel: e1000e: eth0 NIC Link is Up 100 Mbps\n\
Mar 30 10:12:34 host kernel: e1000e 0000:00:19.0 eth0: Detected Hardware Unit Hang:\n";
        let events = parse_network_driver_hang_events(raw);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].link_events.len(), 2);
    }

    #[test]
    fn netdev_watchdog_driver_extracts_driver_from_watchdog_message() {
        assert_eq!(
            netdev_watchdog_driver("NETDEV WATCHDOG: eth0 (e1000e): transmit queue 0 timed out"),
            Some("e1000e".to_string())
        );
        assert_eq!(
            netdev_watchdog_driver(
                "NETDEV WATCHDOG: ens3 (virtio_net): transmit queue 0 timed out"
            ),
            Some("virtio_net".to_string())
        );
        assert_eq!(
            netdev_watchdog_driver("NETDEV WATCHDOG: eth0: no parens"),
            None
        );
    }

    #[test]
    fn kernel_warning_candidates_extract_driver_from_netdev_watchdog() {
        let line = "Mar 30 10:12:34 host kernel: NETDEV WATCHDOG: eth0 (e1000e): transmit queue 0 timed out 10280 ms";
        assert_eq!(kernel_warning_module_candidates(line), vec!["e1000e"]);
    }

    #[test]
    fn unrelated_coredumps_are_not_filed_as_desktop_graphics_failures() {
        // Lines taken from a real boot journal, host name replaced. The warnings are
        // a real compositor stall; the coredumps are command-line fuzz harnesses and
        // a database server that happened to crash in the same window.
        let raw = "\
Nov 30 20:56:09 host kwin_wayland_wrapper[526648]: kwin_wayland_drm: The main thread was hanging temporarily!\n\
Nov 30 20:56:06 host kwin_wayland_wrapper[526648]: kwin_wayland_drm: The main thread was hanging temporarily!\n\
Nov 30 18:10:16 host plasmashell[526691]: qt.qpa.wayland: There are no outputs - creating placeholder screen\n\
Nov 30 23:34:35 host systemd-coredump[3993649]: Process 3993642 (raster_deserial) of user 1000 terminated abnormally with signal 11/SEGV, processing...\n\
Nov 30 23:38:47 host systemd-coredump[4118192]: Process 4118187 (encoded_polylin) of user 1000 terminated abnormally with signal 11/SEGV, processing...\n\
Nov 30 23:28:46 host systemd-coredump[3863380]: Process 3863374 (twkb_import_fuz) of user 1000 terminated abnormally with signal 11/SEGV, processing...\n\
Nov 30 22:31:50 host systemd-coredump[2115173]: Process 2115165 (postgres) of user 1000 terminated abnormally with signal 11/SEGV, processing...\n";
        let event = parse_desktop_graphics_session_failure(raw).expect("compositor stall stays");
        assert!(event.crashed_processes.is_empty(), "{:?}", event.crashed_processes);
        assert!(event.crash_lines.is_empty());
        assert!(!event.marker_kinds.contains(&"coredump".to_string()));
        for harness in ["raster_deserial", "encoded_polylin", "twkb_import_fuz", "postgres"] {
            assert!(!event.affected_apps.contains(&harness.to_string()), "{harness}");
        }

        // The same window plus a real compositor crash is still reported as one.
        let with_kwin = format!(
            "{raw}Nov 30 23:40:00 host systemd-coredump[1]: Process 5 (kwin_wayland) of user 1000 terminated abnormally with signal 6/ABRT, processing...\n"
        );
        let event = parse_desktop_graphics_session_failure(&with_kwin).unwrap();
        assert_eq!(event.crashed_processes, vec!["kwin_wayland".to_string()]);
        assert_eq!(event.crash_lines.len(), 1);
    }

    #[test]
    fn multiline_kernel_dump_is_one_entry_with_continuations() {
        // Shape of a real bcachefs counter dump as journalctl prints it: one
        // prefixed line, then unprefixed rows. Host name replaced, rows shortened.
        let output = "\
Nov 30 21:00:01 host kernel: bcachefs (nvme0n1p2): counters since mount:\n\
accounting_key_to_wb_slowpath:        0        0        4       24\n\
data_read:        201424        86360        51840\n\
btree_node_read:     5      2\n\
Nov 30 21:00:02 host kernel: overlayfs: failed to set xattr on upper\n";
        let entries = group_journal_entries(output);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].header.ends_with("counters since mount:"));
        assert_eq!(entries[0].continuation.len(), 3);
        assert!(entries[1].continuation.is_empty());

        // A window cut by -n can start mid-dump: orphan rows are dropped.
        let cut = "data_read:   1   2\nNov 30 21:00:02 host kernel: overlayfs: failed to set xattr on upper\n";
        assert_eq!(group_journal_entries(cut).len(), 1);
        // Non-English month still opens an entry.
        assert_eq!(
            group_journal_entries("ліс 29 22:53:39 host kernel: INFO: task x:1 blocked for more than 120 seconds.\n")
                .len(),
            1
        );
    }

    #[test]
    fn hung_task_reports_of_the_same_hang_share_one_identity() {
        // Real lines from one stall, 16 minutes apart, different task pids.
        let first = "ліс 29 22:37:32 host kernel: INFO: task kworker/4:2:333702 blocked for more than 120 seconds.";
        let second = "ліс 29 22:53:39 host kernel: INFO: task kworker/4:2:1788682 blocked for more than 120 seconds.";
        assert_eq!(kernel_warning_identity(first), kernel_warning_identity(second));
        assert_eq!(
            kernel_warning_identity(
                "ліс 29 22:53:39 host kernel: INFO: task kworker/21:0:1788682 is blocked on a mutex likely owned by task bch-reclaim/1fb:2514."
            ),
            "INFO: task kworker/21:0:<pid> is blocked on a mutex likely owned by task bch-reclaim/1fb:<pid>."
        );
        // A different task stays a different finding.
        assert_ne!(
            kernel_warning_identity(first),
            kernel_warning_identity("ліс 29 22:53:39 host kernel: INFO: task jbd2/nvme1n1p2-8:900 blocked for more than 120 seconds.")
        );
    }

    #[test]
    fn idle_kernel_threads_are_not_stuck_processes_unless_the_kernel_reported_a_hang() {
        // Status shape of a real jbd2 thread that had been in D state since boot.
        let jbd2 = "Name:\tjbd2/nvme1n1p2-8\nState:\tD (disk sleep)\nTgid:\t900\nPid:\t900\nKthread:\t1\n";
        assert!(is_kernel_thread(jbd2, None, "jbd2/nvme1n1p2-8"));
        assert!(is_kernel_thread("State:\tD (disk sleep)\n", None, "bch-reclaim/1fb"));
        assert!(is_kernel_thread("State:\tD (disk sleep)\n", None, "bch-reconcile/1fb"));
        // A user process in D state, and a process with an executable, stay candidates.
        assert!(!is_kernel_thread("State:\tD\n", None, "rsync"));
        assert!(!is_kernel_thread(jbd2, Some(Path::new("/usr/bin/rsync")), "rsync"));

        // The hung-task report names the blocked task and the lock owner (real lines).
        let log = "\
ліс 29 22:53:39 host kernel: INFO: task kworker/21:0:1788682 is blocked on a mutex likely owned by task bch-reclaim/1fb:2514.\n\
ліс 29 22:53:39 host kernel: INFO: task kworker/21:0:1788682 blocked for more than 120 seconds.\n\
ліс 29 22:55:00 host kernel: random task a:77 unrelated line\n";
        let pids = hung_task_pids_from_kernel_log(log);
        assert!(pids.contains(&1788682));
        assert!(pids.contains(&2514), "the lock owner is part of the hang");
        assert!(!pids.contains(&77));
    }
}
