//! D-Bus "bus wedge" investigation: a client stops reading its bus socket, the
//! broker queue for it grows until the per-UID quota is hit, and the broker
//! starts disconnecting unrelated peers (kwin, powerdevil, ...).
//!
//! Detection is a pure `ss -x -p` parse sampled twice; classification and
//! attribution are pure functions so they can be tested on captured text.

use super::{
    DBUS_WEDGE_INVESTIGATION_SUBSYSTEM, RunawayInvestigationCheckpoint,
    RunawayInvestigationOutcome, abbreviated_hash, add_env_context, capture_gdb_backtrace_sample,
    clock_ticks_per_second, excerpt_lines, installed_version_for_package,
    investigation_cooldown_active, journalctl_output, map_path_to_package, process_runtime_seconds,
    resolve_installed_package_metadata_for_investigation, safe_perf_name, system_uptime_seconds,
};
use crate::config::FixerConfig;
use crate::models::{FindingInput, ObservedArtifact};
use crate::storage::Store;
use crate::util::{
    command_exists, command_output_with_timeout, hash_text, maybe_canonicalize, now_rfc3339,
};
use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration as StdDuration;

pub(super) const SIGNATURE_QT_TOGGLE: &str = "qt-dbus-toggle-watch-cross-thread";
pub(super) const SIGNATURE_NOT_READ: &str = "bus-connection-not-read";
const QT_NOTIFIER_LINE: &str =
    "QSocketNotifier: Socket notifiers cannot be enabled or disabled from another thread";
const SS_TIMEOUT_SECONDS: u64 = 10;
const JOURNAL_TAIL_LINES: &str = "200";
const JOURNAL_ONLY_WINDOW_HOURS: i64 = 6;
/// How long a finding whose wedge has cleared stays visible.
const FINDING_RETENTION_DAYS: i64 = 7;
const BROKER_COMMS: [&str; 2] = ["dbus-broker", "dbus-daemon"];

// ---------------------------------------------------------------------------
// ss parsing and wedge selection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SsUnixSocket {
    pub state: String,
    pub recv_q: u64,
    pub send_q: u64,
    pub local_address: String,
    pub local_inode: u64,
    pub peer_inode: u64,
    pub processes: Vec<(String, i32, i32)>,
}

/// Parse `ss -x -p` (stream sockets) output. Header and malformed lines are skipped.
pub(super) fn parse_ss_unix_sockets(raw: &str) -> Vec<SsUnixSocket> {
    let process_re = Regex::new(r#"\("([^"]*)",pid=(\d+),fd=(\d+)\)"#).expect("static regex");
    let mut sockets = Vec::new();
    for line in raw.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 8 || tokens[0] != "u_str" {
            continue;
        }
        let (Ok(recv_q), Ok(send_q), Ok(local_inode), Ok(peer_inode)) = (
            tokens[2].parse::<u64>(),
            tokens[3].parse::<u64>(),
            tokens[5].parse::<u64>(),
            tokens[7].parse::<u64>(),
        ) else {
            continue;
        };
        let processes = tokens
            .get(8..)
            .map(|rest| rest.join(" "))
            .map(|rest| {
                process_re
                    .captures_iter(&rest)
                    .filter_map(|cap| {
                        Some((
                            cap[1].to_string(),
                            cap[2].parse::<i32>().ok()?,
                            cap[3].parse::<i32>().ok()?,
                        ))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        sockets.push(SsUnixSocket {
            state: tokens[1].to_string(),
            recv_q,
            send_q,
            local_address: tokens[4].to_string(),
            local_inode,
            peer_inode,
            processes,
        });
    }
    sockets
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BusConnectionSample {
    pub pid: i32,
    pub comm: String,
    pub fd: i32,
    pub client_inode: u64,
    pub broker_inode: u64,
    pub bus_path: String,
    pub recv_q: u64,
    pub broker_send_q: u64,
}

/// Pair client sockets with broker-side sockets bound to a bus address. Any
/// listening address counts, not just the session/system bus paths: private
/// buses (dbus-run-session, containers, flatpak) wedge the same way. A client
/// socket is unbound (`*`); the broker's accepted socket carries the address.
pub(super) fn bus_connections(sockets: &[SsUnixSocket]) -> Vec<BusConnectionSample> {
    let brokers = sockets
        .iter()
        .filter(|s| {
            s.state == "ESTAB"
                && s.local_address != "*"
                && s.processes
                    .iter()
                    .any(|(comm, _, _)| BROKER_COMMS.contains(&comm.as_str()))
        })
        .map(|s| (s.local_inode, s))
        .collect::<BTreeMap<_, _>>();
    let mut result = Vec::new();
    for client in sockets {
        if client.state != "ESTAB" || client.local_address != "*" {
            continue;
        }
        let Some(broker) = brokers.get(&client.peer_inode) else {
            continue;
        };
        for (comm, pid, fd) in &client.processes {
            if BROKER_COMMS.contains(&comm.as_str()) {
                continue;
            }
            result.push(BusConnectionSample {
                pid: *pid,
                comm: comm.clone(),
                fd: *fd,
                client_inode: client.local_inode,
                broker_inode: broker.local_inode,
                bus_path: broker.local_address.clone(),
                recv_q: client.recv_q,
                broker_send_q: broker.send_q,
            });
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DbusWedge {
    pub pid: i32,
    pub comm: String,
    pub bus_path: String,
    pub client_inode: u64,
    pub recv_q_samples: [u64; 2],
    pub broker_send_q_samples: [u64; 2],
}

/// A wedge: the same client connection holds >= threshold unread bytes on both
/// samples and the queue did not shrink between them.
pub(super) fn select_dbus_wedges(
    first: &[BusConnectionSample],
    second: &[BusConnectionSample],
    threshold: u64,
) -> Vec<DbusWedge> {
    let mut wedges = Vec::new();
    for b in second {
        let Some(a) = first
            .iter()
            .find(|a| a.pid == b.pid && a.client_inode == b.client_inode)
        else {
            continue;
        };
        if a.recv_q >= threshold && b.recv_q >= threshold && b.recv_q >= a.recv_q {
            wedges.push(DbusWedge {
                pid: b.pid,
                comm: b.comm.clone(),
                bus_path: b.bus_path.clone(),
                client_inode: b.client_inode,
                recv_q_samples: [a.recv_q, b.recv_q],
                broker_send_q_samples: [a.broker_send_q, b.broker_send_q],
            });
        }
    }
    wedges.sort_by(|l, r| {
        r.recv_q_samples[1]
            .cmp(&l.recv_q_samples[1])
            .then(l.pid.cmp(&r.pid))
    });
    wedges
}

fn sample_bus_connections() -> Option<Vec<BusConnectionSample>> {
    let raw = command_output_with_timeout(
        "ss",
        &["-x", "-p", "-n"],
        StdDuration::from_secs(SS_TIMEOUT_SECONDS),
    )
    .ok()?;
    Some(bus_connections(&parse_ss_unix_sockets(&raw)))
}

/// Two-sample live detection. `None` means ss was unavailable (do not prune).
pub(super) fn detect_live_wedges(config: &FixerConfig) -> Option<Vec<DbusWedge>> {
    let threshold = config.service.dbus_wedge_recv_queue_threshold_bytes;
    let first = sample_bus_connections()?;
    if !first.iter().any(|c| c.recv_q >= threshold) {
        return Some(Vec::new());
    }
    thread::sleep(StdDuration::from_secs(
        config.service.dbus_wedge_sample_interval_seconds,
    ));
    let second = sample_bus_connections()?;
    Some(select_dbus_wedges(&first, &second, threshold))
}

// ---------------------------------------------------------------------------
// Evidence parsing
// ---------------------------------------------------------------------------

/// Mapped D-Bus related libraries (deduplicated paths) from /proc/PID/maps text.
pub(super) fn parse_mapped_dbus_libraries(maps_raw: &str) -> Vec<PathBuf> {
    let re = Regex::new(
        r"/(libQt6DBus\.so[^/\s]*|libQt5DBus\.so[^/\s]*|libdbus-1\.so[^/\s]*|libgio-2\.0\.so[^/\s]*|libsystemd\.so[^/\s]*)(\s+\(deleted\))?$",
    )
    .expect("static regex");
    let mut paths = BTreeSet::new();
    for line in maps_raw.lines() {
        let Some(path_start) = line.find('/') else {
            continue;
        };
        let path = line[path_start..].trim_end();
        if re.is_match(path) {
            paths.insert(PathBuf::from(path.trim_end_matches(" (deleted)")));
        }
    }
    paths.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct MappedDbusLibrary {
    pub path: String,
    pub package: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct BrokerImpact {
    pub quota_exhausted: bool,
    pub quota_kinds: Vec<String>,
    pub quota_uids: Vec<String>,
    pub disconnected_peers: Vec<String>,
    pub disconnected_for_signal: usize,
    pub disconnected_for_operation: usize,
    pub first_quota_line_at: Option<String>,
    pub sample_lines: Vec<String>,
}

pub(super) fn parse_broker_impact(journal: &str) -> BrokerImpact {
    let quota_re = Regex::new(r"exceeded its '([^']+)' quota on UID (\d+)").expect("static regex");
    let peer_re = Regex::new(
        r"Peer (:\d+\.\d+) is being disconnected as it does not have the resources to (receive a signal it subscribed to|perform an operation)",
    )
    .expect("static regex");
    let mut impact = BrokerImpact::default();
    let mut kinds = BTreeSet::new();
    let mut uids = BTreeSet::new();
    let mut peers = BTreeSet::new();
    for line in journal.lines() {
        if let Some(cap) = quota_re.captures(line) {
            impact.quota_exhausted = true;
            kinds.insert(cap[1].to_string());
            uids.insert(cap[2].to_string());
            if impact.first_quota_line_at.is_none() {
                impact.first_quota_line_at = line.split_whitespace().next().map(str::to_string);
            }
            impact.sample_lines.push(line.trim().to_string());
        } else if let Some(cap) = peer_re.captures(line) {
            if peers.insert(cap[1].to_string()) {
                if cap[2].starts_with("receive") {
                    impact.disconnected_for_signal += 1;
                } else {
                    impact.disconnected_for_operation += 1;
                }
            }
            if impact.sample_lines.len() < 6 {
                impact.sample_lines.push(line.trim().to_string());
            }
        }
    }
    impact.quota_kinds = kinds.into_iter().collect();
    impact.quota_uids = uids.into_iter().collect();
    impact.disconnected_peers = peers.into_iter().collect();
    impact
}

pub(super) fn journal_has_qt_signature(journal: &str) -> bool {
    journal.contains(QT_NOTIFIER_LINE)
}

fn parse_journal_timestamp(token: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(token)
        .or_else(|_| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%z"))
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// (pid, comm, timestamp) of journal lines carrying the Qt signature.
pub(super) fn qt_signature_pids(journal: &str) -> Vec<(i32, String, DateTime<Utc>)> {
    let re = Regex::new(r"^(\S+)\s+\S+\s+([^\[\s:]+)\[(\d+)\]:").expect("static regex");
    journal
        .lines()
        .filter(|l| l.contains(QT_NOTIFIER_LINE))
        .filter_map(|l| {
            let cap = re.captures(l)?;
            Some((
                cap[3].parse().ok()?,
                cap[2].to_string(),
                parse_journal_timestamp(&cap[1])?,
            ))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Classification and attribution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DbusWedgeClassification {
    pub signature: String,
    pub target_package: Option<String>,
    pub affected_application_package: Option<String>,
    pub library: Option<MappedDbusLibrary>,
    pub mechanism: String,
}

pub(super) fn classify_dbus_wedge(
    qt_signature_seen: bool,
    libraries: &[MappedDbusLibrary],
    exe_package: Option<&str>,
) -> DbusWedgeClassification {
    let qt_lib = libraries.iter().find(|lib| {
        Path::new(&lib.path)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("libQt6DBus.so"))
    });
    if let (true, Some(lib)) = (qt_signature_seen, qt_lib) {
        return DbusWedgeClassification {
            signature: SIGNATURE_QT_TOGGLE.to_string(),
            target_package: lib.package.clone(),
            affected_application_package: exe_package.map(str::to_string),
            library: Some(lib.clone()),
            mechanism: "QtDBus qDBusToggleWatch() is invoked by libdbus from a non-D-Bus thread \
                when a DBusMessage is freed there. Qt refuses the QSocketNotifier toggle \
                ('Socket notifiers cannot be enabled or disabled from another thread'), so the \
                read watch on the bus socket stays disabled and the connection is never read \
                again. The Q_ASSERT(QThread::currentThread() == d->thread()) in \
                qDBusToggleWatch() is compiled out of release builds, so it is not a guarantee: \
                libdbus calls the toggle from whichever thread drops the last reference to a \
                received message (dbus_message_unref -> _dbus_counter_notify -> \
                live_messages_notify -> socket_live_messages_changed -> check_read_watch -> \
                _dbus_connection_toggle_watch_unlocked -> qDBusToggleWatch; stack in \
                QTBUG-69919). Qt 6.7 commit 7bf1989e62 removed one such path (QDBusMessage no \
                longer keeps the DBusMessage alive); the warning still occurs on Qt 6.11, so \
                another path remains. A thread-safe fix marshals the toggle to the connection's \
                thread when called from elsewhere, as Qt 4 did."
                .to_string(),
        };
    }
    DbusWedgeClassification {
        signature: SIGNATURE_NOT_READ.to_string(),
        target_package: exe_package.map(str::to_string),
        affected_application_package: exe_package.map(str::to_string),
        library: None,
        mechanism: "The process holds a D-Bus connection whose receive queue keeps growing while \
            it does not read the socket; the cause is in the application's own event loop or \
            D-Bus integration."
            .to_string(),
    }
}

// ---------------------------------------------------------------------------
// Evidence collection (live)
// ---------------------------------------------------------------------------

fn read_uid(pid: i32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
}

fn thread_wchans(pid: i32) -> Vec<Value> {
    let mut threads = Vec::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return threads;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let comm = fs::read_to_string(dir.join("comm"))
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let wchan = fs::read_to_string(dir.join("wchan"))
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        threads.push(json!({
            "tid": entry.file_name().to_string_lossy(),
            "comm": comm,
            "wchan": wchan,
        }));
    }
    threads.sort_by_key(|t| t["tid"].as_str().and_then(|s| s.parse::<i64>().ok()));
    threads
}

fn resolve_libraries(paths: &[PathBuf]) -> Vec<MappedDbusLibrary> {
    paths
        .iter()
        .map(|p| MappedDbusLibrary {
            path: p.display().to_string(),
            package: map_path_to_package(&maybe_canonicalize(p)),
        })
        .collect()
}

/// Signature lines for one PID this boot (grep happens in journalctl so a
/// chatty process cannot push the line out of a tail window).
fn journal_signature_for_pid(pid: i32) -> String {
    journalctl_output(&[
        "-b",
        "-o",
        "short-iso",
        "--no-pager",
        "-g",
        QT_NOTIFIER_LINE,
        &format!("_PID={pid}"),
    ])
}

fn journal_tail_for_pid(pid: i32) -> String {
    journalctl_output(&[
        "-b",
        "-o",
        "short-iso",
        "--no-pager",
        "-n",
        JOURNAL_TAIL_LINES,
        &format!("_PID={pid}"),
    ])
}

/// Broker quota and disconnect lines this boot, filtered by journalctl itself:
/// a policy-denied spam can bury them in any fixed tail.
fn broker_journal() -> String {
    journalctl_output(&[
        "-b",
        "-o",
        "short-iso",
        "--no-pager",
        "-g",
        "exceeded its '.*' quota|is being disconnected as it does not have the resources",
        // _COMM, not -t: the quota line carries no syslog identifier.
        "_COMM=dbus-broker",
    ])
}

/// The finding fingerprint to keep when a capture for `state_key` is still in
/// its cooldown. The checkpoint only suppresses re-capture while its finding is
/// stored: a deleted finding with a live checkpoint would stay lost for the
/// whole cooldown.
fn checkpointed_finding(
    store: &Store,
    state_key: &str,
    cooldown_seconds: u64,
) -> Result<Option<String>> {
    let Some(checkpoint) = store.get_local_state::<RunawayInvestigationCheckpoint>(state_key)?
    else {
        return Ok(None);
    };
    if investigation_cooldown_active(&checkpoint.captured_at, cooldown_seconds)
        && store.finding_exists_by_fingerprint(&checkpoint.finding_fingerprint)?
    {
        return Ok(Some(checkpoint.finding_fingerprint));
    }
    Ok(None)
}

fn dbus_wedge_state_key(source_fingerprint: &str) -> String {
    format!("dbus-wedge-investigation:{source_fingerprint}")
}

fn live_source_fingerprint(exe: &str, signature: &str) -> String {
    hash_text(format!("dbus-wedge-source:{exe}:{signature}"))
}

fn live_finding_fingerprint(exe: &str, signature: &str) -> String {
    hash_text(format!("dbus-wedge:{exe}:{signature}"))
}

fn journal_only_fingerprint(signature: &str, uid: &str, comms: &[String]) -> String {
    hash_text(format!(
        "dbus-wedge-journal-only:{signature}:{uid}:{}",
        comms.join(",")
    ))
}

fn backtrace_summary_text(capture: &super::GdbBacktraceCapture, limit: usize) -> String {
    capture
        .thread_summaries
        .iter()
        .take(limit)
        .map(|t| {
            format!(
                "{}: {}",
                t.thread_label,
                t.top_frame.as_deref().unwrap_or("(no frame)")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub(super) fn collect_dbus_wedge_investigations(
    config: &FixerConfig,
    store: &Store,
) -> Result<usize> {
    if !config.service.auto_investigate_dbus_wedges || !command_exists("ss") {
        return Ok(0);
    }
    let Some(wedges) = detect_live_wedges(config) else {
        return Ok(0);
    };
    let investigations_dir = config.service.state_dir.join("investigations");
    let mut count = 0;
    let mut current = Vec::new();
    let gdb_available = store.capability_available("gdb").unwrap_or(false);

    if wedges.is_empty() {
        let journal = broker_journal();
        let impact = parse_broker_impact(&journal);
        if impact.quota_exhausted {
            if let Some(outcome) = record_journal_only(config, store, &impact)? {
                current.push(outcome.finding_fingerprint);
                count += usize::from(outcome.created);
            }
        }
    } else {
        fs::create_dir_all(&investigations_dir)?;
        let impact = parse_broker_impact(&broker_journal());
        for wedge in wedges
            .iter()
            .take(config.service.dbus_wedge_investigation_limit)
        {
            if let Some(outcome) = record_live_wedge(
                config,
                store,
                &investigations_dir,
                wedge,
                &impact,
                gdb_available,
            )? {
                current.push(outcome.finding_fingerprint);
                count += usize::from(outcome.created);
            }
        }
    }
    current.sort();
    current.dedup();
    let keep_after = (Utc::now() - ChronoDuration::days(FINDING_RETENTION_DAYS)).to_rfc3339();
    store.prune_dbus_wedge_findings(&current, &keep_after)?;
    Ok(count)
}

fn record_live_wedge(
    config: &FixerConfig,
    store: &Store,
    investigations_dir: &Path,
    wedge: &DbusWedge,
    impact: &BrokerImpact,
    gdb_available: bool,
) -> Result<Option<RunawayInvestigationOutcome>> {
    let pid = wedge.pid;
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| maybe_canonicalize(&p));
    let exe_str = exe
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| wedge.comm.clone());
    let exe_package = exe.as_deref().and_then(map_path_to_package);

    let maps_raw = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    let libraries = resolve_libraries(&parse_mapped_dbus_libraries(&maps_raw));
    let pid_journal = journal_signature_for_pid(pid);
    let qt_seen = journal_has_qt_signature(&pid_journal);
    let pid_tail = journal_tail_for_pid(pid);
    let classification = classify_dbus_wedge(qt_seen, &libraries, exe_package.as_deref());

    let source_fp = live_source_fingerprint(&exe_str, &classification.signature);
    let fingerprint = live_finding_fingerprint(&exe_str, &classification.signature);
    let state_key = dbus_wedge_state_key(&source_fp);
    if let Some(finding_fingerprint) = checkpointed_finding(
        store,
        &state_key,
        config.service.dbus_wedge_investigation_cooldown_seconds,
    )? {
        return Ok(Some(RunawayInvestigationOutcome {
            finding_fingerprint,
            created: false,
        }));
    }

    let capture_timestamp = now_rfc3339();
    let capture_dir = investigations_dir.join(format!(
        "{}-dbus-wedge-{}-{}",
        capture_timestamp.replace(':', "-"),
        safe_perf_name(&wedge.comm),
        abbreviated_hash(&source_fp)
    ));
    fs::create_dir_all(&capture_dir)?;
    // Still wedged after the (possibly slow) evidence reads above?
    let still_present = sample_bus_connections()
        .map(|conns| {
            conns.iter().any(|c| {
                c.pid == pid
                    && c.client_inode == wedge.client_inode
                    && c.recv_q >= config.service.dbus_wedge_recv_queue_threshold_bytes
            })
        })
        .unwrap_or(true);
    if !still_present {
        let _ = fs::remove_dir_all(&capture_dir);
        return Ok(None);
    }

    let (gdb_capture, gdb_status) =
        capture_gdb_backtrace_sample(pid, &capture_dir, gdb_available, config)?;
    let uptime = process_runtime_seconds(pid, system_uptime_seconds(), clock_ticks_per_second());
    let lib_version = classification
        .library
        .as_ref()
        .and_then(|l| l.package.as_deref())
        .and_then(installed_version_for_package);
    let target_metadata = classification
        .target_package
        .as_deref()
        .and_then(resolve_installed_package_metadata_for_investigation);
    let source_package = target_metadata
        .as_ref()
        .and_then(|m| m.source_package.clone());
    let bt_summary = gdb_capture
        .as_ref()
        .map(|c| backtrace_summary_text(c, 6))
        .unwrap_or_default();
    let name = Path::new(&exe_str)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&wedge.comm)
        .to_string();

    let title = match classification.signature.as_str() {
        SIGNATURE_QT_TOGGLE => {
            format!("D-Bus connection not read by {name} (QtDBus cross-thread watch toggle)")
        }
        _ => format!("D-Bus connection not read by {name}"),
    };
    let lib_text = classification
        .library
        .as_ref()
        .map(|l| {
            format!(
                "{} ({} {})",
                l.path,
                l.package.as_deref().unwrap_or("unknown package"),
                lib_version.as_deref().unwrap_or("unknown version")
            )
        })
        .unwrap_or_else(|| "none identified".to_string());
    let summary = format!(
        "{name} (pid {pid}) stopped reading its D-Bus connection on {}: Recv-Q {} -> {} bytes over two samples. \
         Signature {}. Patch target: {}{}. Affected application: {}. Library: {}. {} Broker impact: {}. Backtrace: {}",
        wedge.bus_path,
        wedge.recv_q_samples[0],
        wedge.recv_q_samples[1],
        classification.signature,
        classification
            .target_package
            .as_deref()
            .unwrap_or("unknown"),
        source_package
            .as_deref()
            .map(|s| format!(" (source {s})"))
            .unwrap_or_default(),
        classification
            .affected_application_package
            .as_deref()
            .unwrap_or("unknown"),
        lib_text,
        classification.mechanism,
        impact_line(impact),
        if bt_summary.is_empty() {
            "not captured".to_string()
        } else {
            bt_summary.clone()
        },
    );

    let artifact = ObservedArtifact {
        kind: "binary".to_string(),
        name: name.clone(),
        path: exe.clone(),
        package_name: classification.target_package.clone(),
        repo_root: None,
        ecosystem: None,
        metadata: json!({
            "source": "dbus-wedge-investigation",
            "profile_target_name": name,
            "sampled_pids": [pid],
        }),
    };
    let mut details = json!({
        "subsystem": DBUS_WEDGE_INVESTIGATION_SUBSYSTEM,
        "mode": "live",
        "source_process_fingerprint": source_fp,
        "profile_target": {
            "name": name,
            "path": exe.as_ref().map(|p| p.display().to_string()),
            "package_name": classification.target_package,
            "source_package": source_package,
            "process_count": 1,
        },
        "loop_classification": classification.signature,
        "loop_confidence": if classification.signature == SIGNATURE_QT_TOGGLE { 0.9 } else { 0.6 },
        "loop_explanation": classification.mechanism,
        "classification": classification,
        "library_installed_version": lib_version,
        "affected_application": {
            "comm": wedge.comm,
            "executable": exe_str,
            "package_name": exe_package,
        },
        "sampled_pid": pid,
        "uid": read_uid(pid),
        "runtime_seconds": uptime,
        "bus_path": wedge.bus_path,
        "recv_q_samples": wedge.recv_q_samples,
        "broker_send_q_samples": wedge.broker_send_q_samples,
        "sample_interval_seconds": config.service.dbus_wedge_sample_interval_seconds,
        "threads": thread_wchans(pid),
        "mapped_dbus_libraries": libraries,
        "process_journal_qt_signature_seen": qt_seen,
        "process_journal_signature_lines": excerpt_lines(&pid_journal, 10),
        "process_journal_tail": excerpt_lines(&pid_tail, 20),
        "broker_impact": impact,
        "backtrace_status": gdb_status,
        "backtrace_summary": bt_summary,
        "backtrace_representative": gdb_capture.as_ref().map(|c| serde_json::to_value(&c.representative_backtraces).unwrap_or(Value::Null)),
        "backtrace_excerpt": gdb_capture.as_ref().map(|c| excerpt_lines(&c.raw_bt, 120)),
        "backtrace_path": gdb_capture.as_ref().map(|c| c.log_path.display().to_string()),
    });
    if let Some(pkg) = classification_target_version(&details) {
        details["installed_package_version"] = json!(pkg);
    }
    add_env_context(&mut details);
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title,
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

fn classification_target_version(details: &Value) -> Option<String> {
    let pkg = details["profile_target"]["package_name"].as_str()?;
    installed_version_for_package(pkg)
}

fn impact_line(impact: &BrokerImpact) -> String {
    if !impact.quota_exhausted && impact.disconnected_peers.is_empty() {
        return "none seen in this boot's broker journal".to_string();
    }
    format!(
        "quota exhausted this boot ({} on UID {}), {} peer(s) disconnected ({} for signals, {} for operations)",
        impact.quota_kinds.join("/"),
        impact.quota_uids.join(","),
        impact.disconnected_peers.len(),
        impact.disconnected_for_signal,
        impact.disconnected_for_operation
    )
}

// ---------------------------------------------------------------------------
// Journal-only path
// ---------------------------------------------------------------------------

/// The installed QtDBus library and its owning package, e.g.
/// `("libqt6dbus6", "/usr/lib/x86_64-linux-gnu/libQt6DBus.so.6")`.
fn installed_qt_dbus_library() -> Option<(String, PathBuf)> {
    let raw = command_output_with_timeout(
        "dpkg-query",
        &["-S", "*/libQt6DBus.so.6"],
        StdDuration::from_secs(5),
    )
    .ok()?;
    parse_dpkg_search_line(raw.lines().next()?)
}

/// Parse one `dpkg-query -S` line (`pkg[:arch]: /path`).
pub(super) fn parse_dpkg_search_line(line: &str) -> Option<(String, PathBuf)> {
    let (pkg, path) = line.split_once(": ")?;
    let pkg = pkg.split(':').next()?.trim();
    let path = path.trim();
    (!pkg.is_empty() && path.starts_with('/')).then(|| (pkg.to_string(), PathBuf::from(path)))
}

fn record_journal_only(
    config: &FixerConfig,
    store: &Store,
    impact: &BrokerImpact,
) -> Result<Option<RunawayInvestigationOutcome>> {
    let quota_at = impact
        .first_quota_line_at
        .as_deref()
        .and_then(parse_journal_timestamp);
    // Qt signature lines in the window before the first quota line. Scoped by
    // time and UID: an unscoped -g over the whole system journal takes ~30 s,
    // longer than the journalctl timeout.
    let qt_journal = match (quota_at, impact.quota_uids.first()) {
        (Some(q), Some(uid)) => journalctl_output(&[
            "-b",
            "-o",
            "short-iso",
            "--no-pager",
            "--since",
            &format!(
                "@{}",
                (q - ChronoDuration::hours(JOURNAL_ONLY_WINDOW_HOURS)).timestamp()
            ),
            "--until",
            &format!("@{}", q.timestamp() + 60),
            "-g",
            QT_NOTIFIER_LINE,
            &format!("_UID={uid}"),
        ]),
        _ => String::new(),
    };
    let qt_hits = qt_signature_pids(&qt_journal)
        .into_iter()
        .filter(|(_, _, ts)| match quota_at {
            Some(q) => *ts <= q && q - *ts <= ChronoDuration::hours(JOURNAL_ONLY_WINDOW_HOURS),
            None => true,
        })
        .collect::<Vec<_>>();
    let mut comms = qt_hits
        .iter()
        .map(|(_, c, _)| c.clone())
        .collect::<Vec<_>>();
    comms.sort();
    comms.dedup();
    let signature = if comms.is_empty() {
        SIGNATURE_NOT_READ
    } else {
        SIGNATURE_QT_TOGGLE
    };
    let uid = impact.quota_uids.first().cloned().unwrap_or_default();
    let fingerprint = journal_only_fingerprint(signature, &uid, &comms);
    let state_key = dbus_wedge_state_key(&fingerprint);
    if let Some(finding_fingerprint) = checkpointed_finding(
        store,
        &state_key,
        config.service.dbus_wedge_investigation_cooldown_seconds,
    )? {
        return Ok(Some(RunawayInvestigationOutcome {
            finding_fingerprint,
            created: false,
        }));
    }
    let target_library = if comms.is_empty() {
        None
    } else {
        installed_qt_dbus_library()
    };
    let target_package = target_library.as_ref().map(|(pkg, _)| pkg.clone());
    let victims = qt_hits
        .iter()
        .map(|(pid, comm, ts)| json!({"pid": pid, "comm": comm, "at": ts.to_rfc3339()}))
        .collect::<Vec<_>>();
    let title = if comms.is_empty() {
        "D-Bus broker quota exhausted (no live wedged client)".to_string()
    } else {
        format!(
            "D-Bus broker quota exhausted after {} stopped reading (QtDBus cross-thread watch toggle)",
            comms.join(", ")
        )
    };
    let summary = format!(
        "dbus-broker exhausted its per-UID quota in this boot and the wedged client is gone (restarted). \
         Broker impact: {}. {} Patch target: {} (inferred from the installed library, the process no longer exists).",
        impact_line(impact),
        if comms.is_empty() {
            "No process journal line with the QtDBus signature was found in the preceding window."
                .to_string()
        } else {
            format!(
                "Process(es) {} logged '{}' before the first quota line; mechanism: QtDBus qDBusToggleWatch() called from a non-D-Bus thread leaves the read watch disabled (QTBUG-69919 family).",
                comms.join(", "),
                QT_NOTIFIER_LINE
            )
        },
        target_package.as_deref().unwrap_or("unknown"),
    );
    let mut details = json!({
        "subsystem": DBUS_WEDGE_INVESTIGATION_SUBSYSTEM,
        "mode": "journal-only",
        "profile_target": {
            "name": comms.first().cloned().unwrap_or_else(|| "dbus-broker".to_string()),
            "package_name": target_package,
            "process_count": qt_hits.len(),
        },
        "loop_classification": signature,
        "loop_confidence": if comms.is_empty() { 0.3 } else { 0.6 },
        "loop_explanation": summary,
        "broker_impact": impact,
        "qt_signature_processes": victims,
    });
    if let Some(pkg) = classification_target_version(&details) {
        details["installed_package_version"] = json!(pkg);
    }
    add_env_context(&mut details);
    let finding = FindingInput {
        kind: "investigation".to_string(),
        title,
        severity: "medium".to_string(),
        fingerprint: fingerprint.clone(),
        summary,
        details,
        // The process is gone, so the artifact is the library that carries the
        // defect: without it propose-fix has no package to fetch source for.
        artifact: target_library.map(|(pkg, path)| ObservedArtifact {
            kind: "binary".to_string(),
            name: path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("libQt6DBus.so.6")
                .to_string(),
            path: Some(path),
            package_name: Some(pkg),
            repo_root: None,
            ecosystem: None,
            metadata: json!({
                "source": "dbus-wedge-investigation",
                "mode": "journal-only",
            }),
        }),
        repo_root: None,
        ecosystem: None,
    };
    let _ = store.record_finding(&finding)?;
    store.set_local_state(
        &state_key,
        &RunawayInvestigationCheckpoint {
            captured_at: now_rfc3339(),
            finding_fingerprint: fingerprint.clone(),
        },
    )?;
    Ok(Some(RunawayInvestigationOutcome {
        finding_fingerprint: fingerprint,
        created: true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS_WEDGED: &str = include_str!("dbus_wedge_fixtures/ss-wedged.txt");
    const BROKER_JOURNAL: &str = include_str!("dbus_wedge_fixtures/broker-quota.journal");
    const PLASMA_JOURNAL: &str =
        include_str!("dbus_wedge_fixtures/plasmashell-qsocketnotifier.journal");
    const BROKER_LINE: &str = "u_str ESTAB 0 61440 /run/user/1000/bus 2204815 * 2352315 users:((\"dbus-broker\",pid=4489,fd=127))";

    fn wedged_text() -> String {
        format!("{SS_WEDGED}{BROKER_LINE}\n")
    }

    fn connections(text: &str) -> Vec<BusConnectionSample> {
        bus_connections(&parse_ss_unix_sockets(text))
    }

    #[test]
    fn parses_ss_fixture_and_skips_header() {
        let sockets = parse_ss_unix_sockets(SS_WEDGED);
        assert_eq!(sockets.len(), 1);
        let s = &sockets[0];
        assert_eq!((s.recv_q, s.send_q), (224180, 0));
        assert_eq!((s.local_inode, s.peer_inode), (2352315, 2204815));
        assert_eq!(s.processes, vec![("plasmashell".to_string(), 34746, 6)]);
        assert_eq!(s.local_address, "*");
    }

    #[test]
    fn pairs_client_with_broker_and_records_broker_send_q() {
        let conns = connections(&wedged_text());
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].pid, 34746);
        assert_eq!(conns[0].recv_q, 224180);
        assert_eq!(conns[0].broker_send_q, 61440);
        assert_eq!(conns[0].bus_path, "/run/user/1000/bus");
    }

    #[test]
    fn socket_without_broker_peer_is_not_a_bus_connection() {
        assert!(connections(SS_WEDGED).is_empty());
    }

    #[test]
    fn selects_positive_wedge_from_fixture_on_both_samples() {
        let a = connections(&wedged_text());
        let b = connections(&wedged_text().replace("224180", "230000"));
        let wedges = select_dbus_wedges(&a, &b, 65536);
        assert_eq!(wedges.len(), 1);
        assert_eq!(wedges[0].pid, 34746);
        assert_eq!(wedges[0].recv_q_samples, [224180, 230000]);
        assert_eq!(wedges[0].broker_send_q_samples, [61440, 61440]);
    }

    #[test]
    fn rejects_zero_recv_q_and_decreasing_pair() {
        let zero = connections(&wedged_text().replace("224180", "0"));
        assert!(select_dbus_wedges(&zero, &zero, 65536).is_empty());
        let a = connections(&wedged_text());
        let draining = connections(&wedged_text().replace("224180", "100000"));
        assert!(select_dbus_wedges(&a, &draining, 65536).is_empty());
        // Above threshold only once: not a wedge.
        let low = connections(&wedged_text().replace("224180", "1000"));
        assert!(select_dbus_wedges(&low, &a, 65536).is_empty());
    }

    #[test]
    fn parses_mapped_dbus_libraries_from_maps() {
        let maps = "\
7f00 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libQt6DBus.so.6.11.2
7f01 r--p 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libQt6DBus.so.6.11.2
7f02 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libdbus-1.so.3.38.3
7f03 r-xp 00000000 08:01 3 /usr/lib/x86_64-linux-gnu/libsystemd.so.0.40.0
7f04 r-xp 00000000 08:01 4 /usr/lib/x86_64-linux-gnu/libgio-2.0.so.0.8000.0
7f05 r-xp 00000000 08:01 5 /usr/lib/x86_64-linux-gnu/libQt6Core.so.6.11.2
";
        let libs = parse_mapped_dbus_libraries(maps);
        assert_eq!(libs.len(), 4);
        assert!(libs.iter().any(|p| p.ends_with("libQt6DBus.so.6.11.2")));
        assert!(!libs.iter().any(|p| p.ends_with("libQt6Core.so.6.11.2")));
    }

    fn lib(path: &str, pkg: &str) -> MappedDbusLibrary {
        MappedDbusLibrary {
            path: path.to_string(),
            package: Some(pkg.to_string()),
        }
    }

    #[test]
    fn parses_dpkg_search_line_with_and_without_arch() {
        assert_eq!(
            parse_dpkg_search_line("libqt6dbus6:amd64: /usr/lib/x86_64-linux-gnu/libQt6DBus.so.6"),
            Some((
                "libqt6dbus6".to_string(),
                PathBuf::from("/usr/lib/x86_64-linux-gnu/libQt6DBus.so.6")
            ))
        );
        assert_eq!(
            parse_dpkg_search_line("libqt6dbus6: /usr/lib/libQt6DBus.so.6"),
            Some((
                "libqt6dbus6".to_string(),
                PathBuf::from("/usr/lib/libQt6DBus.so.6")
            ))
        );
        assert_eq!(
            parse_dpkg_search_line("dpkg-query: no path found matching pattern"),
            None
        );
    }

    #[test]
    fn qt_signature_with_mapped_libqt6dbus_targets_the_library_package() {
        assert!(journal_has_qt_signature(PLASMA_JOURNAL));
        let libs = vec![
            lib("/usr/lib/x86_64-linux-gnu/libdbus-1.so.3", "libdbus-1-3"),
            lib(
                "/usr/lib/x86_64-linux-gnu/libQt6DBus.so.6.11.2",
                "libqt6dbus6",
            ),
        ];
        let c = classify_dbus_wedge(true, &libs, Some("plasma-workspace"));
        assert_eq!(c.signature, SIGNATURE_QT_TOGGLE);
        assert_eq!(c.target_package.as_deref(), Some("libqt6dbus6"));
        assert_eq!(
            c.affected_application_package.as_deref(),
            Some("plasma-workspace")
        );
        assert!(c.mechanism.contains("qDBusToggleWatch"));
    }

    #[test]
    fn without_signature_target_is_exe_package() {
        let libs = vec![lib(
            "/usr/lib/x86_64-linux-gnu/libQt6DBus.so.6",
            "libqt6dbus6",
        )];
        let c = classify_dbus_wedge(false, &libs, Some("python3.13-minimal"));
        assert_eq!(c.signature, SIGNATURE_NOT_READ);
        assert_eq!(c.target_package.as_deref(), Some("python3.13-minimal"));
        // Signature line without Qt library mapped also falls back.
        let c = classify_dbus_wedge(true, &[], Some("foo"));
        assert_eq!(c.signature, SIGNATURE_NOT_READ);
        assert_eq!(c.target_package.as_deref(), Some("foo"));
    }

    #[test]
    fn parses_broker_impact_from_fixture() {
        let impact = parse_broker_impact(BROKER_JOURNAL);
        assert!(impact.quota_exhausted);
        assert_eq!(impact.quota_kinds, vec!["bytes"]);
        assert_eq!(impact.quota_uids, vec!["1000"]);
        assert_eq!(impact.disconnected_peers.len(), 15);
        assert_eq!(impact.disconnected_for_signal, 11);
        assert_eq!(impact.disconnected_for_operation, 4);
        assert_eq!(
            impact.first_quota_line_at.as_deref(),
            Some("2026-11-28T09:52:00+04:00")
        );
        assert!(!parse_broker_impact("nothing here\n").quota_exhausted);
    }

    #[test]
    fn qt_signature_pids_parse_pid_comm_and_time() {
        let hits = qt_signature_pids(PLASMA_JOURNAL);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].0, hits[0].1.as_str()), (34746, "plasmashell"));
        // journalctl short-iso uses +0400 without a colon.
        let line = "2026-11-28T08:13:35+0400 host plasmashell[1]: QSocketNotifier: Socket notifiers cannot be enabled or disabled from another thread";
        assert_eq!(qt_signature_pids(line).len(), 1);
    }

    #[test]
    fn prune_removes_wedge_findings_not_seen_again_and_keeps_opportunity_for_current() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("f.sqlite3")).unwrap();
        let mk = |fp: &str| FindingInput {
            kind: "investigation".to_string(),
            title: "D-Bus connection not read by x".to_string(),
            severity: "high".to_string(),
            fingerprint: fp.to_string(),
            summary: "s".to_string(),
            details: json!({"subsystem": DBUS_WEDGE_INVESTIGATION_SUBSYSTEM}),
            artifact: None,
            repo_root: None,
            ecosystem: None,
        };
        store.record_finding(&mk("keep")).unwrap();
        store.record_finding(&mk("gone")).unwrap();
        assert_eq!(store.count_opportunities(None).unwrap(), 2);
        store
            .prune_dbus_wedge_findings(&["keep".to_string()], "9999-01-01T00:00:00+00:00")
            .unwrap();
        let left = store.list_findings("investigation").unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].fingerprint, "keep");
        assert_eq!(store.count_opportunities(None).unwrap(), 1);
    }

    // 2026-11-30: plasmashell wedged with a full, static kernel buffer. The
    // queue never grew between samples and the broker side held nothing.
    const SS_STATIC_WEDGE: &str = include_str!("dbus_wedge_fixtures/ss-static-wedge-20261130.txt");

    #[test]
    fn detects_a_static_full_queue_with_an_empty_broker_send_queue() {
        let sample = connections(SS_STATIC_WEDGE);
        assert_eq!(sample.len(), 1);
        assert_eq!((sample[0].recv_q, sample[0].broker_send_q), (224444, 0));
        let wedges = select_dbus_wedges(&sample, &sample, 65536);
        assert_eq!(wedges.len(), 1);
        assert_eq!(wedges[0].pid, 526691);
        assert_eq!(wedges[0].recv_q_samples, [224444, 224444]);
        assert_eq!(wedges[0].bus_path, "/run/user/1000/bus");
    }

    fn wedge_finding(fp: &str) -> FindingInput {
        FindingInput {
            kind: "investigation".to_string(),
            title: "D-Bus connection not read by plasmashell".to_string(),
            severity: "high".to_string(),
            fingerprint: fp.to_string(),
            summary: "s".to_string(),
            details: json!({"subsystem": DBUS_WEDGE_INVESTIGATION_SUBSYSTEM}),
            artifact: None,
            repo_root: None,
            ecosystem: None,
        }
    }

    #[test]
    fn a_cleared_wedge_finding_survives_until_the_retention_window_ends() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("f.sqlite3")).unwrap();
        store.record_finding(&wedge_finding("cleared")).unwrap();
        // Wedge gone (empty current set), finding seen just now: keep it.
        let cutoff = (Utc::now() - ChronoDuration::days(FINDING_RETENTION_DAYS)).to_rfc3339();
        store.prune_dbus_wedge_findings(&[], &cutoff).unwrap();
        assert_eq!(store.list_findings("investigation").unwrap().len(), 1);
        // Past the window it goes.
        let future = (Utc::now() + ChronoDuration::days(1)).to_rfc3339();
        store.prune_dbus_wedge_findings(&[], &future).unwrap();
        assert!(store.list_findings("investigation").unwrap().is_empty());
    }

    #[test]
    fn a_deleted_finding_is_not_suppressed_by_its_cooldown_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("f.sqlite3")).unwrap();
        store.record_finding(&wedge_finding("fp1")).unwrap();
        store
            .set_local_state(
                "k",
                &RunawayInvestigationCheckpoint {
                    captured_at: now_rfc3339(),
                    finding_fingerprint: "fp1".to_string(),
                },
            )
            .unwrap();
        assert_eq!(
            checkpointed_finding(&store, "k", 3600).unwrap().as_deref(),
            Some("fp1")
        );
        let future = (Utc::now() + ChronoDuration::days(1)).to_rfc3339();
        store.prune_dbus_wedge_findings(&[], &future).unwrap();
        assert_eq!(checkpointed_finding(&store, "k", 3600).unwrap(), None);
    }

    #[test]
    fn detects_a_wedged_client_on_a_private_bus_address() {
        let text = SS_STATIC_WEDGE.replace("/run/user/1000/bus", "/tmp/dbus-AbCdEf0123");
        let sample = connections(&text);
        assert_eq!(sample.len(), 1);
        assert_eq!(sample[0].bus_path, "/tmp/dbus-AbCdEf0123");
        assert_eq!(select_dbus_wedges(&sample, &sample, 65536).len(), 1);
    }
}
