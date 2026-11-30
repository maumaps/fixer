use crate::config::FixerConfig;
use crate::models::{
    ClientHello, CodexAuthLease, CodexAuthLeaseStatus, CodexAuthMode, CodexJobSpec, CodexJobStatus,
    CodexLeaseBudget, EvidenceUpgradeRequest, FindingBundle, FindingInput, ImpossibleReason,
    InstallIdentity, LeaseBudgetPreset, ObservedArtifact, OpportunityRecord, ParticipationMode,
    ParticipationState, PatchAttempt, PatchDriver, ProposalRecord, ServerHello, SharedOpportunity,
    SubmissionEnvelope, SubmissionReceipt, SubmittedProposal, WorkOffer, WorkPullRequest,
    WorkerResultEnvelope,
};
use crate::native_provenance::enrich_runaway_native_executable_provenance;
use crate::pow::{mine_pow, verify_pow};
use crate::privacy::{consent_policy_digest, consent_policy_text, redact_string, redact_value};
use crate::proposal;
use crate::protocol::{current_binary_version, default_protocol_version};
use crate::storage::Store;
use crate::util::{command_exists, hash_text, now_rfc3339, read_text};
use crate::workspace::{ensure_workspace_for_opportunity, origin_is_debian_source_friendly};
use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone)]
struct LocalUserAccount {
    user: String,
    uid: u32,
    home: PathBuf,
    shell: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipationSnapshot {
    pub identity: InstallIdentity,
    pub state: ParticipationState,
    pub server_url: String,
    pub policy_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOutcome {
    pub hello: ServerHello,
    pub receipt: SubmissionReceipt,
    pub items_uploaded: usize,
    pub redactions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRunOutcome {
    pub hello: ServerHello,
    pub offer: WorkOffer,
    pub result: Option<WorkerResultEnvelope>,
}

const LOCAL_WORKER_BLOCKER_HISTORY_KEY: &str = "worker_local_blocker_history";
const MAX_LOCAL_WORKER_BLOCKERS: usize = 64;
const MAX_CLIENT_SUBMISSION_BUNDLE_BYTES: usize = 384 * 1024;
const SUBMITTED_WORKER_RESULT_MARKER: &str = "submitted-worker-result.json";
const UNRECOVERABLE_WORKER_RESULT_MARKER: &str = "unrecoverable-worker-result.json";
const OPPORTUNISTIC_DENIED_UNTIL_KEY: &str = "opportunistic_admission_denied_until";
const DEFAULT_OPPORTUNISTIC_RETRY_AFTER_SECONDS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalWorkerBlocker {
    cluster_id: String,
    blocker_kind: String,
    blocker_reason: String,
    error: String,
    created_at: String,
    cooldown_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LocalWorkerBlockerHistory {
    entries: Vec<LocalWorkerBlocker>,
}

#[derive(Debug, Clone)]
struct OpportunisticAdmissionClosed {
    reason: String,
    retry_after_seconds: i64,
}

pub fn bootstrap_codex_auth_user(
    store: &Store,
    config: &FixerConfig,
    user: &str,
    enable_linger: bool,
) -> Result<CodexAuthLeaseStatus> {
    require_local_admin_tools()?;
    if enable_linger {
        let status = Command::new("loginctl")
            .args(["enable-linger", user])
            .status()
            .with_context(|| format!("failed to enable linger for {user}"))?;
        if !status.success() {
            return Err(anyhow!("failed to enable linger for {user}"));
        }
    }
    let uid = lookup_uid(user)?;
    probe_user_codex_environment(user, uid)?;
    codex_auth_lease_status(store, config)
}

pub fn grant_codex_auth_lease(
    store: &Store,
    _config: &FixerConfig,
    user: &str,
    ttl_seconds: u64,
    budget_preset: LeaseBudgetPreset,
    allow_kernel: bool,
) -> Result<CodexAuthLease> {
    require_local_admin_tools()?;
    let uid = lookup_uid(user)?;
    probe_user_codex_environment(user, uid)?;
    let now = Utc::now();
    let lease = CodexAuthLease {
        user: user.to_string(),
        uid,
        granted_at: now.to_rfc3339(),
        expires_at: (now + ChronoDuration::seconds(ttl_seconds as i64)).to_rfc3339(),
        budget_preset: budget_preset.clone(),
        budget: lease_budget_for_preset(&budget_preset),
        allow_kernel,
        paused_reason: None,
        revoked_at: None,
        active_jobs: 0,
        jobs_started_day: now.format("%Y-%m-%d").to_string(),
        jobs_started_today: 0,
        recent_failures: Vec::new(),
    };
    store.save_codex_auth_lease(&lease)?;
    Ok(lease)
}

pub fn codex_auth_lease_status(
    store: &Store,
    config: &FixerConfig,
) -> Result<CodexAuthLeaseStatus> {
    let lease = store.load_codex_auth_lease()?;
    let mut notes = Vec::new();
    if config.patch.auth_mode != crate::models::CodexAuthMode::UserLease {
        notes.push("patch.auth_mode is not `user-lease`".to_string());
    }
    if let Some(lease) = &lease {
        if is_lease_revoked(lease) {
            notes.push("lease has been revoked".to_string());
        }
        if is_lease_expired(lease) {
            notes.push("lease has expired".to_string());
        }
        if let Some(reason) = lease.paused_reason.as_deref() {
            notes.push(format!("lease is paused: {reason}"));
        }
        if lease.budget_preset == LeaseBudgetPreset::Off {
            notes.push("lease budget preset is `off`".to_string());
        }
        match probe_user_codex_environment(&lease.user, lease.uid) {
            Ok(()) => {}
            Err(error) => notes.push(error.to_string()),
        }
    } else {
        notes.push("no active Codex auth lease is configured".to_string());
    }
    Ok(CodexAuthLeaseStatus {
        ready: notes.is_empty(),
        lease,
        notes,
    })
}

pub fn revoke_codex_auth_lease(store: &Store) -> Result<Option<CodexAuthLease>> {
    let Some(mut lease) = store.load_codex_auth_lease()? else {
        return Ok(None);
    };
    lease.revoked_at = Some(now_rfc3339());
    lease.paused_reason = Some("revoked by operator".to_string());
    lease.active_jobs = 0;
    store.save_codex_auth_lease(&lease)?;
    Ok(Some(lease))
}

#[derive(Debug, Clone)]
struct CodexWorkerAvailability {
    ready: bool,
    reason: Option<String>,
}

fn codex_worker_availability(
    store: &Store,
    config: &FixerConfig,
) -> Result<CodexWorkerAvailability> {
    match config.patch.driver {
        PatchDriver::Claude => {
            let ready = command_exists(&config.patch.claude_command);
            return Ok(CodexWorkerAvailability {
                ready,
                reason: (!ready).then(|| "Claude CLI is not installed on this host".to_string()),
            });
        }
        PatchDriver::Gemini => {
            let ready = command_exists(&config.patch.gemini_command);
            return Ok(CodexWorkerAvailability {
                ready,
                reason: (!ready).then(|| "Gemini CLI is not installed on this host".to_string()),
            });
        }
        PatchDriver::Aider => {
            let ready = command_exists(&config.patch.aider_command);
            return Ok(CodexWorkerAvailability {
                ready,
                reason: (!ready).then(|| "aider is not installed on this host".to_string()),
            });
        }
        PatchDriver::Codex => {}
    }
    let has_codex_binary =
        store.capability_available("codex")? || command_exists(&config.patch.codex_command);
    if !has_codex_binary {
        return Ok(CodexWorkerAvailability {
            ready: false,
            reason: Some("Codex is not installed on this host".to_string()),
        });
    }

    match config.patch.auth_mode {
        CodexAuthMode::RootDirect => Ok(CodexWorkerAvailability {
            ready: true,
            reason: None,
        }),
        CodexAuthMode::ServiceKey => match codex_service_home_status(config) {
            Ok(()) => Ok(CodexWorkerAvailability {
                ready: true,
                reason: None,
            }),
            Err(error) => Ok(CodexWorkerAvailability {
                ready: false,
                reason: Some(error.to_string()),
            }),
        },
        CodexAuthMode::UserLease => {
            let status = codex_auth_lease_status(store, config)?;
            Ok(CodexWorkerAvailability {
                ready: status.ready,
                reason: (!status.ready).then(|| {
                    format!(
                        "Codex auth lease is not ready on this host: {}",
                        status.notes.join("; ")
                    )
                }),
            })
        }
    }
}

fn codex_service_home_status(config: &FixerConfig) -> Result<()> {
    let Some(codex_home) = config.patch.codex_home.as_ref() else {
        return Err(anyhow!(
            "patch.codex_home must be set when patch.auth_mode is `service-key`"
        ));
    };
    if !codex_home.is_dir() {
        return Err(anyhow!(
            "patch.codex_home `{}` is not a directory",
            codex_home.display()
        ));
    }
    let config_path = codex_home.join("config.toml");
    if !config_path.is_file() {
        return Err(anyhow!(
            "patch.codex_home `{}` does not contain config.toml",
            codex_home.display()
        ));
    }
    let probe_path = codex_home.join(".fixer-write-test");
    fs::write(&probe_path, b"ok").with_context(|| {
        format!(
            "patch.codex_home `{}` is not writable; service-key Codex needs a state directory, not read-only /etc config",
            codex_home.display()
        )
    })?;
    let _ = fs::remove_file(probe_path);
    Ok(())
}

fn require_local_admin_tools() -> Result<()> {
    for tool in ["runuser", "systemd-run", "getent", "chown"] {
        if !command_exists(tool) {
            return Err(anyhow!(
                "required local helper `{tool}` is not available for user-leased Codex jobs"
            ));
        }
    }
    Ok(())
}

fn lookup_user_account(user: &str) -> Result<LocalUserAccount> {
    let output = Command::new("getent")
        .args(["passwd", user])
        .output()
        .with_context(|| format!("failed to look up user `{user}`"))?;
    if !output.status.success() {
        return Err(anyhow!("could not find local user `{user}`"));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let line = raw
        .lines()
        .next()
        .ok_or_else(|| anyhow!("`getent passwd {user}` returned no rows"))?;
    let mut fields = line.split(':');
    let account_name = fields.next().unwrap_or_default().to_string();
    let _password = fields.next();
    let uid = fields
        .next()
        .ok_or_else(|| anyhow!("passwd entry for `{user}` is missing a uid"))?
        .parse::<u32>()
        .with_context(|| format!("passwd entry for `{user}` has an invalid uid"))?;
    let _gid = fields.next();
    let _gecos = fields.next();
    let home = fields
        .next()
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("passwd entry for `{user}` is missing a home directory"))?;
    let shell = fields
        .next()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("/bin/sh")
        .to_string();
    Ok(LocalUserAccount {
        user: account_name,
        uid,
        home,
        shell,
    })
}

fn lookup_uid(user: &str) -> Result<u32> {
    Ok(lookup_user_account(user)?.uid)
}

fn user_runtime_dir(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}"))
}

fn codex_state_dir_paths(home: &Path) -> [PathBuf; 2] {
    [
        home.join(".cache").join("codex"),
        home.join(".local").join("share").join("codex"),
    ]
}

fn running_as_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                let suffix = line.strip_prefix("Uid:")?;
                suffix.split_whitespace().next()?.parse::<u32>().ok()
            })
        })
        == Some(0)
}

fn ensure_user_owned_dir_chain(user: &str, root: &Path, target: &Path) -> Result<()> {
    let relative = target.strip_prefix(root).with_context(|| {
        format!(
            "failed to prepare Codex state path {} outside {}",
            target.display(),
            root.display()
        )
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        if current.exists() {
            if current.is_dir() {
                continue;
            }
            return Err(anyhow!(
                "Codex state path {} exists but is not a directory",
                current.display()
            ));
        }
        fs::create_dir(&current)
            .with_context(|| format!("failed to create {}", current.display()))?;
        if running_as_root() {
            chown_path_recursive(user, &current)?;
        }
    }
    Ok(())
}

fn ensure_codex_state_dirs(account: &LocalUserAccount) -> Result<()> {
    for path in codex_state_dir_paths(&account.home) {
        ensure_user_owned_dir_chain(&account.user, &account.home, &path)?;
    }
    Ok(())
}

fn default_user_path(home: &Path) -> String {
    format!("{}/.local/bin:/usr/local/bin:/usr/bin:/bin", home.display())
}

fn resolve_user_login_path(account: &LocalUserAccount) -> Result<String> {
    let output = Command::new("runuser")
        .args([
            "-u",
            &account.user,
            "--",
            &account.shell,
            "-lc",
            "printf '%s' \"$PATH\"",
        ])
        .output()
        .with_context(|| format!("failed to resolve login PATH for {}", account.user))?;
    if !output.status.success() {
        return Ok(default_user_path(&account.home));
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        Ok(default_user_path(&account.home))
    } else {
        Ok(path)
    }
}

fn probe_user_codex_environment(user: &str, uid: u32) -> Result<()> {
    let account = lookup_user_account(user)?;
    if account.uid != uid {
        return Err(anyhow!(
            "lease for `{user}` expected uid {uid}, but the local account is {}",
            account.uid
        ));
    }
    ensure_codex_state_dirs(&account)?;
    let auth_path = account.home.join(".codex").join("auth.json");
    if !auth_path.exists() {
        return Err(anyhow!(
            "Codex auth was not found at {}; log in as `{}` before granting a lease",
            auth_path.display(),
            user
        ));
    }
    let runtime_dir = user_runtime_dir(uid);
    let bus_path = runtime_dir.join("bus");
    if !bus_path.exists() {
        return Err(anyhow!(
            "the user systemd manager for `{user}` is not available; log in as that user or enable linger"
        ));
    }
    let status = Command::new("runuser")
        .args(["-u", user, "--", "env"])
        .arg(format!("XDG_RUNTIME_DIR={}", runtime_dir.display()))
        .arg(format!(
            "DBUS_SESSION_BUS_ADDRESS=unix:path={}",
            bus_path.display()
        ))
        .arg("systemd-run")
        .args([
            "--user",
            "--wait",
            "--collect",
            "--pipe",
            "--quiet",
            "/usr/bin/true",
        ])
        .status()
        .with_context(|| format!("failed to probe the user systemd manager for `{user}`"))?;
    if !status.success() {
        return Err(anyhow!(
            "the user systemd manager for `{user}` is not ready to launch transient jobs"
        ));
    }
    Ok(())
}

fn lease_budget_for_preset(preset: &LeaseBudgetPreset) -> CodexLeaseBudget {
    match preset {
        LeaseBudgetPreset::Off => CodexLeaseBudget {
            max_active_jobs: 0,
            max_jobs_per_day: 0,
            job_timeout_seconds: 0,
        },
        LeaseBudgetPreset::Conservative => CodexLeaseBudget {
            max_active_jobs: 1,
            max_jobs_per_day: 6,
            job_timeout_seconds: 30 * 60,
        },
        LeaseBudgetPreset::Balanced => CodexLeaseBudget {
            max_active_jobs: 2,
            max_jobs_per_day: 18,
            job_timeout_seconds: 45 * 60,
        },
        LeaseBudgetPreset::Aggressive => CodexLeaseBudget {
            max_active_jobs: 4,
            max_jobs_per_day: 48,
            job_timeout_seconds: 60 * 60,
        },
    }
}

fn is_lease_revoked(lease: &CodexAuthLease) -> bool {
    lease.revoked_at.is_some()
}

fn is_lease_expired(lease: &CodexAuthLease) -> bool {
    DateTime::parse_from_rfc3339(&lease.expires_at)
        .map(|expires| expires.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(true)
}

fn current_lease_day() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

fn reset_daily_budget_if_needed(lease: &mut CodexAuthLease) {
    let today = current_lease_day();
    if lease.jobs_started_day != today {
        lease.jobs_started_day = today;
        lease.jobs_started_today = 0;
    }
}

fn prune_recent_failures(lease: &mut CodexAuthLease, window_seconds: u64) {
    let cutoff = Utc::now() - ChronoDuration::seconds(window_seconds as i64);
    lease.recent_failures.retain(|failure| {
        DateTime::parse_from_rfc3339(&failure.occurred_at)
            .map(|time| time.with_timezone(&Utc) >= cutoff)
            .unwrap_or(false)
    });
}

fn observed_active_codex_jobs(lease: &CodexAuthLease) -> Result<Option<u32>> {
    let machine = format!("{}@.host", lease.user);
    let output = Command::new("systemctl")
        .args([
            "--machine",
            &machine,
            "--user",
            "list-units",
            "fixer-codex-*",
            "--type=service",
            "--state=running,activating",
            "--plain",
            "--no-legend",
            "--no-pager",
        ])
        .output();
    let output = match output {
        Ok(output) => output,
        Err(_) => return Ok(None),
    };
    if !output.status.success() {
        return Ok(None);
    }
    let count = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    Ok(Some(count as u32))
}

fn reconcile_codex_auth_job_count(store: &Store, lease: &mut CodexAuthLease) -> Result<()> {
    let Some(observed_jobs) = observed_active_codex_jobs(lease)? else {
        return Ok(());
    };
    if observed_jobs != lease.active_jobs {
        lease.active_jobs = observed_jobs;
        store.save_codex_auth_lease(lease)?;
    }
    Ok(())
}

fn begin_codex_auth_job(store: &Store) -> Result<CodexAuthLease> {
    let mut lease = store
        .load_codex_auth_lease()?
        .ok_or_else(|| anyhow!("no active Codex auth lease is configured"))?;
    if is_lease_revoked(&lease) {
        return Err(anyhow!("the current Codex auth lease has been revoked"));
    }
    if is_lease_expired(&lease) {
        return Err(anyhow!("the current Codex auth lease has expired"));
    }
    if let Some(reason) = lease.paused_reason.as_deref() {
        return Err(anyhow!("the current Codex auth lease is paused: {reason}"));
    }
    reconcile_codex_auth_job_count(store, &mut lease)?;
    reset_daily_budget_if_needed(&mut lease);
    if lease.budget.max_active_jobs == 0 || lease.budget.max_jobs_per_day == 0 {
        return Err(anyhow!(
            "the current Codex auth lease budget is disabled (`{}`)",
            lease.budget_preset.as_str()
        ));
    }
    if lease.active_jobs >= lease.budget.max_active_jobs {
        return Err(anyhow!(
            "the current Codex auth lease is already using {} active jobs",
            lease.active_jobs
        ));
    }
    if lease.jobs_started_today >= lease.budget.max_jobs_per_day {
        return Err(anyhow!(
            "the current Codex auth lease has exhausted its daily budget ({})",
            lease.budget.max_jobs_per_day
        ));
    }
    lease.active_jobs += 1;
    lease.jobs_started_today += 1;
    store.save_codex_auth_lease(&lease)?;
    Ok(lease)
}

fn complete_codex_auth_job(
    store: &Store,
    config: &FixerConfig,
    status: Option<&CodexJobStatus>,
    command_failure: Option<&str>,
) -> Result<()> {
    let Some(mut lease) = store.load_codex_auth_lease()? else {
        return Ok(());
    };
    lease.active_jobs = lease.active_jobs.saturating_sub(1);
    prune_recent_failures(&mut lease, config.patch.lease_failure_pause_window_seconds);
    if let Some(status) = status {
        if let Some(kind) = status.failure_kind.as_deref() {
            lease
                .recent_failures
                .push(crate::models::CodexLeaseFailure {
                    occurred_at: now_rfc3339(),
                    kind: kind.to_string(),
                    message: status
                        .error
                        .clone()
                        .unwrap_or_else(|| "Codex job failed".to_string()),
                });
        } else {
            lease.recent_failures.clear();
        }
    } else if let Some(message) = command_failure {
        lease
            .recent_failures
            .push(crate::models::CodexLeaseFailure {
                occurred_at: now_rfc3339(),
                kind: "dispatch".to_string(),
                message: message.to_string(),
            });
    }
    prune_recent_failures(&mut lease, config.patch.lease_failure_pause_window_seconds);
    if lease.recent_failures.len() >= config.patch.lease_failure_pause_threshold as usize {
        lease.paused_reason = Some(format!(
            "auto-paused after {} recent Codex failures",
            lease.recent_failures.len()
        ));
    }
    store.save_codex_auth_lease(&lease)?;
    Ok(())
}

fn chown_path_recursive(user: &str, path: &Path) -> Result<()> {
    let ownership = format!("{user}:{user}");
    let status = Command::new("chown")
        .args(["-R", &ownership])
        .arg(path)
        .status()
        .with_context(|| format!("failed to hand {} to {}", path.display(), user))?;
    if !status.success() {
        return Err(anyhow!("failed to hand {} to {}", path.display(), user));
    }
    Ok(())
}

fn sanitize_unit_name(raw: &str) -> String {
    raw.chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => ch,
            _ => '-',
        })
        .collect()
}

fn render_command_failure(output: &std::process::Output) -> String {
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        format!("exit status {}", output.status)
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn run_codex_job_as_user(
    store: &Store,
    config: &FixerConfig,
    job: &CodexJobSpec,
) -> Result<CodexJobStatus> {
    require_local_admin_tools()?;
    let lease = begin_codex_auth_job(store)?;
    let result = (|| -> Result<CodexJobStatus> {
        let account = lookup_user_account(&lease.user)?;
        if account.uid != lease.uid {
            return Err(anyhow!(
                "lease for `{}` points at uid {}, but the local account resolved to {}",
                lease.user,
                lease.uid,
                account.uid
            ));
        }
        probe_user_codex_environment(&account.user, account.uid)?;
        chown_path_recursive(&account.user, &job.bundle_dir)?;
        let login_path = resolve_user_login_path(&account)?;
        let runtime_dir = user_runtime_dir(account.uid);
        let bus_path = runtime_dir.join("bus");
        let cache_home = account.home.join(".cache");
        let data_home = account.home.join(".local").join("share");
        let [cache_dir, data_dir] = codex_state_dir_paths(&account.home);
        let executable =
            std::env::current_exe().context("failed to resolve the fixer binary path")?;
        let auth_paths = [account.home.join(".codex"), cache_dir, data_dir];

        let mut command = Command::new("runuser");
        command.args(["-u", &account.user, "--", "env"]);
        command.arg(format!("XDG_RUNTIME_DIR={}", runtime_dir.display()));
        command.arg(format!("XDG_CACHE_HOME={}", cache_home.display()));
        command.arg(format!("XDG_DATA_HOME={}", data_home.display()));
        command.arg(format!(
            "DBUS_SESSION_BUS_ADDRESS=unix:path={}",
            bus_path.display()
        ));
        command.arg("systemd-run");
        command.args(["--user", "--wait", "--collect", "--pipe", "--quiet"]);
        command.arg(format!(
            "--unit=fixer-codex-{}",
            sanitize_unit_name(&job.job_id)
        ));
        command.arg(format!("--setenv=HOME={}", account.home.display()));
        command.arg(format!("--setenv=PATH={login_path}"));
        command.arg(format!(
            "--setenv=XDG_RUNTIME_DIR={}",
            runtime_dir.display()
        ));
        command.arg(format!("--setenv=XDG_CACHE_HOME={}", cache_home.display()));
        command.arg(format!("--setenv=XDG_DATA_HOME={}", data_home.display()));
        command.arg("-p").arg("NoNewPrivileges=yes");
        command.arg("-p").arg("PrivateTmp=yes");
        command.arg("-p").arg("ProtectSystem=strict");
        command.arg("-p").arg("ProtectHome=read-only");
        command.arg("-p").arg("RestrictSUIDSGID=yes");
        command.arg("-p").arg("ProtectControlGroups=yes");
        command.arg("-p").arg("ProtectKernelTunables=yes");
        command.arg("-p").arg("LockPersonality=yes");
        command.arg("-p").arg("UMask=0077");
        command.arg("-p").arg(format!(
            "WorkingDirectory={}",
            job.workspace.repo_root.display()
        ));
        command.arg("-p").arg(format!(
            "RuntimeMaxSec={}",
            lease.budget.job_timeout_seconds
        ));
        if let Some(memory_max) = config
            .patch
            .codex_memory_max
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "0")
        {
            command.arg("-p").arg(format!("MemoryMax={memory_max}"));
            command.arg("-p").arg("OOMPolicy=stop");
        }
        command
            .arg("-p")
            .arg(format!("ReadWritePaths={}", job.bundle_dir.display()));
        for path in auth_paths {
            command
                .arg("-p")
                .arg(format!("ReadWritePaths={}", path.display()));
        }
        command.arg(executable);
        command.arg("auth");
        command.arg("exec-job");
        command.arg("--job");
        command.arg(&job.bundle_dir);
        let output = command
            .output()
            .context("failed to launch the transient user-scoped Codex job")?;
        if !output.status.success() {
            return Err(anyhow!(
                "the transient user-scoped Codex job failed: {}",
                render_command_failure(&output)
            ));
        }
        proposal::load_codex_job_status(&job.bundle_dir)
    })();

    match result {
        Ok(status) => {
            complete_codex_auth_job(store, config, Some(&status), None)?;
            Ok(status)
        }
        Err(error) => {
            complete_codex_auth_job(store, config, None, Some(&error.to_string()))?;
            Err(error)
        }
    }
}

fn create_worker_codex_proposal(
    store: &Store,
    config: &FixerConfig,
    lease_id: &str,
    install_id: &str,
    issue: &crate::models::IssueCluster,
    opportunity: &OpportunityRecord,
    workspace: &crate::models::PreparedWorkspace,
) -> Result<crate::models::ProposalRecord> {
    let tool_name = match config.patch.driver {
        PatchDriver::Codex => "codex",
        PatchDriver::Claude => "claude",
        PatchDriver::Gemini => "gemini",
        PatchDriver::Aider => "aider",
    };
    match config.patch.driver {
        PatchDriver::Claude | PatchDriver::Gemini | PatchDriver::Aider => {
            proposal::create_proposal_with_prior_patch(
                store,
                config,
                opportunity,
                workspace,
                issue.best_patch.as_ref(),
                tool_name,
            )
        }
        PatchDriver::Codex => match config.patch.auth_mode {
            CodexAuthMode::RootDirect | CodexAuthMode::ServiceKey => {
                proposal::create_proposal_with_prior_patch(
                    store,
                    config,
                    opportunity,
                    workspace,
                    issue.best_patch.as_ref(),
                    tool_name,
                )
            }
            CodexAuthMode::UserLease => {
                let lease = store
                    .load_codex_auth_lease()?
                    .ok_or_else(|| anyhow!("no active Codex auth lease is configured"))?;
                let mut job = proposal::prepare_codex_job_with_prior_patch(
                    config,
                    opportunity,
                    workspace,
                    issue.best_patch.as_ref(),
                    &lease.user,
                    lease.allow_kernel,
                )?;
                let _ = proposal::attach_prior_validation_failure(
                    store,
                    opportunity.id,
                    &job.bundle_dir.join("evidence.json"),
                    &job.prompt_path,
                );
                job.worker_lease_id = Some(lease_id.to_string());
                job.worker_issue_id = Some(issue.id.clone());
                job.worker_install_id = Some(install_id.to_string());
                fs::write(
                    job.bundle_dir.join("job.json"),
                    serde_json::to_vec_pretty(&job)?,
                )?;
                let status = run_codex_job_as_user(store, config, &job)?;
                let stored_state = proposal::stored_proposal_state(&status, &job.bundle_dir);
                proposal::record_codex_provider_outcome(store, config, &stored_state)?;
                // The row exists before validation runs, so the verdict is keyed to
                // this proposal, and it is born "needs validation", never `ready`.
                let initial_state = if config.validation.enabled && stored_state == "ready" {
                    crate::validation::STATE_VALIDATION_PENDING.to_string()
                } else {
                    stored_state.clone()
                };
                let created = store.create_proposal(
                    opportunity.id,
                    tool_name,
                    &initial_state,
                    &job.bundle_dir,
                    status.output_path.as_deref(),
                )?;
                let final_state = crate::validation::validate_ready_proposal(
                    store,
                    config,
                    opportunity.id,
                    Some(created.id),
                    &job.bundle_dir,
                    &stored_state,
                )?;
                store.update_proposal_state(
                    created.id,
                    &final_state,
                    status.output_path.as_deref(),
                )
            }
        },
    }
}

pub fn opt_in(
    store: &Store,
    config: &FixerConfig,
    mode: ParticipationMode,
    richer_evidence_allowed: bool,
) -> Result<ParticipationSnapshot> {
    let identity = store.ensure_install_identity()?;
    let state = ParticipationState {
        mode,
        consented_at: Some(now_rfc3339()),
        consent_policy_version: Some(config.privacy.policy_version.clone()),
        consent_policy_digest: Some(consent_policy_digest(&config.privacy.policy_version)),
        opt_out_at: None,
        richer_evidence_allowed,
    };
    store.save_participation_state(&state)?;
    Ok(ParticipationSnapshot {
        identity,
        state,
        server_url: config.network.server_url.clone(),
        policy_text: consent_policy_text(&config.privacy.policy_version),
    })
}

pub fn opt_out(store: &Store, config: &FixerConfig) -> Result<ParticipationSnapshot> {
    let identity = store.ensure_install_identity()?;
    let mut state = store
        .load_participation_state()?
        .unwrap_or_else(|| default_participation_state(config));
    state.mode = ParticipationMode::LocalOnly;
    state.opt_out_at = Some(now_rfc3339());
    store.save_participation_state(&state)?;
    Ok(ParticipationSnapshot {
        identity,
        state,
        server_url: config.network.server_url.clone(),
        policy_text: consent_policy_text(&config.privacy.policy_version),
    })
}

pub fn participation_snapshot(
    store: &Store,
    config: &FixerConfig,
) -> Result<ParticipationSnapshot> {
    Ok(ParticipationSnapshot {
        identity: store.ensure_install_identity()?,
        state: store
            .load_participation_state()?
            .unwrap_or_else(|| default_participation_state(config)),
        server_url: config.network.server_url.clone(),
        policy_text: consent_policy_text(&config.privacy.policy_version),
    })
}

pub fn sync_once(store: &Store, config: &FixerConfig) -> Result<SyncOutcome> {
    let participation = participation_snapshot(store, config)?;
    if config.privacy.require_opt_in_for_upload && !participation.state.mode.can_submit() {
        return Err(anyhow!(
            "network participation is disabled; run `fixer opt-in --mode submitter` or `submitter+worker` first"
        ));
    }
    let hello_request =
        build_client_hello(store, config, &participation.identity, &participation.state)?;

    let hello = post_json::<_, ServerHello>(config, "v1/install/hello", &hello_request)?;
    ensure_server_hello_compatible(&hello)?;
    let bundle = fit_submission_bundle_to_payload_budget(build_submission_bundle(
        store,
        config,
        &participation,
    )?)?;
    if bundle.items.is_empty() && bundle.proposals.is_empty() {
        return Err(anyhow!(
            "no opportunities or ready proposals available for submission"
        ));
    }
    let content_hash = hash_text(serde_json::to_vec(&bundle)?);
    let proof = mine_pow(
        &participation.identity.install_id,
        &content_hash,
        hello
            .submission_pow_difficulty
            .max(config.network.submission_pow_difficulty),
    );
    let envelope = SubmissionEnvelope {
        client: hello_request,
        content_hash,
        proof_of_work: proof,
        bundle,
    };
    let receipt = post_json::<_, SubmissionReceipt>(config, "v1/submissions", &envelope)?;
    remember_synced_issue_links(store, &envelope.bundle, &receipt)?;
    remember_published_proposals(store, &envelope.bundle, &receipt)?;
    store.set_local_state("last_sync_at", &now_rfc3339())?;
    store.set_local_state("last_sync_receipt", &receipt)?;
    Ok(SyncOutcome {
        hello,
        receipt,
        items_uploaded: envelope.bundle.items.len(),
        redactions: envelope.bundle.redactions,
    })
}

pub fn worker_once(store: &Store, config: &FixerConfig) -> Result<WorkerRunOutcome> {
    let participation = participation_snapshot(store, config)?;
    if !participation.state.mode.can_work() {
        return Err(anyhow!(
            "worker participation is disabled; run `fixer opt-in --mode submitter+worker` first"
        ));
    }
    let codex_worker = codex_worker_availability(store, config)?;
    if !codex_worker.ready {
        return Err(anyhow!(
            "{}",
            codex_worker.reason.unwrap_or_else(|| {
                "Codex worker is not ready on this host, so it cannot accept worker leases"
                    .to_string()
            })
        ));
    }
    let hello_request =
        build_client_hello(store, config, &participation.identity, &participation.state)?;
    let hello = post_json::<_, ServerHello>(config, "v1/install/hello", &hello_request)?;
    ensure_server_hello_compatible(&hello)?;
    if !hello.worker_allowed {
        return Ok(WorkerRunOutcome {
            hello,
            offer: WorkOffer {
                message: "server says this install is not yet trusted for worker leases"
                    .to_string(),
                lease: None,
            },
            result: None,
        });
    }
    if let Some(recovered) = recover_unpublished_worker_result(store, config, &participation)? {
        let endpoint = format!("v1/work/{}/result", recovered.lease_id);
        match post_json::<_, WorkerResultEnvelope>(config, &endpoint, &recovered.result) {
            Ok(submitted) => {
                mark_worker_result_submitted(&recovered.bundle_dir, &submitted)?;
                store.set_local_state("last_worker_result", &submitted)?;
                return Ok(WorkerRunOutcome {
                    hello,
                    offer: WorkOffer {
                        message: format!(
                            "published completed local worker bundle {} before requesting fresh work",
                            recovered.bundle_dir.display()
                        ),
                        lease: None,
                    },
                    result: Some(submitted),
                });
            }
            Err(error) if is_expired_worker_result_error(&error) => {
                mark_worker_result_unrecoverable(&recovered.bundle_dir, &recovered.result, &error)?;
                store.clear_local_state("last_worker_result")?;
            }
            Err(error) => return Err(error),
        }
    }
    // A rate-limited or unavailable provider is "retry later": do not lease
    // work (and so do not burn an attempt on a cluster) until the backoff ends.
    if let Some(until) = proposal::codex_provider_deferred_until(store)? {
        return Ok(WorkerRunOutcome {
            hello,
            offer: WorkOffer {
                message: format!(
                    "Codex provider is rate limited or unavailable; not leasing work until {}",
                    until.to_rfc3339()
                ),
                lease: None,
            },
            result: None,
        });
    }
    if let Some(denied_until) = opportunistic_cached_denial(store, config)? {
        if denied_until > Utc::now() {
            return Ok(WorkerRunOutcome {
                hello,
                offer: WorkOffer {
                    message: format!(
                        "opportunistic Codex burn window is closed until {}",
                        denied_until.to_rfc3339()
                    ),
                    lease: None,
                },
                result: None,
            });
        }
    }
    if let Some(denial) = opportunistic_admission_denial(store, config)? {
        return Ok(WorkerRunOutcome {
            hello,
            offer: WorkOffer {
                message: denial.reason,
                lease: None,
            },
            result: None,
        });
    }

    let work_payload_hash = hash_text(serde_json::to_vec(&hello_request)?);
    let work_request = WorkPullRequest {
        client: hello_request,
        proof_of_work: mine_pow(
            &participation.identity.install_id,
            &work_payload_hash,
            hello
                .worker_pow_difficulty
                .max(config.network.worker_pow_difficulty),
        ),
    };
    let mut offer = post_json::<_, WorkOffer>(config, "v1/work/pull", &work_request)?;
    let Some(lease) = offer.lease.clone() else {
        return Ok(WorkerRunOutcome {
            hello,
            offer,
            result: None,
        });
    };

    let opportunity = materialize_shared_opportunity(store, &lease.issue.representative)?;
    let supports_process_report = proposal::supports_process_investigation_report(&opportunity);
    if supports_process_report && process_investigation_prefers_report_only(&opportunity) {
        let blocker = process_investigation_report_only_blocker_for_opportunity(&opportunity);
        let report = proposal::create_process_investigation_report_proposal(
            store,
            config,
            &opportunity,
            Some(blocker.human_message),
        )?;
        let submission_bundle = proposal::prepare_submission(store, report.id).ok();
        let summary = if blocker.machine_reason == "weak-unknown-runaway-evidence" {
            format!(
                "{} Fixer produced a diagnosis report and intentionally skipped an automatic package patch attempt because the evidence is not specific enough to choose a safe source change.",
                process_investigation_worker_summary(&opportunity)
            )
        } else {
            format!(
                "{} Fixer produced a diagnosis report and intentionally skipped a package patch attempt because the wait appears to be below user space.",
                process_investigation_worker_summary(&opportunity)
            )
        };
        let evidence_request = weak_runaway_evidence_upgrade_request(
            &opportunity,
            &lease.issue.id,
            Some(&participation.identity.install_id),
        );
        let result = WorkerResultEnvelope {
            lease_id: lease.lease_id.clone(),
            attempt: PatchAttempt {
                cluster_id: lease.issue.id,
                install_id: participation.identity.install_id.clone(),
                outcome: "report".to_string(),
                state: report.state.clone(),
                summary,
                bundle_path: Some(report.bundle_path.display().to_string()),
                output_path: report
                    .output_path
                    .as_ref()
                    .map(|path| path.display().to_string()),
                validation_status: Some(report.state.clone()),
                details: json!({
                    "local_proposal_id": report.id,
                    "local_submission_bundle": submission_bundle.map(|path| path.display().to_string()),
                    "local_opportunity_id": opportunity.id,
                    "diagnosis": process_investigation_worker_diagnosis(&opportunity),
                    "report_only_reason": blocker.machine_reason,
                }),
                created_at: now_rfc3339(),
            },
            impossible_reason: None,
            evidence_request,
        };
        let endpoint = format!("v1/work/{}/result", lease.lease_id);
        let submitted = post_json::<_, WorkerResultEnvelope>(config, &endpoint, &result)?;
        store.set_local_state("last_worker_result", &submitted)?;
        return Ok(WorkerRunOutcome {
            hello,
            offer,
            result: Some(submitted),
        });
    }
    let result = match ensure_workspace_for_opportunity(config, &opportunity) {
        Ok(workspace) => {
            let investigation_report = if supports_process_report {
                proposal::create_process_investigation_report_proposal(
                    store,
                    config,
                    &opportunity,
                    None,
                )
                .ok()
            } else {
                None
            };
            match create_worker_codex_proposal(
                store,
                config,
                &lease.lease_id,
                &participation.identity.install_id,
                &lease.issue,
                &opportunity,
                &workspace,
            ) {
                Ok(local_proposal) if local_proposal.state == proposal::PROPOSAL_STATE_DEFERRED => {
                    // Nothing was learned about the cluster, so no attempt is
                    // reported; the lease simply runs out and the provider
                    // backoff keeps the next poll from leasing again.
                    offer.message = format!(
                        "worker lease {} deferred: Codex provider rate limited or unavailable",
                        lease.lease_id
                    );
                    return Ok(WorkerRunOutcome {
                        hello,
                        offer,
                        result: None,
                    });
                }
                Ok(local_proposal) => {
                    let submission_bundle =
                        proposal::prepare_submission(store, local_proposal.id).ok();
                    let diagnosis_bundle = investigation_report
                        .as_ref()
                        .and_then(|report| proposal::prepare_submission(store, report.id).ok());
                    let mut details = serde_json::Map::from_iter([
                        ("local_proposal_id".to_string(), json!(local_proposal.id)),
                        (
                            "local_submission_bundle".to_string(),
                            json!(submission_bundle.map(|path| path.display().to_string())),
                        ),
                        (
                            "diagnosis_proposal_id".to_string(),
                            json!(investigation_report.as_ref().map(|report| report.id)),
                        ),
                        (
                            "diagnosis_submission_bundle".to_string(),
                            json!(diagnosis_bundle.map(|path| path.display().to_string())),
                        ),
                        (
                            "diagnosis_bundle_path".to_string(),
                            json!(
                                investigation_report
                                    .as_ref()
                                    .map(|report| report.bundle_path.display().to_string())
                            ),
                        ),
                        ("local_opportunity_id".to_string(), json!(opportunity.id)),
                        (
                            "diagnosis".to_string(),
                            process_investigation_worker_diagnosis(&opportunity),
                        ),
                        ("workspace".to_string(), json!(workspace)),
                        (
                            "worker_fixer_version".to_string(),
                            json!(current_binary_version()),
                        ),
                    ]);
                    if let Ok(job_status) =
                        proposal::load_codex_job_status(&local_proposal.bundle_path)
                    {
                        append_job_status_details(&mut details, &job_status);
                    }
                    if let Some(best_patch) = lease.issue.best_patch.as_ref() {
                        details.insert(
                            "supersedes_patch_created_at".to_string(),
                            json!(best_patch.created_at),
                        );
                        if let Some(version) = best_patch
                            .details
                            .get("worker_fixer_version")
                            .and_then(Value::as_str)
                            .or_else(|| {
                                best_patch
                                    .details
                                    .get("fixer_version")
                                    .and_then(Value::as_str)
                            })
                        {
                            details.insert(
                                "supersedes_patch_fixer_version".to_string(),
                                json!(version),
                            );
                        }
                    }
                    if let Ok(public_session) =
                        proposal::load_published_codex_session(&local_proposal.bundle_path)
                    {
                        details.insert("published_session".to_string(), public_session);
                    }
                    let published_session = details.get("published_session").cloned();
                    let published_session_ref = published_session.as_ref();
                    let invalidates_prior_patch = prior_patch_review_rejected_for_refresh(
                        &local_proposal,
                        lease.issue.best_patch.as_ref(),
                    );
                    let is_triage_ready = local_proposal_completed(&local_proposal.state)
                        && !published_session_has_diff(published_session_ref)
                        && published_session_marks_successful_triage(published_session_ref);
                    if is_triage_ready {
                        details.insert(
                            "report_only_reason".to_string(),
                            json!(worker_triage_reason(published_session_ref)),
                        );
                        details.insert(
                            "handoff".to_string(),
                            worker_triage_handoff(&opportunity, published_session_ref),
                        );
                    }
                    if let Some(status) = invalidates_prior_patch.as_ref() {
                        details.insert("invalidates_best_patch".to_string(), json!(true));
                        details.insert("report_only_reason".to_string(), json!("stale-best-patch"));
                        if let Some(best_patch) = lease.issue.best_patch.as_ref() {
                            details.insert(
                                "invalidates_patch_created_at".to_string(),
                                json!(best_patch.created_at.clone()),
                            );
                        }
                        if let Some(kind) = status.failure_kind.as_deref() {
                            details.insert("patch_refresh_failure_kind".to_string(), json!(kind));
                        }
                        if let Some(error) = status.error.as_deref() {
                            details.insert("patch_refresh_error".to_string(), json!(error));
                        }
                    }
                    let publication_blocker =
                        published_session_publication_blocker(&opportunity, published_session_ref);
                    if let Some(blocker) = publication_blocker.as_deref() {
                        append_publication_repair_details(&mut details, blocker);
                        if let Some(best_patch) = lease.issue.best_patch.as_ref() {
                            details.insert("invalidates_best_patch".to_string(), json!(true));
                            details.insert(
                                "invalidates_patch_created_at".to_string(),
                                json!(best_patch.created_at.clone()),
                            );
                        }
                    }
                    // Validation result. Old servers ignore unknown `details` keys;
                    // a diff that failed validation travels as an ordinary failed
                    // patch attempt (state `failed`), which every server version knows.
                    let validation_failed =
                        local_proposal.state == crate::validation::STATE_VALIDATION_FAILED;
                    // From the daemon-owned validation_runs row of this proposal,
                    // redacted; the bundle is owned by the lease user and is not
                    // consulted.
                    let fixer_validation =
                        crate::validation::public_validation_details(store, local_proposal.id);
                    let fixer_validated = fixer_validation
                        .as_ref()
                        .is_some_and(crate::validation::validation_passed);
                    if let Some(validation) = fixer_validation {
                        details.insert("validation".to_string(), validation);
                    }
                    if fixer_validated {
                        // The board and the server's ranking already know this key.
                        details.insert("validation_quality".to_string(), json!("passed"));
                    }
                    if validation_failed {
                        details.insert("patch_failure_kind".to_string(), json!("validation"));
                    }
                    WorkerResultEnvelope {
                        lease_id: lease.lease_id.clone(),
                        attempt: PatchAttempt {
                            cluster_id: lease.issue.id,
                            install_id: participation.identity.install_id.clone(),
                            outcome: if publication_blocker.is_some() {
                                "report".to_string()
                            } else if is_triage_ready {
                                "triage".to_string()
                            } else if invalidates_prior_patch.is_some() {
                                "report".to_string()
                            } else {
                                "patch".to_string()
                            },
                            // The wire protocol knows `ready` + outcome `triage`;
                            // the local `diagnosis` state maps onto it.
                            state: if invalidates_prior_patch.is_some() {
                                "ready".to_string()
                            } else if local_proposal.state == proposal::PROPOSAL_STATE_DIAGNOSIS {
                                "ready".to_string()
                            } else if validation_failed {
                                "failed".to_string()
                            } else {
                                local_proposal.state.clone()
                            },
                            summary: if let Some(blocker) = publication_blocker.as_deref() {
                                format!(
                                    "Fixer withheld a ready local patch from the public best-patch slot after a publication-quality check: {blocker}"
                                )
                            } else if invalidates_prior_patch.is_some() {
                                if supports_process_report {
                                    format!(
                                        "{} Fixer re-reviewed the previous patch, found it stale or incorrect, and reopened the issue for another pass. No replacement patch survived review yet.",
                                        process_investigation_worker_summary(&opportunity)
                                    )
                                } else {
                                    "Fixer re-reviewed the previous patch, found it stale or incorrect, and reopened the issue for another pass. No replacement patch survived review yet."
                                        .to_string()
                                }
                            } else if local_proposal_completed(&local_proposal.state) {
                                if is_triage_ready {
                                    if supports_process_report {
                                        format!(
                                            "{} A diagnosis report and external handoff were created locally.",
                                            process_investigation_worker_summary(&opportunity)
                                        )
                                    } else {
                                        "A diagnosis and external handoff were created locally. Review it and report it to the likely owner."
                                            .to_string()
                                    }
                                } else if supports_process_report {
                                    format!(
                                        "{} A diagnosis report and patch proposal were created locally.",
                                        process_investigation_worker_summary(&opportunity)
                                    )
                                } else {
                                    "Patch proposal created locally. Review it and submit it upstream if it looks correct."
                                        .to_string()
                                }
                            } else if validation_failed {
                                "The patch proposal's diff did not survive validation: it was applied to the pristine source and built in a sandbox, and that failed. The failure excerpt is in the attempt details."
                                    .to_string()
                            } else {
                                if supports_process_report {
                                    format!(
                                        "{} The diagnosis was captured, but the patch proposal did not complete cleanly.",
                                        process_investigation_worker_summary(&opportunity)
                                    )
                                } else {
                                    "Worker attempted a patch but the local proposal did not complete cleanly."
                                        .to_string()
                                }
                            },
                            bundle_path: Some(local_proposal.bundle_path.display().to_string()),
                            output_path: local_proposal
                                .output_path
                                .as_ref()
                                .map(|path| path.display().to_string()),
                            validation_status: Some(if publication_blocker.is_some() {
                                "review-rejected".to_string()
                            } else if invalidates_prior_patch.is_some() {
                                "review-rejected".to_string()
                            } else if fixer_validated {
                                "validated".to_string()
                            } else {
                                local_proposal.state.clone()
                            }),
                            details: Value::Object(details),
                            created_at: now_rfc3339(),
                        },
                        impossible_reason: None,
                        evidence_request: None,
                    }
                }
                Err(error) => {
                    if let Some(report) = investigation_report {
                        let patch_error = error.to_string();
                        if supports_process_report
                            && !should_publish_process_investigation_blocker(&patch_error)
                        {
                            let blocker =
                                record_local_worker_blocker(store, &lease.issue.id, &patch_error)?;
                            offer.message = format!(
                                "worker lease {} hit a local blocker on this host ({}); Fixer recorded it and reported the diagnosis once so the shared queue can cool down",
                                lease.lease_id, blocker.blocker_reason
                            );
                        }
                        let _ = proposal::annotate_process_investigation_report_blocker(
                            &report.bundle_path,
                            &patch_error,
                        );
                        let submission_bundle = proposal::prepare_submission(store, report.id).ok();
                        WorkerResultEnvelope {
                            lease_id: lease.lease_id.clone(),
                            attempt: PatchAttempt {
                                cluster_id: lease.issue.id,
                                install_id: participation.identity.install_id.clone(),
                                outcome: "report".to_string(),
                                state: report.state.clone(),
                                summary: process_investigation_blocked_patch_summary(
                                    &opportunity,
                                    &patch_error,
                                ),
                                bundle_path: Some(report.bundle_path.display().to_string()),
                                output_path: report
                                    .output_path
                                    .as_ref()
                                    .map(|path| path.display().to_string()),
                                validation_status: Some(report.state.clone()),
                                details: json!({
                                    "local_proposal_id": report.id,
                                    "local_submission_bundle": submission_bundle.map(|path| path.display().to_string()),
                                    "local_opportunity_id": opportunity.id,
                                    "diagnosis": process_investigation_worker_diagnosis(&opportunity),
                                    "patch_error": patch_error,
                                    "automatic_patch_blocker_kind": proposal::process_investigation_blocker_kind(&patch_error),
                                    "report_only_reason": process_investigation_report_only_reason_for_error(&patch_error),
                                    "workspace": workspace,
                                    "local_blocker_cooldown_seconds": process_investigation_blocker_cooldown_seconds(&patch_error),
                                }),
                                created_at: now_rfc3339(),
                            },
                            impossible_reason: None,
                            evidence_request: None,
                        }
                    } else {
                        build_impossible_result(
                            &participation.identity.install_id,
                            lease.issue.id,
                            &lease.lease_id,
                            "codex-execution",
                            &error.to_string(),
                            json!({"local_opportunity_id": opportunity.id}),
                        )
                    }
                }
            }
        }
        Err(error) => {
            if supports_process_report {
                match proposal::create_process_investigation_report_proposal(
                    store,
                    config,
                    &opportunity,
                    Some(&error.to_string()),
                ) {
                    Ok(report) => {
                        let submission_bundle = proposal::prepare_submission(store, report.id).ok();
                        let workspace_error = error.to_string();
                        let workspace_classification =
                            workspace_blocker_classification(&opportunity, &workspace_error);
                        let handoff = workspace_classification
                            .as_ref()
                            .map(|_| workspace_blocked_handoff(&opportunity, &workspace_error));
                        WorkerResultEnvelope {
                            lease_id: lease.lease_id.clone(),
                            attempt: PatchAttempt {
                                cluster_id: lease.issue.id,
                                install_id: participation.identity.install_id.clone(),
                                outcome: "report".to_string(),
                                state: report.state.clone(),
                                summary: process_investigation_blocked_patch_summary(
                                    &opportunity,
                                    &workspace_error,
                                ),
                                bundle_path: Some(report.bundle_path.display().to_string()),
                                output_path: report
                                    .output_path
                                    .as_ref()
                                    .map(|path| path.display().to_string()),
                                validation_status: Some(report.state.clone()),
                                details: json!({
                                    "local_proposal_id": report.id,
                                    "local_submission_bundle": submission_bundle.map(|path| path.display().to_string()),
                                    "local_opportunity_id": opportunity.id,
                                    "diagnosis": process_investigation_worker_diagnosis(&opportunity),
                                    "workspace_error": workspace_error,
                                    "automatic_patch_blocker_kind": proposal::process_investigation_blocker_kind(&workspace_error),
                                    "report_only_reason": process_investigation_report_only_reason_for_error(&workspace_error),
                                    "workspace_classification": workspace_classification,
                                    "workspace_acquisition_note": format!("Fixer could not prepare a patchable workspace: {}", error),
                                    "handoff": handoff,
                                }),
                                created_at: now_rfc3339(),
                            },
                            impossible_reason: None,
                            evidence_request: None,
                        }
                    }
                    Err(report_error) => build_internal_only_impossible_result(
                        &participation.identity.install_id,
                        lease.issue.id,
                        &lease.lease_id,
                        "workspace-acquisition",
                        "Fixer hit an internal error while recording the diagnosis for this workspace failure",
                        &format!("{error}; failed to create diagnostic report: {report_error}"),
                        json!({
                            "local_opportunity_id": opportunity.id,
                            "package_name": opportunity.evidence.get("package_name"),
                            "repo_root": opportunity.repo_root.as_ref().map(|path| path.display().to_string()),
                            "diagnosis": process_investigation_worker_diagnosis(&opportunity),
                        }),
                    ),
                }
            } else {
                build_impossible_result(
                    &participation.identity.install_id,
                    lease.issue.id,
                    &lease.lease_id,
                    "workspace-acquisition",
                    &error.to_string(),
                    json!({
                        "local_opportunity_id": opportunity.id,
                        "package_name": opportunity.evidence.get("package_name"),
                        "repo_root": opportunity.repo_root.as_ref().map(|path| path.display().to_string()),
                    }),
                )
            }
        }
    };

    let endpoint = format!("v1/work/{}/result", lease.lease_id);
    let submitted = match post_json::<_, WorkerResultEnvelope>(config, &endpoint, &result) {
        Ok(submitted) => submitted,
        Err(error) if is_expired_worker_result_error(&error) => {
            if let Some(bundle_path) = result.attempt.bundle_path.as_deref() {
                let _ = mark_worker_result_unrecoverable(Path::new(bundle_path), &result, &error);
            }
            store.clear_local_state("last_worker_result")?;
            return Err(error.context(
                "worker lease expired after the local patch attempt completed; \
                 the result was marked unrecoverable so the next worker run can request fresh work",
            ));
        }
        Err(error) => return Err(error),
    };
    if let Some(bundle_path) = result.attempt.bundle_path.as_deref() {
        let _ = mark_worker_result_submitted(Path::new(bundle_path), &submitted);
    }
    store.set_local_state("last_worker_result", &submitted)?;
    Ok(WorkerRunOutcome {
        hello,
        offer,
        result: Some(submitted),
    })
}

#[derive(Debug)]
struct RecoverableWorkerResult {
    lease_id: String,
    bundle_dir: PathBuf,
    result: WorkerResultEnvelope,
}

fn recover_unpublished_worker_result(
    store: &Store,
    config: &FixerConfig,
    participation: &ParticipationSnapshot,
) -> Result<Option<RecoverableWorkerResult>> {
    let proposals_root = config.service.state_dir.join("proposals");
    if !proposals_root.exists() {
        return Ok(None);
    }
    let mut bundle_dirs = fs::read_dir(&proposals_root)?
        .filter_map(|entry| entry.ok().map(|item| item.path()))
        .filter(|path| path.is_dir())
        .collect::<Vec<_>>();
    bundle_dirs.sort();
    bundle_dirs.reverse();
    for bundle_dir in bundle_dirs.into_iter().take(32) {
        if bundle_dir.join(SUBMITTED_WORKER_RESULT_MARKER).exists()
            || bundle_dir.join(UNRECOVERABLE_WORKER_RESULT_MARKER).exists()
        {
            continue;
        }
        let job = match proposal::load_codex_job(&bundle_dir) {
            Ok(job) => job,
            Err(_) => continue,
        };
        let Some(lease_id) = job.worker_lease_id.clone() else {
            continue;
        };
        let Some(issue_id) = job.worker_issue_id.clone() else {
            continue;
        };
        let status = match proposal::load_codex_job_status(&bundle_dir) {
            Ok(status) => status,
            Err(_) => continue,
        };
        if status.state != "ready" && status.state != "failed" {
            continue;
        }
        // `status.json` is Codex's own verdict and still says `ready` after a
        // failed validation. The daemon's row is authoritative: a patch that
        // failed validation is posted as failed, and one that is still waiting
        // for validation is not posted at all.
        let local_row = store.proposal_for_bundle(&bundle_dir).ok().flatten();
        if local_row
            .as_ref()
            .is_some_and(|row| row.state == crate::validation::STATE_VALIDATION_PENDING)
        {
            continue;
        }
        let validation_failed = local_row
            .as_ref()
            .is_some_and(|row| row.state == crate::validation::STATE_VALIDATION_FAILED);
        let mut status = status;
        if validation_failed {
            status.state = "failed".to_string();
        }
        let evidence_raw = match fs::read(bundle_dir.join("evidence.json")) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let evidence: Value = match serde_json::from_slice(&evidence_raw) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let opportunity: OpportunityRecord = match evidence
            .get("opportunity")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
        {
            Some(opportunity) => opportunity,
            None => continue,
        };
        let supports_process_report = proposal::supports_process_investigation_report(&opportunity);
        let mut details = serde_json::Map::from_iter([
            ("local_opportunity_id".to_string(), json!(opportunity.id)),
            (
                "worker_fixer_version".to_string(),
                json!(current_binary_version()),
            ),
            (
                "recovered_unpublished_bundle".to_string(),
                json!(bundle_dir.display().to_string()),
            ),
        ]);
        if let Some(workspace) = evidence
            .get("source_workspace")
            .cloned()
            .or_else(|| evidence.get("workspace").cloned())
        {
            details.insert("workspace".to_string(), workspace);
        }
        if supports_process_report {
            details.insert(
                "diagnosis".to_string(),
                process_investigation_worker_diagnosis(&opportunity),
            );
        }
        append_job_status_details(&mut details, &status);
        if let Some(row) = &local_row {
            if let Some(validation) = crate::validation::public_validation_details(store, row.id) {
                if crate::validation::validation_passed(&validation) {
                    details.insert("validation_quality".to_string(), json!("passed"));
                }
                details.insert("validation".to_string(), validation);
            }
        }
        if validation_failed {
            details.insert("patch_failure_kind".to_string(), json!("validation"));
        }
        if let Ok(public_session) = proposal::load_published_codex_session(&bundle_dir) {
            details.insert("published_session".to_string(), public_session);
        }
        let published_session = details.get("published_session").cloned();
        let publication_blocker =
            published_session_publication_blocker(&opportunity, published_session.as_ref());
        if let Some(blocker) = publication_blocker.as_deref() {
            append_publication_repair_details(&mut details, blocker);
        }
        let is_triage_ready = status.state == "ready"
            && !published_session_has_diff(published_session.as_ref())
            && published_session_marks_successful_triage(published_session.as_ref());
        if is_triage_ready {
            details.insert(
                "report_only_reason".to_string(),
                json!(worker_triage_reason(published_session.as_ref())),
            );
            details.insert(
                "handoff".to_string(),
                worker_triage_handoff(&opportunity, published_session.as_ref()),
            );
        }
        let summary = if status.state == "ready" {
            if let Some(blocker) = publication_blocker.as_deref() {
                format!(
                    "Fixer withheld a recovered local patch from the public best-patch slot after a publication-quality check: {blocker}"
                )
            } else if is_triage_ready {
                if supports_process_report {
                    format!(
                        "{} A diagnosis report and external handoff were created locally.",
                        process_investigation_worker_summary(&opportunity)
                    )
                } else {
                    "A diagnosis and external handoff were created locally. Review it and report it to the likely owner."
                        .to_string()
                }
            } else if supports_process_report {
                format!(
                    "{} A diagnosis report and patch proposal were created locally.",
                    process_investigation_worker_summary(&opportunity)
                )
            } else {
                "Patch proposal created locally. Review it and submit it upstream if it looks correct."
                    .to_string()
            }
        } else if supports_process_report {
            format!(
                "{} The diagnosis was captured, but the patch proposal did not complete cleanly.",
                process_investigation_worker_summary(&opportunity)
            )
        } else {
            "Worker attempted a patch but the local proposal did not complete cleanly.".to_string()
        };
        return Ok(Some(RecoverableWorkerResult {
            lease_id: lease_id.clone(),
            bundle_dir: bundle_dir.clone(),
            result: WorkerResultEnvelope {
                lease_id,
                attempt: PatchAttempt {
                    cluster_id: issue_id,
                    install_id: job
                        .worker_install_id
                        .clone()
                        .unwrap_or_else(|| participation.identity.install_id.clone()),
                    outcome: if publication_blocker.is_some() {
                        "report".to_string()
                    } else if is_triage_ready {
                        "triage".to_string()
                    } else {
                        "patch".to_string()
                    },
                    state: status.state.clone(),
                    summary,
                    bundle_path: Some(bundle_dir.display().to_string()),
                    output_path: status
                        .output_path
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    validation_status: Some(if publication_blocker.is_some() {
                        "review-rejected".to_string()
                    } else {
                        status.state.clone()
                    }),
                    details: Value::Object(details),
                    created_at: status.finished_at.clone(),
                },
                impossible_reason: None,
                evidence_request: None,
            },
        }));
    }
    Ok(None)
}

fn mark_worker_result_submitted(bundle_dir: &Path, submitted: &WorkerResultEnvelope) -> Result<()> {
    fs::write(
        bundle_dir.join(SUBMITTED_WORKER_RESULT_MARKER),
        serde_json::to_vec_pretty(submitted)?,
    )?;
    Ok(())
}

fn mark_worker_result_unrecoverable(
    bundle_dir: &Path,
    result: &WorkerResultEnvelope,
    error: &anyhow::Error,
) -> Result<()> {
    fs::write(
        bundle_dir.join(UNRECOVERABLE_WORKER_RESULT_MARKER),
        serde_json::to_vec_pretty(&json!({
            "marked_at": now_rfc3339(),
            "reason": error.to_string(),
            "result": result,
        }))?,
    )?;
    Ok(())
}

fn build_submission_bundle(
    store: &Store,
    config: &FixerConfig,
    participation: &ParticipationSnapshot,
) -> Result<FindingBundle> {
    let status = store.status()?;
    let capabilities = store.list_capabilities()?;
    let mut redactions = Vec::new();
    let items = store
        .list_submission_candidates(config.network.max_submission_items)?
        .into_iter()
        .map(canonicalize_shared_opportunity)
        .map(|item| redact_shared_opportunity(item, &mut redactions))
        .collect::<Vec<_>>();
    let proposals = build_submission_proposals(store, config, participation, &items)?;
    redactions.sort();
    redactions.dedup();
    Ok(FindingBundle {
        captured_at: now_rfc3339(),
        policy_version: participation
            .state
            .consent_policy_version
            .clone()
            .unwrap_or_else(|| config.privacy.policy_version.clone()),
        richer_evidence_allowed: participation.state.richer_evidence_allowed
            || participation.state.mode.can_submit(),
        status,
        capabilities,
        items,
        proposals,
        redactions,
    })
}

fn fit_submission_bundle_to_payload_budget(mut bundle: FindingBundle) -> Result<FindingBundle> {
    while serde_json::to_vec(&bundle)?.len() > MAX_CLIENT_SUBMISSION_BUNDLE_BYTES {
        if remove_lowest_priority_unreferenced_submission_item(&mut bundle) {
            continue;
        }
        if bundle.proposals.pop().is_some() {
            continue;
        }
        if bundle.items.pop().is_some() {
            continue;
        }
        break;
    }
    Ok(bundle)
}

fn remove_lowest_priority_unreferenced_submission_item(bundle: &mut FindingBundle) -> bool {
    let proposal_item_ids = bundle
        .proposals
        .iter()
        .filter(|proposal| proposal.remote_issue_id.is_none())
        .map(|proposal| proposal.local_opportunity_id)
        .collect::<std::collections::HashSet<_>>();
    let Some(index) = bundle
        .items
        .iter()
        .rposition(|item| !proposal_item_ids.contains(&item.local_opportunity_id))
    else {
        return false;
    };
    bundle.items.remove(index);
    true
}

fn build_submission_proposals(
    store: &Store,
    config: &FixerConfig,
    participation: &ParticipationSnapshot,
    items: &[SharedOpportunity],
) -> Result<Vec<SubmittedProposal>> {
    let mut proposals = Vec::new();
    let mut used_bytes = 0_usize;
    let linked_proposal_scan_limit = linked_submission_proposal_scan_limit(config);
    let item_ids = items
        .iter()
        .map(|item| item.local_opportunity_id)
        .collect::<std::collections::HashSet<_>>();

    for item in items {
        if proposals.len() >= config.network.max_submission_proposals {
            break;
        }
        let local_proposal =
            match store.latest_ready_codex_proposal_for_opportunity(item.local_opportunity_id)? {
                Some(proposal) => proposal,
                None => {
                    let Some(report) = store.latest_ready_process_report_proposal_for_opportunity(
                        item.local_opportunity_id,
                    )?
                    else {
                        continue;
                    };
                    report
                }
            };
        let remote_issue_id = store.synced_issue_link(item.local_opportunity_id)?;
        let Some(result) = submission_result_for_local_proposal(
            store,
            participation,
            &item.opportunity,
            &local_proposal,
            remote_issue_id.as_deref(),
        )?
        else {
            continue;
        };
        let candidate = SubmittedProposal {
            local_opportunity_id: item.local_opportunity_id,
            local_proposal_id: local_proposal.id,
            remote_issue_id,
            result,
        };
        if !proposal_needs_publication(store, &candidate)? {
            continue;
        }
        if !push_submission_proposal(&mut proposals, &mut used_bytes, config, candidate)? {
            continue;
        }
    }

    for (local_proposal, remote_issue_id) in
        store.list_latest_ready_codex_proposals_with_issue_links(linked_proposal_scan_limit)?
    {
        if proposals.len() >= config.network.max_submission_proposals {
            break;
        }
        if item_ids.contains(&local_proposal.opportunity_id) {
            continue;
        }
        let opportunity = match store.get_opportunity(local_proposal.opportunity_id) {
            Ok(opportunity) => opportunity,
            Err(_) => continue,
        };
        let Some(result) = submission_result_for_local_proposal(
            store,
            participation,
            &opportunity,
            &local_proposal,
            Some(&remote_issue_id),
        )?
        else {
            continue;
        };
        let candidate = SubmittedProposal {
            local_opportunity_id: local_proposal.opportunity_id,
            local_proposal_id: local_proposal.id,
            remote_issue_id: Some(remote_issue_id),
            result,
        };
        if !proposal_needs_publication(store, &candidate)? {
            continue;
        }
        if !push_submission_proposal(&mut proposals, &mut used_bytes, config, candidate)? {
            continue;
        }
    }

    for (local_proposal, remote_issue_id) in store
        .list_latest_ready_process_report_proposals_with_issue_links(linked_proposal_scan_limit)?
    {
        if proposals.len() >= config.network.max_submission_proposals {
            break;
        }
        if item_ids.contains(&local_proposal.opportunity_id) {
            continue;
        }
        let opportunity = match store.get_opportunity(local_proposal.opportunity_id) {
            Ok(opportunity) => opportunity,
            Err(_) => continue,
        };
        let Some(result) = submission_result_for_local_proposal(
            store,
            participation,
            &opportunity,
            &local_proposal,
            Some(&remote_issue_id),
        )?
        else {
            continue;
        };
        let candidate = SubmittedProposal {
            local_opportunity_id: local_proposal.opportunity_id,
            local_proposal_id: local_proposal.id,
            remote_issue_id: Some(remote_issue_id),
            result,
        };
        if !proposal_needs_publication(store, &candidate)? {
            continue;
        }
        if !push_submission_proposal(&mut proposals, &mut used_bytes, config, candidate)? {
            continue;
        }
    }

    Ok(proposals)
}

fn linked_submission_proposal_scan_limit(config: &FixerConfig) -> usize {
    config
        .network
        .max_submission_proposals
        .saturating_mul(8)
        .max(config.network.max_submission_proposals)
}

fn push_submission_proposal(
    proposals: &mut Vec<SubmittedProposal>,
    used_bytes: &mut usize,
    config: &FixerConfig,
    candidate: SubmittedProposal,
) -> Result<bool> {
    let candidate_bytes = serde_json::to_vec(&candidate)?.len();
    if candidate_bytes > config.network.max_submission_proposal_bytes {
        return Ok(false);
    }
    if !proposals.is_empty()
        && used_bytes.saturating_add(candidate_bytes) > config.network.max_submission_proposal_bytes
    {
        return Ok(false);
    }
    *used_bytes = used_bytes.saturating_add(candidate_bytes);
    proposals.push(candidate);
    Ok(true)
}

fn submission_result_for_local_proposal(
    store: &Store,
    participation: &ParticipationSnapshot,
    opportunity: &OpportunityRecord,
    local_proposal: &ProposalRecord,
    remote_issue_id: Option<&str>,
) -> Result<Option<WorkerResultEnvelope>> {
    if local_proposal.engine == "deterministic" {
        return process_report_submission_result_for_local_proposal(
            participation,
            opportunity,
            local_proposal,
            remote_issue_id,
        );
    }
    if local_proposal.engine != "codex" {
        return Ok(None);
    }
    let status = match proposal::load_codex_job_status(&local_proposal.bundle_path) {
        Ok(status) => status,
        Err(_) => return Ok(None),
    };
    if status.state != "ready" {
        return Ok(None);
    }

    let supports_process_report = proposal::supports_process_investigation_report(opportunity);
    let mut details = serde_json::Map::from_iter([
        ("local_opportunity_id".to_string(), json!(opportunity.id)),
        (
            "worker_fixer_version".to_string(),
            json!(current_binary_version()),
        ),
        ("submitted_via_sync".to_string(), json!(true)),
    ]);
    append_job_status_details(&mut details, &status);
    if supports_process_report {
        details.insert(
            "diagnosis".to_string(),
            process_investigation_worker_diagnosis(opportunity),
        );
    }
    if let Ok(public_session) = proposal::load_published_codex_session(&local_proposal.bundle_path)
    {
        details.insert("published_session".to_string(), public_session);
    }
    let published_session = details.get("published_session").cloned();
    if let Some(remote_issue_id) = remote_issue_id {
        details.insert("remote_issue_id".to_string(), json!(remote_issue_id));
    }
    append_public_patch_quality_details(
        store,
        local_proposal.id,
        &mut details,
        &status,
        published_session.as_ref(),
        &local_proposal.bundle_path,
        remote_issue_id,
    );
    if published_session.is_none() {
        return Ok(None);
    }
    let publication_blocker =
        published_session_publication_blocker(opportunity, published_session.as_ref());
    if let Some(blocker) = publication_blocker.as_deref() {
        append_publication_repair_details(&mut details, blocker);
    }
    let is_triage_ready = !published_session_has_diff(published_session.as_ref())
        && published_session_marks_successful_triage(published_session.as_ref());
    if is_triage_ready {
        details.insert(
            "report_only_reason".to_string(),
            json!(worker_triage_reason(published_session.as_ref())),
        );
        details.insert(
            "handoff".to_string(),
            worker_triage_handoff(opportunity, published_session.as_ref()),
        );
    }
    let summary = if let Some(blocker) = publication_blocker.as_deref() {
        format!(
            "Fixer withheld a ready local patch from the public best-patch slot after a publication-quality check: {blocker}"
        )
    } else if is_triage_ready {
        if supports_process_report {
            format!(
                "{} A diagnosis report and external handoff were created locally.",
                process_investigation_worker_summary(opportunity)
            )
        } else {
            "A diagnosis and external handoff were created locally. Review it and report it to the likely owner."
                .to_string()
        }
    } else if supports_process_report {
        format!(
            "{} A diagnosis report and patch proposal were created locally.",
            process_investigation_worker_summary(opportunity)
        )
    } else {
        "Patch proposal created locally. Review it and submit it upstream if it looks correct."
            .to_string()
    };

    Ok(Some(WorkerResultEnvelope {
        lease_id: String::new(),
        attempt: PatchAttempt {
            cluster_id: String::new(),
            install_id: participation.identity.install_id.clone(),
            outcome: if publication_blocker.is_some() {
                "report".to_string()
            } else if is_triage_ready {
                "triage".to_string()
            } else {
                "patch".to_string()
            },
            state: status.state.clone(),
            summary,
            bundle_path: Some(local_proposal.bundle_path.display().to_string()),
            output_path: status
                .output_path
                .as_ref()
                .map(|path| path.display().to_string()),
            validation_status: Some(if publication_blocker.is_some() {
                "review-rejected".to_string()
            } else {
                status.state.clone()
            }),
            details: Value::Object(details),
            created_at: status.finished_at.clone(),
        },
        impossible_reason: None,
        evidence_request: None,
    }))
}

fn process_report_submission_result_for_local_proposal(
    participation: &ParticipationSnapshot,
    opportunity: &OpportunityRecord,
    local_proposal: &ProposalRecord,
    remote_issue_id: Option<&str>,
) -> Result<Option<WorkerResultEnvelope>> {
    if !proposal::supports_process_investigation_report(opportunity)
        || local_proposal.state != "ready"
        || !local_proposal.bundle_path.join("evidence.json").exists()
    {
        return Ok(None);
    }
    let mut details = serde_json::Map::from_iter([
        ("local_opportunity_id".to_string(), json!(opportunity.id)),
        ("local_proposal_id".to_string(), json!(local_proposal.id)),
        (
            "worker_fixer_version".to_string(),
            json!(current_binary_version()),
        ),
        ("submitted_via_sync".to_string(), json!(true)),
        (
            "diagnosis".to_string(),
            process_investigation_worker_diagnosis(opportunity),
        ),
        (
            "report_only_reason".to_string(),
            json!("workspace-acquisition"),
        ),
        (
            "handoff".to_string(),
            workspace_blocked_handoff(
                opportunity,
                "no patchable workspace or source tree was available",
            ),
        ),
    ]);
    if let Some(remote_issue_id) = remote_issue_id {
        details.insert("remote_issue_id".to_string(), json!(remote_issue_id));
    }
    Ok(Some(WorkerResultEnvelope {
        lease_id: String::new(),
        attempt: PatchAttempt {
            cluster_id: String::new(),
            install_id: participation.identity.install_id.clone(),
            outcome: "triage".to_string(),
            state: local_proposal.state.clone(),
            summary: format!(
                "{} A diagnosis report and external handoff were created locally.",
                process_investigation_worker_summary(opportunity)
            ),
            bundle_path: Some(local_proposal.bundle_path.display().to_string()),
            output_path: local_proposal
                .output_path
                .as_ref()
                .map(|path| path.display().to_string()),
            validation_status: Some(local_proposal.state.clone()),
            details: Value::Object(details),
            created_at: local_proposal.updated_at.clone(),
        },
        impossible_reason: None,
        evidence_request: None,
    }))
}

fn remember_synced_issue_links(
    store: &Store,
    bundle: &FindingBundle,
    receipt: &SubmissionReceipt,
) -> Result<()> {
    for (item, issue_id) in bundle.items.iter().zip(receipt.issue_ids.iter()) {
        store.save_synced_issue_link(item.local_opportunity_id, issue_id)?;
    }
    Ok(())
}

fn remember_published_proposals(
    store: &Store,
    bundle: &FindingBundle,
    receipt: &SubmissionReceipt,
) -> Result<()> {
    let issue_id_by_local_opportunity_id = bundle
        .items
        .iter()
        .zip(receipt.issue_ids.iter())
        .map(|(item, issue_id)| (item.local_opportunity_id, issue_id.as_str()))
        .collect::<std::collections::HashMap<_, _>>();
    for proposal in &bundle.proposals {
        let remote_issue_id = proposal.remote_issue_id.as_deref().or_else(|| {
            issue_id_by_local_opportunity_id
                .get(&proposal.local_opportunity_id)
                .copied()
        });
        let Some(remote_issue_id) = remote_issue_id else {
            continue;
        };
        let Some(publication_hash) = proposal_publication_payload_hash(proposal)? else {
            continue;
        };
        store.mark_proposal_published(
            proposal.local_proposal_id,
            remote_issue_id,
            &publication_hash,
        )?;
    }
    Ok(())
}

fn proposal_needs_publication(store: &Store, candidate: &SubmittedProposal) -> Result<bool> {
    let Some(remote_issue_id) = candidate.remote_issue_id.as_deref() else {
        return Ok(true);
    };
    let Some(publication_hash) = proposal_publication_payload_hash(candidate)? else {
        return Ok(true);
    };
    let prior = store.proposal_publication_marker(candidate.local_proposal_id)?;
    Ok(!matches!(
        prior,
        Some((ref published_issue_id, ref published_hash))
            if published_issue_id == remote_issue_id && published_hash == &publication_hash
    ))
}

fn proposal_publication_payload_hash(candidate: &SubmittedProposal) -> Result<Option<String>> {
    if let Some(session) = candidate.result.attempt.details.get("published_session") {
        return Ok(Some(hash_text(serde_json::to_vec(session)?)));
    }
    if candidate.result.attempt.outcome == "triage"
        && candidate.result.attempt.details.get("diagnosis").is_some()
    {
        return Ok(Some(hash_text(serde_json::to_vec(
            &candidate.result.attempt,
        )?)));
    }
    Ok(None)
}

fn append_public_patch_quality_details(
    store: &Store,
    proposal_id: i64,
    details: &mut serde_json::Map<String, Value>,
    status: &CodexJobStatus,
    published_session: Option<&Value>,
    bundle_dir: &Path,
    remote_issue_id: Option<&str>,
) {
    let published_diff_present = published_session_has_diff(published_session);
    let response = published_session_response(published_session).unwrap_or_default();
    let validation_quality = if !published_diff_present {
        "not-run"
    } else if response.contains("Ran `cmake --build")
        && response.contains("successfully")
        && !response.contains("could not")
        && !response.contains("failed")
    {
        "passed"
    } else if response.contains("Could not complete")
        || response.contains("failed during configure")
        || response.contains("I could not")
    {
        "blocked"
    } else if status.state == "ready" {
        "partial"
    } else {
        "blocked"
    };
    details.insert(
        "published_diff_present".to_string(),
        json!(published_diff_present),
    );
    let fixer_validation = crate::validation::public_validation_details(store, proposal_id);
    let validation_quality = if fixer_validation
        .as_ref()
        .is_some_and(crate::validation::validation_passed)
    {
        "passed"
    } else {
        validation_quality
    };
    if let Some(validation) = fixer_validation {
        details.insert("validation".to_string(), validation);
    }
    details.insert("validation_quality".to_string(), json!(validation_quality));
    details.insert(
        "review_rounds_completed".to_string(),
        json!(count_review_rounds(bundle_dir)),
    );
    details.insert(
        "review_findings_resolved".to_string(),
        json!(count_resolved_review_findings(bundle_dir)),
    );
    if published_diff_present && remote_issue_id.is_some() {
        details.insert("supersedes_best_patch".to_string(), json!(true));
        details.insert(
            "supersedence_reason".to_string(),
            json!("newer-ready-proposal-for-existing-public-issue"),
        );
        if let Some(created_at) = prior_best_patch_created_at_from_bundle(bundle_dir) {
            details.insert("supersedes_patch_created_at".to_string(), json!(created_at));
        }
    }
}

fn count_review_rounds(bundle_dir: &Path) -> usize {
    fs::read_dir(bundle_dir)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.filter_map(Result::ok))
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("review-") && name.ends_with("-output.txt"))
        })
        .count()
}

fn count_resolved_review_findings(bundle_dir: &Path) -> usize {
    let has_fix_needed = fs::read_dir(bundle_dir)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.filter_map(Result::ok))
        .any(|entry| {
            let is_review_output = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("review-") && name.ends_with("-output.txt"));
            is_review_output
                && read_text(&entry.path())
                    .map(|text| text.contains("RESULT: fix-needed"))
                    .unwrap_or(false)
        });
    let final_review_ok = read_text(&bundle_dir.join("codex-output.txt"))
        .map(|text| text.contains("RESULT: ok"))
        .unwrap_or(false);
    usize::from(has_fix_needed && final_review_ok)
}

fn prior_best_patch_created_at_from_bundle(bundle_dir: &Path) -> Option<String> {
    let evidence = read_text(&bundle_dir.join("evidence.json"))?;
    let value = serde_json::from_str::<Value>(&evidence).ok()?;
    value
        .get("prior_best_patch")
        .and_then(|value| value.get("created_at"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn redact_shared_opportunity(
    item: SharedOpportunity,
    redactions: &mut Vec<String>,
) -> SharedOpportunity {
    let (finding_title, finding_title_notes) = redact_string(&item.finding.title);
    let (finding_summary, finding_summary_notes) = redact_string(&item.finding.summary);
    let (details, detail_notes) = redact_value(&item.finding.details);
    let (op_title, op_title_notes) = redact_string(&item.opportunity.title);
    let (op_summary, op_summary_notes) = redact_string(&item.opportunity.summary);
    let (evidence, evidence_notes) = redact_value(&item.opportunity.evidence);
    let (artifact_name, artifact_name_notes) = item
        .finding
        .artifact_name
        .as_deref()
        .map(redact_string)
        .map(|(value, notes)| (Some(value), notes))
        .unwrap_or((None, Vec::new()));
    redactions.extend(finding_title_notes);
    redactions.extend(finding_summary_notes);
    redactions.extend(detail_notes);
    redactions.extend(op_title_notes);
    redactions.extend(op_summary_notes);
    redactions.extend(evidence_notes);
    redactions.extend(artifact_name_notes);

    SharedOpportunity {
        local_opportunity_id: item.local_opportunity_id,
        opportunity: crate::models::OpportunityRecord {
            title: op_title,
            summary: op_summary,
            evidence,
            ..item.opportunity
        },
        finding: crate::models::FindingRecord {
            title: finding_title,
            summary: finding_summary,
            details,
            artifact_name,
            ..item.finding
        },
    }
}

fn materialize_shared_opportunity(
    store: &Store,
    item: &SharedOpportunity,
) -> Result<OpportunityRecord> {
    let artifact = if item.finding.artifact_name.is_some()
        || item.finding.artifact_path.is_some()
        || item.finding.package_name.is_some()
        || item.finding.repo_root.is_some()
        || item.finding.ecosystem.is_some()
    {
        Some(ObservedArtifact {
            kind: "shared-artifact".to_string(),
            name: item
                .finding
                .artifact_name
                .clone()
                .unwrap_or_else(|| item.finding.title.clone()),
            path: item.finding.artifact_path.clone(),
            package_name: item.finding.package_name.clone(),
            repo_root: item
                .finding
                .repo_root
                .clone()
                .or_else(|| item.opportunity.repo_root.clone()),
            ecosystem: item
                .finding
                .ecosystem
                .clone()
                .or_else(|| item.opportunity.ecosystem.clone()),
            metadata: json!({
                "source": "shared-opportunity",
                "remote_local_opportunity_id": item.local_opportunity_id,
                "remote_opportunity_id": item.opportunity.id,
                "remote_finding_id": item.finding.id,
            }),
        })
    } else {
        None
    };

    let mut finding_details = item.finding.details.clone();
    match &mut finding_details {
        Value::Object(details) => {
            details.insert("shared_opportunity".to_string(), json!(true));
            details.insert(
                "remote_opportunity_id".to_string(),
                json!(item.opportunity.id),
            );
            details.insert("remote_finding_id".to_string(), json!(item.finding.id));
        }
        other => {
            finding_details = json!({
                "shared_opportunity": true,
                "remote_opportunity_id": item.opportunity.id,
                "remote_finding_id": item.finding.id,
                "original_details": other,
            });
        }
    }

    let finding_id = store.record_finding(&FindingInput {
        kind: item.finding.kind.clone(),
        title: item.finding.title.clone(),
        severity: item.finding.severity.clone(),
        fingerprint: item.finding.fingerprint.clone(),
        summary: item.finding.summary.clone(),
        details: finding_details,
        artifact,
        repo_root: item
            .finding
            .repo_root
            .clone()
            .or_else(|| item.opportunity.repo_root.clone()),
        ecosystem: item
            .finding
            .ecosystem
            .clone()
            .or_else(|| item.opportunity.ecosystem.clone()),
    })?;
    store.get_opportunity_by_finding(finding_id)
}

fn build_client_hello(
    store: &Store,
    config: &FixerConfig,
    identity: &InstallIdentity,
    state: &ParticipationState,
) -> Result<ClientHello> {
    let capabilities = store
        .list_capabilities()?
        .into_iter()
        .filter(|capability| capability.available)
        .map(|capability| capability.name)
        .collect::<Vec<_>>();
    let codex_worker = codex_worker_availability(store, config)?;
    let driver_name = match config.patch.driver {
        PatchDriver::Codex => "codex",
        PatchDriver::Claude => "claude",
        PatchDriver::Gemini => "gemini",
        PatchDriver::Aider => "aider",
    };
    Ok(ClientHello {
        install_id: identity.install_id.clone(),
        version: current_binary_version().to_string(),
        protocol_version: default_protocol_version(),
        mode: state.mode.clone(),
        hostname: current_hostname(),
        has_codex: codex_worker.ready,
        capabilities,
        richer_evidence_allowed: state.richer_evidence_allowed || state.mode.can_submit(),
        patch_driver: Some(driver_name.to_string()),
        patch_model: config.patch.model.clone(),
    })
}

fn current_hostname() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| read_text(Path::new("/etc/hostname")).map(|value| value.trim().to_string()))
}

fn default_participation_state(config: &FixerConfig) -> ParticipationState {
    ParticipationState {
        mode: config.participation.mode.clone(),
        richer_evidence_allowed: config.participation.richer_evidence_allowed,
        ..ParticipationState::default()
    }
}

fn http_client(config: &FixerConfig) -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(config.network.connect_timeout_seconds))
        .timeout(Duration::from_secs(config.network.request_timeout_seconds))
        .build()
        .context("failed to build HTTP client")
}

fn endpoint_url(config: &FixerConfig, path: &str) -> Result<Url> {
    let base = Url::parse(&config.network.server_url)
        .with_context(|| format!("invalid server URL {}", config.network.server_url))?;
    base.join(path)
        .with_context(|| format!("invalid endpoint path {path}"))
}

fn post_json<T: Serialize, R: for<'de> Deserialize<'de>>(
    config: &FixerConfig,
    path: &str,
    payload: &T,
) -> Result<R> {
    let url = endpoint_url(config, path)?;
    let response = http_client(config)?
        .post(url)
        .json(payload)
        .send()
        .with_context(|| format!("failed to POST {path}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().unwrap_or_default();
        return Err(HttpStatusError {
            path: path.to_string(),
            status,
            body,
        }
        .into());
    }
    response
        .json()
        .with_context(|| format!("failed to parse {path} response"))
}

fn opportunistic_denied_until(store: &Store) -> Result<Option<DateTime<Utc>>> {
    let Some(raw) = store.get_local_state::<String>(OPPORTUNISTIC_DENIED_UNTIL_KEY)? else {
        return Ok(None);
    };
    Ok(DateTime::parse_from_rfc3339(&raw)
        .map(|value| value.with_timezone(&Utc))
        .ok())
}

fn opportunistic_cached_denial(
    store: &Store,
    config: &FixerConfig,
) -> Result<Option<DateTime<Utc>>> {
    if !config.patch.opportunistic_worker {
        return Ok(None);
    }
    opportunistic_denied_until(store)
}

fn remember_opportunistic_denial(
    store: &Store,
    denial: &OpportunisticAdmissionClosed,
) -> Result<DateTime<Utc>> {
    let retry_after = denial.retry_after_seconds.max(1);
    let denied_until = Utc::now() + ChronoDuration::seconds(retry_after);
    store.set_local_state(OPPORTUNISTIC_DENIED_UNTIL_KEY, &denied_until.to_rfc3339())?;
    Ok(denied_until)
}

fn opportunistic_admission_denial(
    store: &Store,
    config: &FixerConfig,
) -> Result<Option<OpportunisticAdmissionClosed>> {
    if !config.patch.opportunistic_worker {
        return Ok(None);
    }
    let token_file = config
        .patch
        .opportunistic_admission_token_file
        .as_ref()
        .ok_or_else(|| {
            anyhow!("opportunistic worker requires patch.opportunistic_admission_token_file")
        })?;
    let token = read_text(token_file)
        .with_context(|| format!("failed to read {}", token_file.display()))?
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(anyhow!(
            "opportunistic admission token file {} is empty",
            token_file.display()
        ));
    }
    let url = Url::parse(&config.patch.opportunistic_admission_url).with_context(|| {
        format!(
            "invalid opportunistic admission URL {}",
            config.patch.opportunistic_admission_url
        )
    })?;
    let response = http_client(config)?
        .get(url)
        .bearer_auth(token)
        .send()
        .context("failed to request opportunistic Codex admission")?;
    if response.status().is_success() {
        store.clear_local_state(OPPORTUNISTIC_DENIED_UNTIL_KEY)?;
        return Ok(None);
    }
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        let retry_after_seconds = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_retry_after_seconds)
            .unwrap_or(DEFAULT_OPPORTUNISTIC_RETRY_AFTER_SECONDS);
        let body = response.text().unwrap_or_default();
        let reason = extract_openai_error_message(&body)
            .unwrap_or_else(|| "opportunistic burn window closed".to_string());
        let denial = OpportunisticAdmissionClosed {
            reason,
            retry_after_seconds,
        };
        let denied_until = remember_opportunistic_denial(store, &denial)?;
        return Ok(Some(OpportunisticAdmissionClosed {
            reason: format!(
                "{}; retry after {}",
                denial.reason,
                denied_until.to_rfc3339()
            ),
            retry_after_seconds,
        }));
    }
    let status = response.status();
    let body = response.text().unwrap_or_default();
    Err(HttpStatusError {
        path: config.patch.opportunistic_admission_url.clone(),
        status,
        body,
    }
    .into())
}

fn parse_retry_after_seconds(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    if let Ok(seconds) = trimmed.parse::<i64>() {
        return Some(seconds.max(1));
    }
    DateTime::parse_from_rfc2822(trimmed).ok().map(|target| {
        (target.with_timezone(&Utc) - Utc::now())
            .num_seconds()
            .max(1)
    })
}

fn extract_openai_error_message(body: &str) -> Option<String> {
    let payload: Value = serde_json::from_str(body).ok()?;
    payload
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .map(ToString::to_string)
}

#[derive(Debug)]
struct HttpStatusError {
    path: String,
    status: StatusCode,
    body: String,
}

impl fmt::Display for HttpStatusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "server returned {}: {}", self.status, self.body)
    }
}

impl std::error::Error for HttpStatusError {}

fn is_expired_worker_result_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<HttpStatusError>()
        .map(|status_error| {
            (status_error.status == StatusCode::GONE
                || (status_error.status == StatusCode::NOT_FOUND
                    && status_error
                        .body
                        .contains("lease was not found or is no longer active")))
                && status_error.path.starts_with("v1/work/")
                && status_error.path.ends_with("/result")
        })
        .unwrap_or(false)
}

fn ensure_server_hello_compatible(hello: &ServerHello) -> Result<()> {
    if hello.upgrade_required {
        let message = server_upgrade_message(hello)
            .unwrap_or("the server requires this client to upgrade before continuing");
        return Err(anyhow!(message.to_string()));
    }
    Ok(())
}

pub fn server_upgrade_message(hello: &ServerHello) -> Option<&str> {
    if !hello.upgrade_available && !hello.upgrade_required {
        return None;
    }
    let message = hello.upgrade_message.trim();
    (!message.is_empty()).then_some(message)
}

fn process_investigation_worker_summary(opportunity: &crate::models::OpportunityRecord) -> String {
    let details = process_investigation_worker_diagnosis(opportunity);
    let target = details
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .map(normalize_worker_summary_target)
        .unwrap_or_else(|| "the process".to_string());
    let classification = details
        .get("loop_classification")
        .and_then(Value::as_str)
        .unwrap_or("unknown-investigation");
    match details.get("subsystem").and_then(Value::as_str) {
        Some("stuck-process") => {
            let phrase = investigation_classification_phrase(classification, "wait");
            format!("{target} likely remains stuck in {phrase}.")
        }
        Some("desktop-resume") => {
            let crashed = details
                .get("crashed_processes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "the desktop session".to_string());
            let display_manager = details
                .get("display_manager")
                .and_then(Value::as_str)
                .unwrap_or("the display manager");
            format!(
                "{target} disappeared after resume when {crashed} crashed and {display_manager} restarted the display stack."
            )
        }
        Some("oom-kill") => format!("{target} was killed by the kernel OOM killer."),
        _ => {
            let phrase = investigation_classification_phrase(classification, "loop");
            format!("{target} likely remains stuck in {phrase}.")
        }
    }
}

fn normalize_worker_summary_target(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(" (deleted)").trim();
    if !trimmed.starts_with("kworker/") {
        return trimmed.to_string();
    }
    trimmed
        .split_once('+')
        .map(|(_, suffix)| format!("kworker+{suffix}"))
        .unwrap_or_else(|| "kworker".to_string())
}

fn investigation_classification_phrase(classification: &str, fallback_kind: &str) -> String {
    match (classification, fallback_kind) {
        ("unknown-userspace-loop", _) => "an unclassified userspace loop".to_string(),
        ("unknown-uninterruptible-wait", _) => "an unclassified uninterruptible wait".to_string(),
        ("file-not-found-retry", _) => "a file-not-found retry loop".to_string(),
        ("busy-poll", _) => "a busy-poll loop".to_string(),
        ("dbus-spin", _) => "a DBus message-loop spin".to_string(),
        ("fuse-wait", _) => "a FUSE wait".to_string(),
        ("kernel-oom-kill", _) => "a kernel OOM kill".to_string(),
        (value, "wait") if value.ends_with("-wait") => {
            format!("a {}", value.replace('-', " "))
        }
        (value, "loop") if value.ends_with("-loop") => {
            format!("a {}", value.replace('-', " "))
        }
        (value, "loop") if value.ends_with("-spin") => {
            format!("a {}", value.replace('-', " "))
        }
        (value, kind) => format!("a {} {kind}", value.replace('-', " ")),
    }
}

fn process_investigation_worker_diagnosis(opportunity: &crate::models::OpportunityRecord) -> Value {
    let mut diagnosis = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let artifact_path = opportunity
        .evidence
        .get("artifact_path")
        .and_then(Value::as_str);
    enrich_runaway_native_executable_provenance(&mut diagnosis, artifact_path, false);
    diagnosis
}

fn process_investigation_prefers_report_only(
    opportunity: &crate::models::OpportunityRecord,
) -> bool {
    let details = process_investigation_worker_diagnosis(opportunity);
    details
        .get("likely_external_root_cause")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || weak_unknown_runaway_process_evidence(&details)
}

struct ProcessInvestigationReportOnlyBlocker {
    machine_reason: &'static str,
    human_message: &'static str,
}

fn process_investigation_report_only_blocker_for_opportunity(
    opportunity: &crate::models::OpportunityRecord,
) -> ProcessInvestigationReportOnlyBlocker {
    let details = process_investigation_worker_diagnosis(opportunity);
    if weak_unknown_runaway_process_evidence(&details) {
        return ProcessInvestigationReportOnlyBlocker {
            machine_reason: "weak-unknown-runaway-evidence",
            human_message: "the collected evidence is too weak to tie the loop to a specific source code path, so Fixer skipped an automatic package patch attempt",
        };
    }
    ProcessInvestigationReportOnlyBlocker {
        machine_reason: "likely-external-root-cause",
        human_message: "the collected evidence points below user space, so Fixer skipped an automatic package patch attempt",
    }
}

fn weak_unknown_runaway_process_evidence(details: &Value) -> bool {
    let is_unknown_runaway = details
        .get("subsystem")
        .and_then(Value::as_str)
        .is_some_and(|value| value == "runaway-process")
        && details
            .get("loop_classification")
            .and_then(Value::as_str)
            .is_some_and(|value| value == "unknown-userspace-loop")
        && details
            .get("loop_confidence")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            < 0.6;
    if !is_unknown_runaway {
        return false;
    }

    evidence_array_is_empty(details, "common_frame_clusters")
        && evidence_array_is_empty(details, "representative_backtraces")
        && evidence_array_is_empty(details, "lock_contention_signals")
        && details
            .get("thread_backtrace_summary")
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
}

fn weak_runaway_evidence_upgrade_request(
    opportunity: &crate::models::OpportunityRecord,
    issue_id: &str,
    install_id: Option<&str>,
) -> Option<EvidenceUpgradeRequest> {
    let details = process_investigation_worker_diagnosis(opportunity);
    if !weak_unknown_runaway_process_evidence(&details) {
        return None;
    }
    let target = details
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("the hot process");
    let reason = format!(
        "Fixer saw {target} in an unclassified userspace CPU loop, but the retained evidence was too weak to choose a safe source change."
    );
    Some(EvidenceUpgradeRequest {
        issue_id: issue_id.to_string(),
        requested_by_install_id: install_id.map(ToString::to_string),
        reason,
        requested_fields: vec![
            format!(
                "fresh multi-thread gdb backtrace for {target} at the moment of the CPU spike"
            ),
            format!("longer perf sample for {target} with owning DSO/package for hot frames"),
            format!("timed strace excerpt for {target} while the loop is active"),
            format!("/proc/<pid>/maps and executable path for {target}"),
            "command line, parent process, and package version for the sampled process".to_string(),
            "if the hot process is an interpreter, the script/module entrypoint and language-level stack or reproducer".to_string(),
        ],
        requested_at: now_rfc3339(),
    })
}

fn evidence_array_is_empty(details: &Value, key: &str) -> bool {
    details
        .get(key)
        .and_then(Value::as_array)
        .is_none_or(|items| items.is_empty())
}

fn process_investigation_report_only_reason_for_error(error: &str) -> &'static str {
    match proposal::process_investigation_blocker_kind(error) {
        "codex-auth" => "codex-auth-unavailable",
        "workspace" => "workspace-acquisition",
        _ => "automatic-patch-blocked",
    }
}

fn should_publish_process_investigation_blocker(error: &str) -> bool {
    proposal::process_investigation_blocker_kind(error) != "codex-auth"
}

fn process_investigation_blocker_cooldown_seconds(error: &str) -> u64 {
    match proposal::process_investigation_blocker_kind(error) {
        "codex-auth" => 60 * 60,
        "workspace" => 30 * 60,
        _ => 15 * 60,
    }
}

fn record_local_worker_blocker(
    store: &Store,
    cluster_id: &str,
    error: &str,
) -> Result<LocalWorkerBlocker> {
    let blocker = LocalWorkerBlocker {
        cluster_id: cluster_id.to_string(),
        blocker_kind: proposal::process_investigation_blocker_kind(error).to_string(),
        blocker_reason: process_investigation_report_only_reason_for_error(error).to_string(),
        error: error.to_string(),
        created_at: now_rfc3339(),
        cooldown_seconds: process_investigation_blocker_cooldown_seconds(error),
    };
    let mut history = prune_local_worker_blocker_history(
        store
            .get_local_state::<LocalWorkerBlockerHistory>(LOCAL_WORKER_BLOCKER_HISTORY_KEY)?
            .unwrap_or_default(),
    );
    history.entries.retain(|entry| {
        !(entry.cluster_id == blocker.cluster_id && entry.blocker_reason == blocker.blocker_reason)
    });
    history.entries.push(blocker.clone());
    if history.entries.len() > MAX_LOCAL_WORKER_BLOCKERS {
        let drain = history.entries.len() - MAX_LOCAL_WORKER_BLOCKERS;
        history.entries.drain(0..drain);
    }
    store.set_local_state(LOCAL_WORKER_BLOCKER_HISTORY_KEY, &history)?;
    store.set_local_state("last_worker_local_blocker", &blocker)?;
    Ok(blocker)
}

fn prune_local_worker_blocker_history(
    mut history: LocalWorkerBlockerHistory,
) -> LocalWorkerBlockerHistory {
    let now = Utc::now();
    history.entries.retain(|entry| {
        let Ok(created_at) = DateTime::parse_from_rfc3339(&entry.created_at) else {
            return false;
        };
        created_at.with_timezone(&Utc) + ChronoDuration::seconds(entry.cooldown_seconds as i64)
            > now
    });
    history
        .entries
        .sort_by(|left, right| left.created_at.cmp(&right.created_at));
    history
}

fn canonicalize_submission_source_package(
    package_name: Option<&str>,
    source_package: Option<&str>,
) -> Option<String> {
    let source_package = source_package
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match (package_name.map(str::trim), source_package) {
        (Some(package_name), Some(source_package))
            if (package_name.starts_with("linux-image-")
                || package_name.starts_with("linux-headers-")
                || package_name.starts_with("linux-modules-"))
                && (source_package.starts_with("linux-signed")
                    || source_package.starts_with("linux-image")
                    || source_package.starts_with("linux-headers")
                    || source_package.starts_with("linux-modules")
                    || source_package == "linux") =>
        {
            Some("linux".to_string())
        }
        (_, Some(source_package)) => Some(source_package.to_string()),
        (Some("linux"), None) => Some("linux".to_string()),
        _ => None,
    }
}

fn diagnosis_target_name(diagnosis: &Value) -> Option<&str> {
    diagnosis
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .or_else(|| diagnosis.get("process_name").and_then(Value::as_str))
        .or_else(|| diagnosis.get("target_name").and_then(Value::as_str))
}

fn diagnosis_points_to_kernel_target(diagnosis: &Value) -> bool {
    diagnosis_target_name(diagnosis).is_some_and(|target| {
        let normalized = target.trim().to_ascii_lowercase();
        normalized.starts_with("kworker")
            || normalized.starts_with("jbd2/")
            || normalized.starts_with("kswapd")
            || normalized.starts_with("kcompactd")
            || normalized.starts_with("ksoftirqd")
    })
}

fn source_package_from_shared_evidence(item: &SharedOpportunity) -> Option<String> {
    let details = item.opportunity.evidence.get("details");
    canonicalize_submission_source_package(
        item.finding.package_name.as_deref().or_else(|| {
            item.opportunity
                .evidence
                .get("package_name")
                .and_then(Value::as_str)
        }),
        item.opportunity
            .evidence
            .get("source_package")
            .and_then(Value::as_str)
            .or_else(|| {
                details
                    .and_then(|value| value.get("source_package"))
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                details
                    .and_then(|value| value.get("package_metadata"))
                    .and_then(|value| value.get("source_package"))
                    .and_then(Value::as_str)
            }),
    )
}

fn canonicalize_shared_opportunity(mut item: SharedOpportunity) -> SharedOpportunity {
    if let Some(source_package) = source_package_from_shared_evidence(&item) {
        if let Some(object) = item.opportunity.evidence.as_object_mut() {
            object
                .entry("source_package".to_string())
                .or_insert_with(|| json!(source_package));
        }
    }
    item
}

fn workspace_blocker_classification(
    opportunity: &crate::models::OpportunityRecord,
    error: &str,
) -> Option<String> {
    if proposal::process_investigation_blocker_kind(error) != "workspace" {
        return None;
    }
    let diagnosis = process_investigation_worker_diagnosis(opportunity);
    let package_name = opportunity
        .evidence
        .get("package_name")
        .and_then(Value::as_str)
        .or_else(|| diagnosis.get("package_name").and_then(Value::as_str))
        .unwrap_or_default();
    let source_package = opportunity
        .evidence
        .get("source_package")
        .and_then(Value::as_str)
        .or_else(|| diagnosis.get("source_package").and_then(Value::as_str))
        .or_else(|| {
            diagnosis
                .get("package_metadata")
                .and_then(|value| value.get("source_package"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default();
    if diagnosis_has_local_native_executable(&diagnosis) {
        return Some("external-local-executable".to_string());
    }
    if interpreter_workload_target(&diagnosis).is_some() {
        return Some("interpreter-workload".to_string());
    }
    if package_name.starts_with("linux-")
        || source_package == "linux"
        || diagnosis_points_to_kernel_target(&diagnosis)
    {
        return Some("kernel-source-unavailable".to_string());
    }
    let chrome_can_use_chromium_sources = matches!(
        package_name,
        "google-chrome-stable" | "google-chrome-beta" | "google-chrome-unstable"
    );
    if error.contains("external package")
        || diagnosis
            .get("package_metadata")
            .and_then(|value| value.get("apt_origins"))
            .and_then(Value::as_array)
            .is_some_and(|origins| {
                origins
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|origin| !origin_is_debian_source_friendly(origin))
            })
    {
        if !chrome_can_use_chromium_sources {
            return Some("external-package".to_string());
        }
    }
    let cloneable_homepage = diagnosis
        .get("package_metadata")
        .and_then(|value| value.get("cloneable_homepage"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_external_report_target = diagnosis
        .get("package_metadata")
        .and_then(|value| value.get("report_url"))
        .and_then(Value::as_str)
        .is_some()
        || diagnosis
            .get("package_metadata")
            .and_then(|value| value.get("homepage"))
            .and_then(Value::as_str)
            .is_some();
    if has_external_report_target && !cloneable_homepage {
        return Some("external-package".to_string());
    }
    Some("workspace-unavailable".to_string())
}

fn workspace_blocked_handoff(opportunity: &crate::models::OpportunityRecord, error: &str) -> Value {
    let diagnosis = process_investigation_worker_diagnosis(opportunity);
    let classification = workspace_blocker_classification(opportunity, error)
        .unwrap_or_else(|| "workspace-unavailable".to_string());
    let native_target = (classification == "external-local-executable")
        .then(|| local_native_executable_target(&diagnosis))
        .flatten();
    let interpreter_target = interpreter_workload_target(&diagnosis);
    let target = native_target
        .as_deref()
        .or(interpreter_target.as_deref())
        .or_else(|| {
            opportunity
                .evidence
                .get("source_package")
                .and_then(Value::as_str)
                .or_else(|| {
                    opportunity
                        .evidence
                        .get("package_name")
                        .and_then(Value::as_str)
                })
                .or_else(|| {
                    diagnosis
                        .get("package_metadata")
                        .and_then(|value| value.get("source_package"))
                        .and_then(Value::as_str)
                })
        })
        .unwrap_or("the upstream maintainer")
        .to_string();
    let report_url = diagnosis
        .get("package_metadata")
        .and_then(|value| value.get("report_url"))
        .and_then(Value::as_str)
        .or_else(|| {
            diagnosis
                .get("package_metadata")
                .and_then(|value| value.get("homepage"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            local_native_executable_provenance(&diagnosis)
                .and_then(|value| value.get("source_repo_url"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            diagnosis
                .get("interpreter_process")
                .and_then(|value| value.get("source_repo_url"))
                .and_then(Value::as_str)
        });
    let next_steps = match classification.as_str() {
        "kernel-source-unavailable" => vec![
            "Treat this as a kernel or lower-level subsystem handoff, not a package patch.".to_string(),
            "File or update the relevant kernel/driver report with the diagnosis bundle and wait-site evidence.".to_string(),
        ],
        "external-package" => vec![
            "File an upstream or vendor issue with the diagnosis bundle and package metadata.".to_string(),
            "Include the workspace acquisition note so maintainers know why no local source patch was attempted.".to_string(),
        ],
        "external-local-executable" => vec![
            if report_url.is_some() {
                "Use the source repository identified from the executable metadata before asking Fixer for a patch.".to_string()
            } else {
                "Find the upstream project, local checkout, container image, or manual install source that provided this executable.".to_string()
            },
            "Attach that source tree to the opportunity before asking Fixer for a patch, or file an upstream issue with the retained diagnosis bundle.".to_string(),
            "Record the executable distribution channel so future Fixer runs can acquire the right workspace automatically.".to_string(),
        ],
        "interpreter-workload" => vec![
            if report_url.is_some() {
                "Use the source repository identified from the interpreter module metadata before asking Fixer for a patch.".to_string()
            } else {
                "Find the application, module repository, Home Assistant add-on, container image, or local checkout that provides this interpreter workload.".to_string()
            },
            "Attach that source tree before asking Fixer for a patch; only patch the interpreter/runtime after a language-level stack or minimal reproducer proves the runtime is at fault.".to_string(),
            "Capture a fresh process sample with the module entrypoint, language stack or native extension frames, and container/image provenance so the next run can acquire the right workspace.".to_string(),
        ],
        _ => vec![
            "Review the package metadata and attach a source tree or upstream clone if one exists.".to_string(),
            "If no patchable tree is available, file an external bug using the diagnosis bundle.".to_string(),
        ],
    };
    json!({
        "classification": classification,
        "target": target,
        "report_url": report_url,
        "next_steps": next_steps,
    })
}

fn diagnosis_has_local_native_executable(diagnosis: &Value) -> bool {
    local_native_executable_provenance(diagnosis).is_some()
        || diagnosis
            .get("profile_target")
            .and_then(|value| value.get("path"))
            .and_then(Value::as_str)
            .is_some_and(local_non_dpkg_executable_path)
        || diagnosis
            .get("command_line")
            .and_then(Value::as_str)
            .and_then(first_command_token)
            .is_some_and(local_non_dpkg_executable_path)
}

fn local_native_executable_target(diagnosis: &Value) -> Option<String> {
    local_native_executable_provenance(diagnosis)
        .and_then(|provenance| {
            provenance
                .get("executable_name")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .map(|name| format!("local executable {name}"))
                .or_else(|| {
                    provenance
                        .get("executable_path")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .map(|path| format!("local executable {path}"))
                })
        })
        .or_else(|| {
            diagnosis
                .get("profile_target")
                .and_then(|value| value.get("name"))
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .map(|name| format!("local executable {name}"))
        })
}

fn local_native_executable_provenance(diagnosis: &Value) -> Option<&Value> {
    diagnosis
        .get("native_executable_provenance")
        .filter(|value| !value.is_null())
}

fn interpreter_workload_target(diagnosis: &Value) -> Option<String> {
    diagnosis
        .get("interpreter_process")
        .and_then(interpreter_process_target)
        .or_else(|| {
            diagnosis
                .get("command_line")
                .and_then(Value::as_str)
                .and_then(interpreter_command_line_target)
        })
}

fn interpreter_process_target(process: &Value) -> Option<String> {
    let interpreter = process
        .get("interpreter")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("interpreter");
    let entrypoint_kind = process
        .get("entrypoint_kind")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let entrypoint = process
        .get("suspected_entrypoint")
        .and_then(Value::as_str)
        .or_else(|| {
            process
                .get("module_options")
                .and_then(Value::as_array)
                .and_then(|items| items.iter().filter_map(Value::as_str).next())
        })
        .filter(|value| !value.trim().is_empty())?;
    Some(format_interpreter_target(
        interpreter,
        entrypoint_kind,
        entrypoint,
    ))
}

fn interpreter_command_line_target(command_line: &str) -> Option<String> {
    let args = command_line.split_whitespace().collect::<Vec<_>>();
    let first = args.first()?;
    let interpreter = interpreter_name(first)?;
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index];
        if arg == "-m" {
            return args
                .get(index + 1)
                .map(|module| format_interpreter_target(interpreter, "module", module));
        }
        if arg == "-c" || arg == "-" {
            return None;
        }
        if matches!(arg, "-W" | "-X") {
            index += 2;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        return Some(format_interpreter_target(interpreter, "script", arg));
    }
    None
}

fn interpreter_name(path_or_name: &str) -> Option<&str> {
    let name = path_or_name
        .rsplit('/')
        .next()
        .unwrap_or(path_or_name)
        .trim_start_matches('-');
    if name.starts_with("python") {
        Some("python")
    } else if name == "perl" || name.starts_with("perl5") {
        Some("perl")
    } else if matches!(name, "node" | "nodejs") {
        Some("node")
    } else if matches!(name, "ruby" | "php" | "lua") {
        Some(name)
    } else {
        None
    }
}

fn format_interpreter_target(interpreter: &str, entrypoint_kind: &str, entrypoint: &str) -> String {
    match entrypoint_kind {
        "module" => format!("{interpreter} module {entrypoint}"),
        "script" => format!("{interpreter} script {entrypoint}"),
        _ => format!("{interpreter} workload {entrypoint}"),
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

fn append_job_status_details(
    details: &mut serde_json::Map<String, Value>,
    status: &CodexJobStatus,
) {
    details.insert("worker_model".to_string(), json!(status.selected_model));
    details.insert("worker_models_used".to_string(), json!(status.models_used));
    details.insert(
        "worker_rate_limit_fallback_used".to_string(),
        json!(status.rate_limit_fallback_used),
    );
    if let Some(stage) = status.failure_stage.as_deref() {
        details.insert("patch_failure_stage".to_string(), json!(stage));
    }
    if let Some(kind) = status.failure_kind.as_deref() {
        details.insert("patch_failure_kind".to_string(), json!(kind));
    }
    if let Some(error) = status.error.as_deref() {
        details.insert("patch_error".to_string(), json!(error));
    }
    if let Some(exit_status) = status.exit_status {
        details.insert("patch_exit_status".to_string(), json!(exit_status));
    }
    if let Some(stderr_excerpt) = status.last_stderr_excerpt.as_deref() {
        details.insert(
            "patch_last_stderr_excerpt".to_string(),
            json!(stderr_excerpt),
        );
    }
    if let Some(category) = status.review_failure_category.as_deref() {
        details.insert("patch_review_failure_category".to_string(), json!(category));
    }
}

fn append_publication_repair_details(details: &mut serde_json::Map<String, Value>, blocker: &str) {
    details.insert("publication_blocker".to_string(), json!(blocker));
    details.insert(
        "patch_review_failure_category".to_string(),
        json!("publication-quality"),
    );
    details.insert(
        "patch_refresh_failure_kind".to_string(),
        json!("publication-quality"),
    );
    details.insert(
        "report_only_reason".to_string(),
        json!("publication-quality"),
    );
    details.insert(
        "next_worker_action".to_string(),
        json!("repair-withheld-public-patch"),
    );
    details.insert("rerun_reason".to_string(), json!(blocker));
    details.insert(
        "rerun_constraints".to_string(),
        json!([
            "review the withheld diff as prior context",
            "gather the evidence or validation required by the blocker before keeping a source diff",
            "return an explicit no-patch diagnosis when the blocker cannot be resolved safely"
        ]),
    );
}

fn process_investigation_blocked_patch_summary(
    opportunity: &crate::models::OpportunityRecord,
    error: &str,
) -> String {
    match proposal::process_investigation_blocker_kind(error) {
        "codex-auth" => format!(
            "{} A diagnosis report was created, but Fixer could not start the automated patch attempt because Codex auth on this host is unavailable: {}",
            process_investigation_worker_summary(opportunity),
            error
        ),
        "workspace" => format!(
            "{} A diagnosis report was created even though no patchable workspace was available: {}",
            process_investigation_worker_summary(opportunity),
            error
        ),
        _ => format!(
            "{} A diagnosis report was created, but the automated patch attempt stopped before completion: {}",
            process_investigation_worker_summary(opportunity),
            error
        ),
    }
}

/// A local proposal that ran to completion: a patch (`ready`) or a no-patch
/// diagnosis.
fn local_proposal_completed(state: &str) -> bool {
    state == "ready" || state == proposal::PROPOSAL_STATE_DIAGNOSIS
}

fn published_session_has_diff(session: Option<&Value>) -> bool {
    session
        .and_then(|value| value.get("diff"))
        .and_then(Value::as_str)
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

fn published_session_response(session: Option<&Value>) -> Option<&str> {
    session
        .and_then(|value| value.get("response"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn published_session_publication_blocker(
    opportunity: &OpportunityRecord,
    session: Option<&Value>,
) -> Option<String> {
    let session = session?;
    let diff = session
        .get("diff")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if diff.trim().is_empty() {
        return None;
    }
    let response = session
        .get("response")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let response_lower = response.to_ascii_lowercase();

    if published_session_touches_postgresql_core(opportunity, diff)
        && published_response_evidence_confidence(response) != Some("reproduced")
    {
        return Some(
            "PostgreSQL core patch changes database semantics without reproduced evidence and PostgreSQL upstream validation; publish a diagnosis or gather a failing/passing proof first."
                .to_string(),
        );
    }

    if published_session_touches_openssh_preauth_timing(opportunity, diff)
        && published_response_evidence_confidence(response) != Some("reproduced")
    {
        return Some(
            "OpenSSH pre-authentication/authentication timing patch changes security-sensitive behavior without reproduced evidence and explicit security-impact analysis; publish a diagnosis or gather a failing/passing proof first."
                .to_string(),
        );
    }

    if opportunity
        .evidence
        .get("details")
        .and_then(|details| details.get("subsystem"))
        .and_then(Value::as_str)
        != Some("apparmor")
    {
        return None;
    }

    if diff_adds_apparmor_root_read(diff)
        && published_response_evidence_confidence(response) != Some("reproduced")
    {
        return Some(
            "AppArmor patch grants `/ r,` without reproduced evidence that the confined program normally needs to open the root directory."
                .to_string(),
        );
    }
    if diff_adds_new_apparmor_profile_with_author(diff)
        && !published_response_mentions_profile_provenance(&response_lower)
    {
        return Some(
            "AppArmor patch adds a new profile with an `Author:` header but does not document whether that authorship/header was copied from an existing upstream or installed profile."
                .to_string(),
        );
    }
    None
}

fn published_session_touches_postgresql_core(opportunity: &OpportunityRecord, diff: &str) -> bool {
    let package_matches = opportunity
        .evidence
        .get("source_package")
        .or_else(|| opportunity.evidence.get("package_name"))
        .and_then(Value::as_str)
        .is_some_and(|package| package == "postgresql" || package.starts_with("postgresql-"));
    if !package_matches {
        return false;
    }
    published_diff_changed_paths(diff)
        .iter()
        .any(|path| postgresql_core_patch_path(path))
}

fn postgresql_core_patch_path(path: &str) -> bool {
    path.starts_with("src/backend/")
        || path.starts_with("src/include/")
        || path.starts_with("src/bin/pg_upgrade/")
        || path.starts_with("contrib/")
}

fn published_session_touches_openssh_preauth_timing(
    opportunity: &OpportunityRecord,
    diff: &str,
) -> bool {
    let package_matches = opportunity
        .evidence
        .get("source_package")
        .or_else(|| opportunity.evidence.get("package_name"))
        .and_then(Value::as_str)
        .is_some_and(|package| package == "openssh" || package.starts_with("openssh-"));
    if !package_matches {
        return false;
    }
    published_diff_changed_paths(diff)
        .iter()
        .any(|path| openssh_preauth_timing_patch_path(path))
}

fn openssh_preauth_timing_patch_path(path: &str) -> bool {
    matches!(path, "auth2.c" | "sshd-auth.c")
}

fn published_diff_changed_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            for token in rest.split_whitespace().take(2) {
                let path = token
                    .strip_prefix("a/")
                    .or_else(|| token.strip_prefix("b/"))
                    .unwrap_or(token);
                if path != "/dev/null" && !path.is_empty() {
                    paths.push(path.to_string());
                }
            }
        } else if let Some(path) = line.strip_prefix("+++ b/") {
            if path != "/dev/null" && !path.is_empty() {
                paths.push(path.to_string());
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn published_response_evidence_confidence(response: &str) -> Option<&'static str> {
    let mut in_confidence = false;
    for line in response.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            in_confidence = matches!(heading.trim(), "Evidence Confidence" | "Confidence");
            continue;
        }
        if !in_confidence {
            continue;
        }
        let normalized = line
            .trim()
            .trim_matches('`')
            .trim_start_matches("- ")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        return match normalized.as_str() {
            "reproduced" => Some("reproduced"),
            "observed" => Some("observed"),
            "inferred" => Some("inferred"),
            _ if normalized.is_empty() => continue,
            _ => None,
        };
    }
    None
}

fn diff_adds_apparmor_root_read(diff: &str) -> bool {
    diff.lines().any(|line| {
        line.strip_prefix('+')
            .filter(|added| !added.starts_with("++"))
            .is_some_and(apparmor_profile_line_is_root_read_rule)
    })
}

fn diff_adds_new_apparmor_profile_with_author(diff: &str) -> bool {
    let mut in_new_profile = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            in_new_profile = false;
            continue;
        }
        if line.starts_with("new file mode ") {
            in_new_profile = true;
            continue;
        }
        if !in_new_profile {
            continue;
        }
        if line
            .strip_prefix('+')
            .filter(|added| !added.starts_with("++"))
            .is_some_and(|added| {
                added
                    .trim_start_matches(['#', ' ', '\t'])
                    .trim_start()
                    .starts_with("Author:")
            })
        {
            return true;
        }
    }
    false
}

fn apparmor_profile_line_is_root_read_rule(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed
        .strip_prefix('/')
        .is_some_and(|rest| rest.trim_start().starts_with("r,"))
}

fn published_response_mentions_profile_provenance(response_lower: &str) -> bool {
    [
        "copied from",
        "derived from",
        "preserved the existing header",
        "preserve the existing header",
        "existing installed profile",
        "installed profile",
        "existing upstream profile",
        "upstream profile",
        "source file already",
        "authorship provenance",
    ]
    .iter()
    .any(|marker| response_lower.contains(marker))
}

fn prior_patch_review_rejected_for_refresh(
    local_proposal: &ProposalRecord,
    prior_best_patch: Option<&PatchAttempt>,
) -> Option<CodexJobStatus> {
    if prior_best_patch.is_none() || local_proposal_completed(&local_proposal.state) {
        return None;
    }
    let status = proposal::load_codex_job_status(&local_proposal.bundle_path).ok()?;
    (status.failure_kind.as_deref() == Some("review")).then_some(status)
}

fn published_session_marks_successful_triage(session: Option<&Value>) -> bool {
    let Some(response) = published_session_response(session) else {
        return false;
    };
    [
        "No source change landed.",
        "outside this repository",
        "outside this source tree",
        "speculative and unsafe",
        "no safe code change was made",
    ]
    .iter()
    .any(|marker| response.contains(marker))
}

fn worker_triage_reason(session: Option<&Value>) -> &'static str {
    let response = published_session_response(session).unwrap_or_default();
    if response.contains("outside this repository") || response.contains("outside this source tree")
    {
        "likely-external-root-cause"
    } else {
        "no-safe-local-change"
    }
}

fn worker_triage_handoff(
    opportunity: &crate::models::OpportunityRecord,
    session: Option<&Value>,
) -> Value {
    let diagnosis = process_investigation_worker_diagnosis(opportunity);
    let reason = worker_triage_reason(session);
    let classification = match reason {
        "likely-external-root-cause" => "external-root-cause",
        "no-safe-local-change" => "no-safe-local-change",
        _ => "triage-handoff",
    };
    let target = diagnosis
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            published_session_response(session).and_then(|response| {
                let shared_object_re =
                    regex::Regex::new(r"\b([A-Za-z0-9_.+-]+\.so)\b").expect("valid so regex");
                shared_object_re
                    .captures(response)
                    .and_then(|captures| captures.get(1))
                    .map(|value| format!("module `{}` or the workload driving it", value.as_str()))
            })
        })
        .unwrap_or_else(|| {
            "external dependency or workload outside the current source tree".to_string()
        });
    let report_url = diagnosis
        .get("package_metadata")
        .and_then(|value| value.get("report_url"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            diagnosis
                .get("package_metadata")
                .and_then(|value| value.get("homepage"))
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
        });
    json!({
        "classification": classification,
        "target": target,
        "report_url": report_url,
        "next_steps": [
            format!("Confirm the hotspot still points at {target} with a fresh perf sample before filing the bug."),
            "Capture the actual hot backend or child process rather than the parent service wrapper if the issue recurs.",
            format!("Map {target} to its owning package or project and file an upstream or distro bug with the summarized evidence."),
            "If the owner is still unclear, collect another short strace plus `/proc/<pid>/maps` at the moment of the spike.",
        ],
    })
}

fn build_impossible_result(
    install_id: &str,
    cluster_id: String,
    lease_id: &str,
    category: &str,
    summary: &str,
    details: Value,
) -> WorkerResultEnvelope {
    WorkerResultEnvelope {
        lease_id: lease_id.to_string(),
        attempt: PatchAttempt {
            cluster_id,
            install_id: install_id.to_string(),
            outcome: "impossible".to_string(),
            state: "explained".to_string(),
            summary: format!("Worker could not make a safe patch: {summary}"),
            bundle_path: None,
            output_path: None,
            validation_status: None,
            details: details.clone(),
            created_at: now_rfc3339(),
        },
        impossible_reason: Some(ImpossibleReason {
            category: category.to_string(),
            summary: summary.to_string(),
            details,
        }),
        evidence_request: None,
    }
}

fn build_internal_only_impossible_result(
    install_id: &str,
    cluster_id: String,
    lease_id: &str,
    category: &str,
    public_summary: &str,
    internal_error: &str,
    mut details: Value,
) -> WorkerResultEnvelope {
    if let Some(object) = details.as_object_mut() {
        object.insert("internal_only".to_string(), json!(true));
        object.insert(
            "internal_error_category".to_string(),
            json!(category.to_string()),
        );
        object.insert("internal_error".to_string(), json!(internal_error));
    }
    build_impossible_result(
        install_id,
        cluster_id,
        lease_id,
        category,
        public_summary,
        details,
    )
}

pub fn verify_worker_pull_pow(
    install_id: &str,
    request: &WorkPullRequest,
    required_difficulty: u32,
) -> bool {
    let payload_hash = hash_text(serde_json::to_vec(&request.client).unwrap_or_default());
    verify_pow(
        install_id,
        &request.proof_of_work,
        &payload_hash,
        required_difficulty,
        30,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Capability, CodexJobSpec, CodexJobStatus, FindingInput, FindingRecord, OpportunityRecord,
        ParticipationMode, ParticipationState, PreparedWorkspace, StatusSnapshot,
    };
    use crate::storage::Store;
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    fn sample_server_hello() -> ServerHello {
        ServerHello {
            policy_version: "2026-03-29".to_string(),
            submission_pow_difficulty: 1,
            worker_pow_difficulty: 1,
            server_protocol_version: 1,
            min_supported_protocol_version: 1,
            latest_client_version: crate::protocol::current_binary_version().to_string(),
            upgrade_available: false,
            upgrade_required: false,
            upgrade_message: String::new(),
            install_trust_score: 1,
            quarantined: false,
            worker_allowed: true,
            message: "ok".to_string(),
            server_time: "2026-03-29T12:00:00Z".to_string(),
        }
    }

    fn sample_lease(expires_at: &str) -> CodexAuthLease {
        CodexAuthLease {
            user: "kom".to_string(),
            uid: 1000,
            granted_at: "2026-03-29T12:00:00Z".to_string(),
            expires_at: expires_at.to_string(),
            budget_preset: LeaseBudgetPreset::Conservative,
            budget: lease_budget_for_preset(&LeaseBudgetPreset::Conservative),
            allow_kernel: false,
            paused_reason: None,
            revoked_at: None,
            active_jobs: 0,
            jobs_started_day: "2026-03-29".to_string(),
            jobs_started_today: 0,
            recent_failures: Vec::new(),
        }
    }

    fn sample_apparmor_opportunity() -> OpportunityRecord {
        OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "warning".to_string(),
            title: "AppArmor denial in lsusb".to_string(),
            score: 64,
            state: "open".to_string(),
            summary: "AppArmor denied lsusb: open /".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "apparmor",
                    "profile": "lsusb",
                    "operation": "open",
                    "name": "/"
                },
                "package_name": "apparmor"
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-05-10T00:00:00Z".to_string(),
            updated_at: "2026-05-10T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn apparmor_publication_guard_blocks_observed_root_directory_grant() {
        let opportunity = sample_apparmor_opportunity();
        let session = json!({
            "response": "Subject: profiles: allow lsusb to read /\n\n## Evidence Confidence\nobserved\n\n## Issue Connection\nFixer observed the denial and did not independently reproduce it.\n",
            "diff": "diff --git a/profiles/apparmor.d/lsusb b/profiles/apparmor.d/lsusb\nnew file mode 100644\n--- /dev/null\n+++ b/profiles/apparmor.d/lsusb\n@@ -0,0 +1,4 @@\n+profile lsusb /usr/bin/lsusb {\n+  / r,\n+}\n",
        });

        let blocker = published_session_publication_blocker(&opportunity, Some(&session)).unwrap();

        assert!(blocker.contains("`/ r,`"));
        assert!(blocker.contains("reproduced"));
    }

    #[test]
    fn apparmor_publication_guard_blocks_new_author_without_provenance() {
        let opportunity = sample_apparmor_opportunity();
        let session = json!({
            "response": "Subject: profiles: add lsusb profile\n\n## Evidence Confidence\nreproduced\n\n## Issue Connection\nI reproduced the confined command.\n",
            "diff": "diff --git a/profiles/apparmor.d/lsusb b/profiles/apparmor.d/lsusb\nnew file mode 100644\n--- /dev/null\n+++ b/profiles/apparmor.d/lsusb\n@@ -0,0 +1,4 @@\n+#    Author: Someone Else <someone@example.com>\n+profile lsusb /usr/bin/lsusb {\n+}\n",
        });

        let blocker = published_session_publication_blocker(&opportunity, Some(&session)).unwrap();

        assert!(blocker.contains("Author"));
        assert!(blocker.contains("document"));
    }

    #[test]
    fn apparmor_publication_guard_allows_reproduced_root_grant_with_profile_provenance() {
        let opportunity = sample_apparmor_opportunity();
        let session = json!({
            "response": "Subject: profiles: import lsusb profile\n\n## Evidence Confidence\nreproduced\n\n## Issue Connection\nI reproduced the confined command. The profile is copied from the existing upstream profile, preserving the existing header.\n",
            "diff": "diff --git a/profiles/apparmor.d/lsusb b/profiles/apparmor.d/lsusb\nnew file mode 100644\n--- /dev/null\n+++ b/profiles/apparmor.d/lsusb\n@@ -0,0 +1,5 @@\n+#    Author: Existing Maintainer <maintainer@example.com>\n+profile lsusb /usr/bin/lsusb {\n+  / r,\n+}\n",
        });

        assert!(published_session_publication_blocker(&opportunity, Some(&session)).is_none());
    }

    /// A finished worker bundle (Codex's status.json says `ready`) that the
    /// recovery scan can pick up, plus the config and participation it needs.
    fn recovery_fixture(
        dir: &Path,
    ) -> (FixerConfig, ParticipationSnapshot, std::path::PathBuf) {
        
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.join("state");
        let proposals_root = config.service.state_dir.join("proposals");
        let bundle_dir = proposals_root.join("1-2026-05-29T00-00-00Z");
        fs::create_dir_all(&bundle_dir).unwrap();

        let source_root = dir.join("source");
        let workspace_root = dir.join("workspace");
        fs::create_dir_all(source_root.join("profiles/apparmor.d")).unwrap();
        fs::create_dir_all(workspace_root.join("profiles/apparmor.d")).unwrap();
        fs::write(source_root.join("profiles/apparmor.d/lsusb"), "").unwrap();
        fs::write(
            workspace_root.join("profiles/apparmor.d/lsusb"),
            "profile lsusb /usr/bin/lsusb {\n  / r,\n}\n",
        )
        .unwrap();

        let opportunity = sample_apparmor_opportunity();
        let workspace = PreparedWorkspace {
            repo_root: workspace_root.clone(),
            ecosystem: Some("debian".to_string()),
            source_kind: "test".to_string(),
            package_name: Some("apparmor".to_string()),
            source_package: Some("apparmor".to_string()),
            homepage: None,
            acquisition_note: "test workspace".to_string(),
        };
        let prompt_path = bundle_dir.join("prompt.md");
        let output_path = bundle_dir.join("codex-output.txt");
        fs::write(&prompt_path, "Patch the AppArmor profile.\n").unwrap();
        fs::write(
            &output_path,
            "Subject: profiles: allow lsusb to read /\n\n## Evidence Confidence\nobserved\n\n## Issue Connection\nFixer observed the denial and did not independently reproduce it.\n\n## Git Add Paths\nprofiles/apparmor.d/lsusb\n\n## Validation\nnot run\n",
        )
        .unwrap();
        fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": opportunity,
                "workspace": { "repo_root": workspace_root.display().to_string() },
                "source_workspace": { "repo_root": source_root.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            bundle_dir.join("job.json"),
            serde_json::to_vec_pretty(&CodexJobSpec {
                job_id: "job-recovered-apparmor".to_string(),
                opportunity_id: opportunity.id,
                subsystem: Some("apparmor".to_string()),
                run_as_user: "kom".to_string(),
                worker_lease_id: Some("lease-recovered".to_string()),
                worker_issue_id: Some("issue-recovered".to_string()),
                worker_install_id: Some("install-recovered".to_string()),
                workspace,
                bundle_dir: bundle_dir.clone(),
                prompt_path: prompt_path.clone(),
                output_path: output_path.clone(),
                failure_pause_threshold: 3,
                failure_pause_window_seconds: 3600,
                allow_kernel: false,
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(
            bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-recovered-apparmor".to_string(),
                state: "ready".to_string(),
                started_at: "2026-05-29T00:00:00Z".to_string(),
                finished_at: "2026-05-29T00:01:00Z".to_string(),
                output_path: Some(output_path),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();

        let participation = ParticipationSnapshot {
            identity: InstallIdentity {
                install_id: "install-local".to_string(),
                created_at: "2026-05-29T00:00:00Z".to_string(),
            },
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };
        (config, participation, bundle_dir)
    }

    #[test]
    fn recovered_worker_result_applies_publication_blocker() {
        let dir = tempdir().unwrap();
        let (config, participation, _bundle_dir) = recovery_fixture(dir.path());
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let recovered = recover_unpublished_worker_result(&store, &config, &participation)
            .unwrap()
            .expect("worker result should be recoverable");

        assert_eq!(recovered.result.attempt.outcome, "report");
        assert_eq!(
            recovered.result.attempt.validation_status.as_deref(),
            Some("review-rejected")
        );
        assert_eq!(
            recovered
                .result
                .attempt
                .details
                .get("report_only_reason")
                .and_then(Value::as_str),
            Some("publication-quality")
        );
        assert!(
            recovered
                .result
                .attempt
                .summary
                .contains("withheld a recovered local patch")
        );
    }

    #[test]
    fn a_failed_post_is_recovered_with_the_daemons_verdict_not_codexs_ready() {
        use crate::models::FindingInput;
        let dir = tempdir().unwrap();
        let (config, participation, bundle_dir) = recovery_fixture(dir.path());
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example".to_string(),
                severity: "medium".to_string(),
                fingerprint: "recover-validation".to_string(),
                summary: "s".to_string(),
                details: json!({}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity_id = store.get_opportunity_by_finding(finding_id).unwrap().id;
        let row = store
            .create_proposal(
                opportunity_id,
                "codex",
                crate::validation::STATE_VALIDATION_FAILED,
                &bundle_dir,
                None,
            )
            .unwrap();
        store
            .record_validation_run(
                opportunity_id,
                Some(row.id),
                "dpkg-buildpackage -us -uc -b",
                "failed",
                Some("the patched source does not build"),
                Some(2),
                "2026-12-01T00:00:00Z",
                "2026-12-01T00:01:00Z",
                "a.c:1: error: bad\n",
            )
            .unwrap();

        // status.json says `ready`; the validation verdict says failed.
        let recovered = recover_unpublished_worker_result(&store, &config, &participation)
            .unwrap()
            .expect("recoverable");
        let attempt = &recovered.result.attempt;
        assert_eq!(attempt.state, "failed");
        assert_eq!(attempt.validation_status.as_deref(), Some("review-rejected"));
        assert_eq!(attempt.details["patch_failure_kind"], "validation");
        assert_eq!(attempt.details["validation"]["status"], "failed");
        assert!(attempt.details.get("validation_quality").is_none());

        // Still waiting for validation: nothing may be posted yet.
        store
            .update_proposal_state(row.id, crate::validation::STATE_VALIDATION_PENDING, None)
            .unwrap();
        assert!(
            recover_unpublished_worker_result(&store, &config, &participation)
                .unwrap()
                .is_none()
        );

        // Control: a row that is genuinely ready is recovered as ready.
        store.update_proposal_state(row.id, "ready", None).unwrap();
        let recovered = recover_unpublished_worker_result(&store, &config, &participation)
            .unwrap()
            .expect("recoverable");
        assert_eq!(recovered.result.attempt.state, "ready");
    }

    fn sample_postgresql_opportunity() -> OpportunityRecord {
        OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "PostgreSQL dynamic library lookup churn".to_string(),
            score: 106,
            state: "open".to_string(),
            summary: "postgres repeatedly probes for an extension library.".to_string(),
            evidence: json!({
                "package_name": "postgresql-18",
                "source_package": "postgresql-18"
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        }
    }

    fn sample_openssh_opportunity() -> OpportunityRecord {
        OpportunityRecord {
            id: 2,
            finding_id: 2,
            kind: "investigation".to_string(),
            title: "OpenSSH pre-authentication delay".to_string(),
            score: 104,
            state: "open".to_string(),
            summary: "sshd-auth remains around during pre-authentication.".to_string(),
            evidence: json!({
                "package_name": "openssh-server",
                "source_package": "openssh"
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn postgres_core_publication_guard_blocks_observed_semantic_patch() {
        let opportunity = sample_postgresql_opportunity();
        let session = json!({
            "response": "Subject: postgresql-18: prefer suffixed dynamic libraries\n\n## Evidence Confidence\nobserved\n\n## Issue Connection\nFixer observed repeated file-not-found probes.\n",
            "diff": "diff --git a/src/backend/utils/fmgr/dfmgr.c b/src/backend/utils/fmgr/dfmgr.c\n--- a/src/backend/utils/fmgr/dfmgr.c\n+++ b/src/backend/utils/fmgr/dfmgr.c\n@@ -1 +1 @@\n-old\n+new\n",
        });

        let blocker = published_session_publication_blocker(&opportunity, Some(&session)).unwrap();

        assert!(blocker.contains("PostgreSQL core patch"));
        assert!(blocker.contains("reproduced evidence"));
    }

    #[test]
    fn postgres_core_publication_guard_allows_reproduced_patch() {
        let opportunity = sample_postgresql_opportunity();
        let session = json!({
            "response": "Subject: postgresql-18: preserve extension lookup semantics\n\n## Evidence Confidence\nreproduced\n\n## Validation\nA pg_upgrade TAP proof passed on current PostgreSQL master.\n",
            "diff": "diff --git a/src/backend/utils/fmgr/dfmgr.c b/src/backend/utils/fmgr/dfmgr.c\n--- a/src/backend/utils/fmgr/dfmgr.c\n+++ b/src/backend/utils/fmgr/dfmgr.c\n@@ -1 +1 @@\n-old\n+new\n",
        });

        assert!(published_session_publication_blocker(&opportunity, Some(&session)).is_none());
    }

    #[test]
    fn openssh_preauth_timing_guard_blocks_observed_patch() {
        let opportunity = sample_openssh_opportunity();
        let session = json!({
            "response": "Subject: sshd-auth: enforce LoginGraceTime during pre-authentication\n\n## Evidence Confidence\nobserved\n\n## Issue Connection\nFixer observed a pre-authentication process lifetime signal.\n",
            "diff": "diff --git a/sshd-auth.c b/sshd-auth.c\n--- a/sshd-auth.c\n+++ b/sshd-auth.c\n@@ -1 +1 @@\n-old\n+new\n",
        });

        let blocker = published_session_publication_blocker(&opportunity, Some(&session)).unwrap();

        assert!(blocker.contains("OpenSSH pre-authentication"));
        assert!(blocker.contains("security-sensitive behavior"));
    }

    #[test]
    fn openssh_preauth_timing_guard_allows_reproduced_patch() {
        let opportunity = sample_openssh_opportunity();
        let session = json!({
            "response": "Subject: auth2: test pre-authentication timing behavior\n\n## Evidence Confidence\nreproduced\n\n## Validation\nA focused regress test reproduced and verified the pre-authentication timing behavior.\n",
            "diff": "diff --git a/auth2.c b/auth2.c\n--- a/auth2.c\n+++ b/auth2.c\n@@ -1 +1 @@\n-old\n+new\n",
        });

        assert!(published_session_publication_blocker(&opportunity, Some(&session)).is_none());
    }

    fn sample_codex_capability() -> Capability {
        Capability {
            name: "codex".to_string(),
            binary: "codex".to_string(),
            available: true,
            path: Some("/usr/bin/codex".into()),
            notes: Some("AI patch proposal engine".to_string()),
        }
    }

    fn sample_shared_opportunity(local_id: i64, evidence_bytes: usize) -> SharedOpportunity {
        SharedOpportunity {
            local_opportunity_id: local_id,
            opportunity: OpportunityRecord {
                id: local_id,
                finding_id: local_id,
                kind: "warning".to_string(),
                title: format!("Sample warning {local_id}"),
                score: 100 - local_id,
                state: "open".to_string(),
                summary: "sample warning".to_string(),
                evidence: json!({
                    "padding": "x".repeat(evidence_bytes),
                }),
                repo_root: None,
                ecosystem: None,
                created_at: "2026-05-10T00:00:00Z".to_string(),
                updated_at: "2026-05-10T00:00:00Z".to_string(),
            },
            finding: FindingRecord {
                id: local_id,
                kind: "warning".to_string(),
                title: format!("Sample warning {local_id}"),
                severity: "medium".to_string(),
                fingerprint: format!("sample-warning-{local_id}"),
                summary: "sample warning".to_string(),
                details: json!({}),
                artifact_name: None,
                artifact_path: None,
                package_name: None,
                repo_root: None,
                ecosystem: None,
                first_seen: "2026-05-10T00:00:00Z".to_string(),
                last_seen: "2026-05-10T00:00:00Z".to_string(),
            },
        }
    }

    fn sample_submitted_proposal(local_opportunity_id: i64) -> SubmittedProposal {
        SubmittedProposal {
            local_opportunity_id,
            local_proposal_id: local_opportunity_id + 1000,
            remote_issue_id: None,
            result: WorkerResultEnvelope {
                lease_id: String::new(),
                attempt: PatchAttempt {
                    cluster_id: String::new(),
                    install_id: "install-1".to_string(),
                    outcome: "patch".to_string(),
                    state: "ready".to_string(),
                    summary: "Patch proposal created locally.".to_string(),
                    bundle_path: None,
                    output_path: None,
                    validation_status: Some("ready".to_string()),
                    details: json!({
                        "published_session": {
                            "prompt": "Patch the package.",
                            "response": "Subject: sample fix\n\nReady.",
                            "diff": "diff --git a/file b/file\n",
                        },
                    }),
                    created_at: "2026-05-10T00:00:00Z".to_string(),
                },
                impossible_reason: None,
                evidence_request: None,
            },
        }
    }

    #[test]
    fn compatible_server_hello_allows_work_to_continue() {
        assert!(ensure_server_hello_compatible(&sample_server_hello()).is_ok());
    }

    #[test]
    fn incompatible_server_hello_stops_the_client() {
        let mut hello = sample_server_hello();
        hello.upgrade_required = true;
        hello.upgrade_message = "Upgrade fixer before syncing.".to_string();

        let error = ensure_server_hello_compatible(&hello).unwrap_err();
        assert!(error.to_string().contains("Upgrade fixer"));
    }

    #[test]
    fn server_upgrade_message_only_surfaces_upgrade_notices() {
        let mut hello = sample_server_hello();
        assert!(server_upgrade_message(&hello).is_none());

        hello.upgrade_available = true;
        hello.upgrade_message = format!(
            "Fixer {} is available.",
            crate::protocol::current_binary_version()
        );
        assert_eq!(
            server_upgrade_message(&hello),
            Some(hello.upgrade_message.as_str())
        );
    }

    #[test]
    fn payload_budget_trims_unreferenced_items_before_ready_proposals() {
        let mut bundle = FindingBundle {
            captured_at: "2026-05-10T00:00:00Z".to_string(),
            policy_version: "2026-03-29".to_string(),
            richer_evidence_allowed: false,
            status: StatusSnapshot {
                capabilities: 0,
                artifacts: 0,
                findings: 0,
                opportunities: 0,
                proposals: 0,
            },
            capabilities: vec![sample_codex_capability()],
            items: (1..=8)
                .map(|local_id| sample_shared_opportunity(local_id, 70 * 1024))
                .collect(),
            proposals: vec![sample_submitted_proposal(1)],
            redactions: Vec::new(),
        };

        assert!(serde_json::to_vec(&bundle).unwrap().len() > MAX_CLIENT_SUBMISSION_BUNDLE_BYTES);

        bundle = fit_submission_bundle_to_payload_budget(bundle).unwrap();

        assert!(serde_json::to_vec(&bundle).unwrap().len() <= MAX_CLIENT_SUBMISSION_BUNDLE_BYTES);
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_opportunity_id, 1);
        assert!(
            bundle
                .items
                .iter()
                .any(|item| item.local_opportunity_id == 1)
        );
    }

    #[test]
    fn lease_expiration_detects_past_due_leases() {
        let expired = sample_lease("2000-01-01T00:00:00Z");
        let active = sample_lease("2999-01-01T00:00:00Z");

        assert!(is_lease_expired(&expired));
        assert!(!is_lease_expired(&active));
    }

    #[test]
    fn missing_worker_result_lease_is_treated_as_unrecoverable() {
        let missing_lease = anyhow!(HttpStatusError {
            path: "v1/work/lease-1/result".to_string(),
            status: StatusCode::NOT_FOUND,
            body: "lease was not found or is no longer active".to_string(),
        });
        let unrelated_not_found = anyhow!(HttpStatusError {
            path: "v1/work/lease-1/result".to_string(),
            status: StatusCode::NOT_FOUND,
            body: "different missing object".to_string(),
        });

        assert!(is_expired_worker_result_error(&missing_lease));
        assert!(!is_expired_worker_result_error(&unrelated_not_found));
    }

    #[test]
    fn workspace_blocker_classification_detects_external_binary_packages() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "Crash with stack trace in chrome".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "chrome crashed".to_string(),
            evidence: json!({
                "package_name": "google-chrome-stable",
                "details": {
                    "subsystem": "crash",
                    "package_metadata": {
                        "package_name": "google-chrome-stable",
                        "source_package": "google-chrome-stable",
                        "cloneable_homepage": false,
                        "apt_origins": [
                            "http://dl.google.com/linux/chrome/deb stable/main amd64 Packages"
                        ]
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };

        assert_eq!(
            workspace_blocker_classification(
                &opportunity,
                "could not acquire a workspace for external package google-chrome-stable; no Debian source package, Debian VCS metadata, or cloneable upstream repository is available"
            )
            .as_deref(),
            Some("workspace-unavailable")
        );
    }

    #[test]
    fn workspace_blocker_classification_keeps_other_vendor_packages_external() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "Zoom spins CPU".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "zoom spins".to_string(),
            evidence: json!({
                "package_name": "zoom",
                "details": {
                    "subsystem": "cpu",
                    "package_metadata": {
                        "package_name": "zoom",
                        "source_package": "zoom",
                        "cloneable_homepage": false,
                        "apt_origins": [
                            "https://zoom.us/linux/download stable/main amd64 Packages"
                        ]
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };

        assert_eq!(
            workspace_blocker_classification(
                &opportunity,
                "could not acquire a workspace for external package zoom; no Debian source package, Debian VCS metadata, or cloneable upstream repository is available"
            )
            .as_deref(),
            Some("external-package")
        );
    }

    #[test]
    fn workspace_blocker_classification_routes_local_native_executables() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "synthetic agent spins CPU".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "synthetic agent spins".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": {
                        "name": "synthetic-llm",
                        "path": "/usr/local/bin/synthetic-llm"
                    },
                    "command_line": "/usr/local/bin/synthetic-llm serve",
                    "native_executable_provenance": {
                        "executable_name": "synthetic-llm",
                        "executable_path": "/usr/local/bin/synthetic-llm",
                        "ownership": "external-non-dpkg-application",
                        "source_repo_url": "https://github.com/example/synthetic-llm.git"
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        };

        assert_eq!(
            workspace_blocker_classification(
                &opportunity,
                "opportunity 42 has no repo root, package name, or source package"
            )
            .as_deref(),
            Some("external-local-executable")
        );

        let handoff = workspace_blocked_handoff(
            &opportunity,
            "opportunity 42 has no repo root, package name, or source package",
        );
        assert_eq!(
            handoff.get("target").and_then(Value::as_str),
            Some("local executable synthetic-llm")
        );
        assert_eq!(
            handoff.get("classification").and_then(Value::as_str),
            Some("external-local-executable")
        );
        assert_eq!(
            handoff.get("report_url").and_then(Value::as_str),
            Some("https://github.com/example/synthetic-llm.git")
        );
        assert!(
            handoff
                .get("next_steps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|step| step.contains("source repository identified"))
        );
    }

    #[test]
    fn workspace_blocker_classification_routes_interpreter_module_workloads() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "python module waits in a poll loop".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "python module waits".to_string(),
            evidence: json!({
                "source_package": "linux",
                "details": {
                    "subsystem": "runaway-process",
                    "command_line": ".venv/bin/python3 -m synthetic_worker --serve",
                    "interpreter_process": {
                        "interpreter": "python",
                        "entrypoint_kind": "module",
                        "suspected_entrypoint": "synthetic_worker",
                        "source_repo_url": "https://github.com/example/synthetic-worker.git"
                    },
                    "profile_target": {
                        "name": "python3.11",
                        "path": "/usr/bin/python3.11"
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        };

        assert_eq!(
            workspace_blocker_classification(
                &opportunity,
                "opportunity 42 has no repo root, package name, or source package"
            )
            .as_deref(),
            Some("interpreter-workload")
        );

        let handoff = workspace_blocked_handoff(
            &opportunity,
            "opportunity 42 has no repo root, package name, or source package",
        );
        assert_eq!(
            handoff.get("target").and_then(Value::as_str),
            Some("python module synthetic_worker")
        );
        assert_eq!(
            handoff.get("classification").and_then(Value::as_str),
            Some("interpreter-workload")
        );
        assert_eq!(
            handoff.get("report_url").and_then(Value::as_str),
            Some("https://github.com/example/synthetic-worker.git")
        );
        assert!(
            handoff
                .get("next_steps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|step| step.contains("source repository identified"))
        );
    }

    #[test]
    fn workspace_blocker_classification_accepts_debian_mirror_origins() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "htop burns CPU".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "htop loops".to_string(),
            evidence: json!({
                "package_name": "htop",
                "source_package": "htop",
                "details": {
                    "subsystem": "cpu",
                    "package_metadata": {
                        "package_name": "htop",
                        "source_package": "htop",
                        "cloneable_homepage": false,
                        "apt_origins": [
                            "http://debian.grena.ge/debian stable/main amd64 Packages"
                        ]
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-04-01T00:00:00Z".to_string(),
            updated_at: "2026-04-01T00:00:00Z".to_string(),
        };

        assert_eq!(
            workspace_blocker_classification(
                &opportunity,
                "could not acquire a workspace for htop; enable deb-src, ensure apt-cache showsrc lists downloadable source files, or provide Debian VCS/cloneable upstream metadata"
            )
            .as_deref(),
            Some("workspace-unavailable")
        );
    }

    #[test]
    fn process_investigation_worker_summary_does_not_duplicate_loop_or_wait_words() {
        let mut opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for htop".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "htop loops".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "htop" },
                    "loop_classification": "unknown-userspace-loop"
                }
            }),
            ecosystem: None,
            created_at: "2026-04-01T00:00:00Z".to_string(),
            updated_at: "2026-04-01T00:00:00Z".to_string(),
        };

        assert_eq!(
            process_investigation_worker_summary(&opportunity),
            "htop likely remains stuck in an unclassified userspace loop."
        );

        opportunity.evidence = json!({
            "details": {
                "subsystem": "stuck-process",
                "profile_target": { "name": "kworker/u33:3+i915_flip" },
                "loop_classification": "unknown-uninterruptible-wait"
            }
        });

        assert_eq!(
            process_investigation_worker_summary(&opportunity),
            "kworker+i915_flip likely remains stuck in an unclassified uninterruptible wait."
        );

        opportunity.evidence = json!({
            "details": {
                "subsystem": "stuck-process",
                "profile_target": { "name": "codex (deleted)" },
                "loop_classification": "unknown-uninterruptible-wait"
            }
        });

        assert_eq!(
            process_investigation_worker_summary(&opportunity),
            "codex likely remains stuck in an unclassified uninterruptible wait."
        );

        opportunity.evidence = json!({
            "details": {
                "subsystem": "runaway-process",
                "profile_target": { "name": "packagekitd" },
                "loop_classification": "dbus-spin"
            }
        });

        assert_eq!(
            process_investigation_worker_summary(&opportunity),
            "packagekitd likely remains stuck in a DBus message-loop spin."
        );
    }

    #[test]
    fn process_investigation_blocked_patch_reason_detects_codex_auth_failures() {
        assert_eq!(
            process_investigation_report_only_reason_for_error(
                "the current Codex auth lease is paused: auto-paused after 3 recent Codex failures"
            ),
            "codex-auth-unavailable"
        );
        assert_eq!(
            process_investigation_report_only_reason_for_error(
                "opportunity 655 has no repo root or package name"
            ),
            "workspace-acquisition"
        );
    }

    #[test]
    fn opportunistic_retry_after_parses_seconds() {
        assert_eq!(parse_retry_after_seconds("45"), Some(45));
        assert_eq!(parse_retry_after_seconds("0"), Some(1));
    }

    #[test]
    fn opportunistic_cached_denial_respects_worker_flag() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let denied_until = Utc::now() + ChronoDuration::seconds(60);
        store
            .set_local_state(OPPORTUNISTIC_DENIED_UNTIL_KEY, &denied_until.to_rfc3339())
            .unwrap();

        let mut config = FixerConfig::default();
        assert!(
            opportunistic_cached_denial(&store, &config)
                .unwrap()
                .is_none()
        );

        config.patch.opportunistic_worker = true;
        assert!(
            opportunistic_cached_denial(&store, &config)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn opportunistic_denial_extracts_openai_error_message() {
        let body = r#"{"error":{"code":"rate_limit_exceeded","message":"opportunistic burn window closed: preserve floor"}}"#;

        assert_eq!(
            extract_openai_error_message(body).as_deref(),
            Some("opportunistic burn window closed: preserve floor")
        );
    }

    #[test]
    fn weak_unknown_runaway_process_investigation_prefers_report_only() {
        let mut opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "postgres loops".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "postgres" },
                    "loop_classification": "unknown-userspace-loop",
                    "loop_confidence": 0.42,
                    "hot_path_dso": "[kernel.kallsyms]",
                    "top_syscalls": [
                        { "name": "read", "count": 55 }
                    ],
                    "common_frame_clusters": [],
                    "representative_backtraces": [],
                    "lock_contention_signals": []
                }
            }),
            ecosystem: None,
            created_at: "2026-04-01T00:00:00Z".to_string(),
            updated_at: "2026-04-01T00:00:00Z".to_string(),
        };

        assert!(process_investigation_prefers_report_only(&opportunity));
        let blocker = process_investigation_report_only_blocker_for_opportunity(&opportunity);
        assert_eq!(blocker.machine_reason, "weak-unknown-runaway-evidence");
        let request =
            weak_runaway_evidence_upgrade_request(&opportunity, "issue-1", Some("install-1"))
                .expect("weak runaway evidence should ask for stronger follow-up artifacts");
        assert_eq!(request.issue_id, "issue-1");
        assert_eq!(
            request.requested_by_install_id.as_deref(),
            Some("install-1")
        );
        assert!(
            request
                .reason
                .contains("too weak to choose a safe source change")
        );
        assert!(
            request
                .requested_fields
                .iter()
                .any(|field| field.contains("multi-thread gdb backtrace"))
        );
        assert!(
            request
                .requested_fields
                .iter()
                .any(|field| field.contains("/proc/<pid>/maps"))
        );

        opportunity.evidence = json!({
            "details": {
                "subsystem": "runaway-process",
                "profile_target": { "name": "packagekitd" },
                "loop_classification": "dbus-spin",
                "loop_confidence": 0.84,
                "thread_backtrace_summary": "Thread 1 is repeatedly in QDBusConnection::send."
            }
        });

        assert!(!process_investigation_prefers_report_only(&opportunity));
        assert!(weak_runaway_evidence_upgrade_request(&opportunity, "issue-1", None).is_none());
    }

    #[test]
    fn worker_triage_handoff_classifies_external_root_cause() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for daemon".to_string(),
            score: 10,
            state: "open".to_string(),
            repo_root: None,
            summary: "daemon loops outside this source tree".to_string(),
            evidence: json!({
                "details": {
                    "profile_target": { "name": "libexternal.so" },
                    "package_metadata": {
                        "homepage": "https://example.invalid/project"
                    }
                }
            }),
            ecosystem: None,
            created_at: "2026-04-01T00:00:00Z".to_string(),
            updated_at: "2026-04-01T00:00:00Z".to_string(),
        };
        let session = json!({
            "response": "No source change landed. The hot path is outside this source tree."
        });

        let handoff = worker_triage_handoff(&opportunity, Some(&session));

        assert_eq!(
            handoff.get("classification").and_then(Value::as_str),
            Some("external-root-cause")
        );
        assert_eq!(
            handoff.get("target").and_then(Value::as_str),
            Some("libexternal.so")
        );
    }

    #[test]
    fn conservative_budget_is_bounded() {
        let budget = lease_budget_for_preset(&LeaseBudgetPreset::Conservative);
        assert_eq!(budget.max_active_jobs, 1);
        assert!(budget.max_jobs_per_day > 0);
        assert!(budget.job_timeout_seconds >= 30 * 60);
    }

    #[test]
    fn codex_state_dir_paths_use_standard_xdg_locations() {
        let home = Path::new("/home/alice");
        let paths = codex_state_dir_paths(home);
        assert_eq!(paths[0], Path::new("/home/alice/.cache/codex"));
        assert_eq!(paths[1], Path::new("/home/alice/.local/share/codex"));
    }

    #[test]
    fn build_client_hello_hides_codex_when_user_lease_is_not_ready() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();

        let config = FixerConfig::default();
        let identity = store.ensure_install_identity().unwrap();
        let state = ParticipationState {
            mode: ParticipationMode::SubmitterWorker,
            ..ParticipationState::default()
        };

        let hello = build_client_hello(&store, &config, &identity, &state).unwrap();
        assert!(!hello.has_codex);
        assert!(
            hello
                .capabilities
                .iter()
                .any(|capability| capability == "codex")
        );
    }

    #[test]
    fn build_client_hello_advertises_codex_for_root_direct_hosts() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();

        let mut config = FixerConfig::default();
        config.patch.auth_mode = CodexAuthMode::RootDirect;
        config.patch.codex_command = "sh".to_string();
        let identity = store.ensure_install_identity().unwrap();
        let state = ParticipationState {
            mode: ParticipationMode::SubmitterWorker,
            ..ParticipationState::default()
        };

        let hello = build_client_hello(&store, &config, &identity, &state).unwrap();
        assert!(hello.has_codex);
    }

    #[test]
    fn build_client_hello_advertises_codex_for_service_key_hosts() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();

        let codex_home = dir.path().join("codex-home");
        fs::create_dir(&codex_home).unwrap();
        fs::write(codex_home.join("config.toml"), "model = \"gpt-5.5\"\n").unwrap();

        let mut config = FixerConfig::default();
        config.patch.auth_mode = CodexAuthMode::ServiceKey;
        config.patch.codex_home = Some(codex_home);
        config.patch.codex_command = "sh".to_string();
        let identity = store.ensure_install_identity().unwrap();
        let state = ParticipationState {
            mode: ParticipationMode::SubmitterWorker,
            ..ParticipationState::default()
        };

        let hello = build_client_hello(&store, &config, &identity, &state).unwrap();
        assert!(hello.has_codex);
    }

    #[test]
    fn build_client_hello_hides_service_key_codex_with_readonly_home() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();

        let codex_home = dir.path().join("codex-home");
        fs::create_dir(&codex_home).unwrap();
        fs::write(codex_home.join("config.toml"), "model = \"gpt-5.5\"\n").unwrap();
        let mut permissions = fs::metadata(&codex_home).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&codex_home, permissions).unwrap();

        let mut config = FixerConfig::default();
        config.patch.auth_mode = CodexAuthMode::ServiceKey;
        config.patch.codex_home = Some(codex_home.clone());
        config.patch.codex_command = "sh".to_string();
        let identity = store.ensure_install_identity().unwrap();
        let state = ParticipationState {
            mode: ParticipationMode::SubmitterWorker,
            ..ParticipationState::default()
        };

        let hello = build_client_hello(&store, &config, &identity, &state).unwrap();
        assert!(!hello.has_codex);

        let mut permissions = fs::metadata(&codex_home).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(&codex_home, permissions).unwrap();
    }

    #[test]
    fn build_client_hello_hides_service_key_codex_without_config() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();

        let mut config = FixerConfig::default();
        config.patch.auth_mode = CodexAuthMode::ServiceKey;
        config.patch.codex_home = Some(dir.path().join("missing-codex-home"));
        config.patch.codex_command = "sh".to_string();
        let identity = store.ensure_install_identity().unwrap();
        let state = ParticipationState {
            mode: ParticipationMode::SubmitterWorker,
            ..ParticipationState::default()
        };

        let hello = build_client_hello(&store, &config, &identity, &state).unwrap();
        assert!(!hello.has_codex);
    }

    #[test]
    fn worker_once_stops_before_polling_when_user_lease_is_not_ready() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .sync_capabilities(&[sample_codex_capability()])
            .unwrap();
        store
            .save_participation_state(&ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            })
            .unwrap();

        let error = worker_once(&store, &FixerConfig::default()).unwrap_err();
        assert!(error.to_string().contains("Codex auth lease is not ready"));
    }

    #[test]
    fn ensure_user_owned_dir_chain_creates_missing_parents() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let target = home.join(".local").join("share").join("codex");

        ensure_user_owned_dir_chain("root", &home, &target).unwrap();

        assert!(home.join(".local").is_dir());
        assert!(home.join(".local/share").is_dir());
        assert!(target.is_dir());
    }

    #[test]
    fn materializing_shared_opportunities_uses_local_ids() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Runaway CPU investigation for packagekitd".to_string(),
                severity: "high".to_string(),
                fingerprint: "shared-fingerprint".to_string(),
                summary: "packagekitd is spinning".to_string(),
                details: json!({"subsystem": "runaway-process"}),
                artifact: Some(ObservedArtifact {
                    kind: "binary".to_string(),
                    name: "packagekitd".to_string(),
                    path: Some("/usr/libexec/packagekitd".into()),
                    package_name: Some("packagekit".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let local = store.get_opportunity_by_finding(finding_id).unwrap();

        let shared = SharedOpportunity {
            local_opportunity_id: 594,
            opportunity: OpportunityRecord {
                id: 594,
                finding_id: 594,
                kind: "investigation".to_string(),
                title: local.title.clone(),
                score: 106,
                state: "open".to_string(),
                summary: local.summary.clone(),
                evidence: local.evidence.clone(),
                repo_root: None,
                ecosystem: None,
                created_at: "2026-03-29T00:00:00Z".to_string(),
                updated_at: "2026-03-29T00:00:00Z".to_string(),
            },
            finding: FindingRecord {
                id: 594,
                kind: "investigation".to_string(),
                title: local.title.clone(),
                severity: "high".to_string(),
                fingerprint: "shared-fingerprint".to_string(),
                summary: "packagekitd is spinning".to_string(),
                details: json!({"subsystem": "runaway-process"}),
                artifact_name: Some("packagekitd".to_string()),
                artifact_path: Some("/usr/libexec/packagekitd".into()),
                package_name: Some("packagekit".to_string()),
                repo_root: None,
                ecosystem: None,
                first_seen: "2026-03-29T00:00:00Z".to_string(),
                last_seen: "2026-03-29T00:00:00Z".to_string(),
            },
        };

        let materialized = materialize_shared_opportunity(&store, &shared).unwrap();
        assert_eq!(materialized.id, local.id);
        assert_ne!(materialized.id, shared.opportunity.id);
    }

    #[test]
    fn build_submission_bundle_includes_ready_codex_proposals() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Keyboard layout config investigation".to_string(),
                severity: "high".to_string(),
                fingerprint: "desktop-input-config-1".to_string(),
                summary: "Wayland keyboard layout switching is inconsistent".to_string(),
                details: json!({
                    "subsystem": "desktop-input-config",
                    "profile_target": { "name": "plasma-desktop" },
                }),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();

        let source_root = dir.path().join("source");
        let workspace_root = dir.path().join("workspace");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&workspace_root).unwrap();
        fs::write(source_root.join("keyboard_daemon.cpp"), "before\n").unwrap();
        fs::write(workspace_root.join("keyboard_daemon.cpp"), "after\n").unwrap();

        let bundle_dir = dir.path().join("proposal-bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        let output_path = bundle_dir.join("codex-output.txt");
        fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": opportunity,
                "workspace": { "repo_root": workspace_root.display().to_string() },
                "source_workspace": { "repo_root": source_root.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(bundle_dir.join("prompt.md"), "Patch the keyboard daemon.\n").unwrap();
        fs::write(&output_path, "Updated the layout switch guard.\n").unwrap();
        fs::write(
            bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-1".to_string(),
                state: "ready".to_string(),
                started_at: "2026-04-04T12:00:00Z".to_string(),
                finished_at: "2026-04-04T12:05:00Z".to_string(),
                output_path: Some(output_path.clone()),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();
        store
            .create_proposal(
                opportunity.id,
                "codex",
                "ready",
                &bundle_dir,
                Some(&output_path),
            )
            .unwrap();

        let config = FixerConfig::default();
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();
        assert_eq!(bundle.items.len(), 1);
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_opportunity_id, opportunity.id);
        assert_eq!(bundle.proposals[0].local_proposal_id, 1);
        let diff = bundle.proposals[0]
            .result
            .attempt
            .details
            .get("published_session")
            .and_then(|value| value.get("diff"))
            .and_then(Value::as_str)
            .unwrap();
        assert!(diff.contains("keyboard_daemon.cpp"));
        assert!(diff.contains("+after"));
    }

    #[test]
    fn build_submission_bundle_includes_ready_process_reports_with_source_provenance() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        for index in 0..3 {
            store
                .record_finding(&FindingInput {
                    kind: "investigation".to_string(),
                    title: format!("Higher score investigation {index}"),
                    severity: "high".to_string(),
                    fingerprint: format!("higher-score-investigation-{index}"),
                    summary: "A higher score investigation without a ready report".to_string(),
                    details: json!({"subsystem": "runaway-process"}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Runaway CPU investigation for synthetic-llm".to_string(),
                severity: "high".to_string(),
                fingerprint: "runaway-synthetic-llm".to_string(),
                summary: "synthetic-llm spins in a userspace loop".to_string(),
                details: json!({
                    "subsystem": "runaway-process",
                    "profile_target": {
                        "name": "synthetic-llm",
                        "path": "/usr/local/bin/synthetic-llm"
                    },
                    "command_line": "/usr/local/bin/synthetic-llm serve",
                    "loop_classification": "unknown-userspace-loop",
                    "native_executable_provenance": {
                        "executable_name": "synthetic-llm",
                        "executable_path": "synthetic-llm",
                        "ownership": "external-non-dpkg-application",
                        "source_name": "github.com/example/synthetic-llm",
                        "source_repo_url": "https://github.com/example/synthetic-llm.git"
                    }
                }),
                artifact: Some(ObservedArtifact {
                    kind: "executable".to_string(),
                    name: "synthetic-llm".to_string(),
                    path: Some("/usr/local/bin/synthetic-llm".into()),
                    package_name: None,
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let bundle_dir = dir.path().join("process-report-bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        let output_path = bundle_dir.join("proposal.md");
        fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "report_kind": "runaway-process-investigation",
                "opportunity": opportunity,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(&output_path, "## Native Executable Source\n").unwrap();
        let proposal = store
            .create_proposal(
                opportunity.id,
                "deterministic",
                "ready",
                &bundle_dir,
                Some(&output_path),
            )
            .unwrap();

        let mut config = FixerConfig::default();
        config.network.max_submission_items = 1;
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();
        assert_eq!(bundle.items.len(), 1);
        assert_eq!(bundle.items[0].local_opportunity_id, opportunity.id);
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_proposal_id, proposal.id);
        assert_eq!(bundle.proposals[0].result.attempt.outcome, "triage");
        let details = &bundle.proposals[0].result.attempt.details;
        assert_eq!(
            details
                .get("diagnosis")
                .and_then(|value| value.get("native_executable_provenance"))
                .and_then(|value| value.get("source_repo_url"))
                .and_then(Value::as_str),
            Some("https://github.com/example/synthetic-llm.git")
        );
        assert_eq!(
            details
                .get("handoff")
                .and_then(|value| value.get("classification"))
                .and_then(Value::as_str),
            Some("external-local-executable")
        );
        assert_eq!(
            details
                .get("handoff")
                .and_then(|value| value.get("report_url"))
                .and_then(Value::as_str),
            Some("https://github.com/example/synthetic-llm.git")
        );
    }

    #[test]
    fn build_submission_bundle_prioritizes_recent_ready_reports_for_proposal_slots() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();

        let older_finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Stuck D-state investigation for synthetic-db".to_string(),
                severity: "high".to_string(),
                fingerprint: "stuck-synthetic-db".to_string(),
                summary: "synthetic-db is stuck in an uninterruptible wait".to_string(),
                details: json!({
                    "subsystem": "stuck-process",
                    "profile_target": {
                        "name": "synthetic-db",
                        "path": "/usr/bin/synthetic-db"
                    },
                    "loop_classification": "unknown-uninterruptible-wait"
                }),
                artifact: Some(ObservedArtifact {
                    kind: "executable".to_string(),
                    name: "synthetic-db".to_string(),
                    path: Some("/usr/bin/synthetic-db".into()),
                    package_name: Some("synthetic-db".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let older_opportunity = store.get_opportunity_by_finding(older_finding_id).unwrap();
        let older_bundle_dir = dir.path().join("older-process-report-bundle");
        fs::create_dir_all(&older_bundle_dir).unwrap();
        fs::write(
            older_bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "report_kind": "process-investigation",
                "opportunity": older_opportunity,
            }))
            .unwrap(),
        )
        .unwrap();
        let older_proposal = store
            .create_proposal(
                older_opportunity.id,
                "deterministic",
                "ready",
                &older_bundle_dir,
                Some(&older_bundle_dir.join("proposal.md")),
            )
            .unwrap();

        let newer_finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Runaway CPU investigation for synthetic-llm".to_string(),
                severity: "high".to_string(),
                fingerprint: "runaway-synthetic-llm-recent".to_string(),
                summary: "synthetic-llm spins in a userspace loop".to_string(),
                details: json!({
                    "subsystem": "runaway-process",
                    "profile_target": {
                        "name": "synthetic-llm",
                        "path": "/usr/local/bin/synthetic-llm"
                    },
                    "command_line": "/usr/local/bin/synthetic-llm serve",
                    "loop_classification": "unknown-userspace-loop",
                    "native_executable_provenance": {
                        "executable_name": "synthetic-llm",
                        "executable_path": "synthetic-llm",
                        "ownership": "external-non-dpkg-application",
                        "source_name": "github.com/example/synthetic-llm",
                        "source_repo_url": "https://github.com/example/synthetic-llm.git"
                    }
                }),
                artifact: Some(ObservedArtifact {
                    kind: "executable".to_string(),
                    name: "synthetic-llm".to_string(),
                    path: Some("/usr/local/bin/synthetic-llm".into()),
                    package_name: None,
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let newer_opportunity = store.get_opportunity_by_finding(newer_finding_id).unwrap();
        let newer_bundle_dir = dir.path().join("newer-process-report-bundle");
        fs::create_dir_all(&newer_bundle_dir).unwrap();
        fs::write(
            newer_bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "report_kind": "runaway-process-investigation",
                "opportunity": newer_opportunity,
            }))
            .unwrap(),
        )
        .unwrap();
        let newer_proposal = store
            .create_proposal(
                newer_opportunity.id,
                "deterministic",
                "ready",
                &newer_bundle_dir,
                Some(&newer_bundle_dir.join("proposal.md")),
            )
            .unwrap();

        let mut config = FixerConfig::default();
        config.network.max_submission_items = 2;
        config.network.max_submission_proposals = 1;
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_proposal_id, newer_proposal.id);
        assert_ne!(bundle.proposals[0].local_proposal_id, older_proposal.id);
        assert_eq!(
            bundle.proposals[0]
                .result
                .attempt
                .details
                .get("handoff")
                .and_then(|value| value.get("report_url"))
                .and_then(Value::as_str),
            Some("https://github.com/example/synthetic-llm.git")
        );
    }

    #[test]
    fn build_submission_bundle_prioritizes_ready_proposals_below_score_window() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();

        for index in 0..6 {
            store
                .record_finding(&FindingInput {
                    kind: "investigation".to_string(),
                    title: format!("High score stuck process investigation {index}"),
                    severity: "high".to_string(),
                    fingerprint: format!("stuck-process-{index}"),
                    summary: "A high-score investigation without a ready patch".to_string(),
                    details: json!({"subsystem": "stuck-process"}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }

        let finding_id = store
            .record_finding(&FindingInput {
                kind: "warning".to_string(),
                title: "AppArmor denial in lsusb".to_string(),
                severity: "medium".to_string(),
                fingerprint: "apparmor-lsusb-root".to_string(),
                summary: "AppArmor denied lsusb: open /".to_string(),
                details: json!({
                    "subsystem": "apparmor",
                    "profile": "lsusb",
                    "profile_path": "/etc/apparmor.d/lsusb",
                    "profile_package_name": "apparmor",
                    "operation": "open",
                    "name": "/"
                }),
                artifact: Some(ObservedArtifact {
                    kind: "apparmor-profile".to_string(),
                    name: "lsusb".to_string(),
                    path: Some("/etc/apparmor.d/lsusb".into()),
                    package_name: Some("apparmor".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();

        let source_root = dir.path().join("source");
        let workspace_root = dir.path().join("workspace");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&workspace_root).unwrap();
        fs::write(source_root.join("lsusb"), "before\n").unwrap();
        fs::write(workspace_root.join("lsusb"), "after\n").unwrap();

        let bundle_dir = dir.path().join("lsusb-proposal-bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        let output_path = bundle_dir.join("codex-output.txt");
        fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": opportunity,
                "workspace": { "repo_root": workspace_root.display().to_string() },
                "source_workspace": { "repo_root": source_root.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(bundle_dir.join("prompt.md"), "Patch the lsusb profile.\n").unwrap();
        fs::write(&output_path, "Allowed the root directory read.\n").unwrap();
        let proposal = store
            .create_proposal(
                opportunity.id,
                "codex",
                "ready",
                &bundle_dir,
                Some(&output_path),
            )
            .unwrap();
        fs::write(
            bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-lsusb".to_string(),
                state: "ready".to_string(),
                started_at: "2026-05-10T00:00:00Z".to_string(),
                finished_at: "2026-05-10T00:05:00Z".to_string(),
                output_path: Some(output_path.clone()),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();

        let mut config = FixerConfig::default();
        config.network.max_submission_items = 3;
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();
        assert_eq!(bundle.items.len(), 3);
        assert!(
            bundle
                .items
                .iter()
                .any(|item| item.local_opportunity_id == opportunity.id)
        );
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_proposal_id, proposal.id);
        assert_eq!(bundle.proposals[0].remote_issue_id, None);

        let receipt = SubmissionReceipt {
            submission_id: "submission-1".to_string(),
            accepted: true,
            duplicate: false,
            quarantined: false,
            promoted_clusters: 1,
            issue_ids: bundle
                .items
                .iter()
                .map(|item| format!("issue-{}", item.local_opportunity_id))
                .collect(),
            message: "accepted".to_string(),
        };
        remember_published_proposals(&store, &bundle, &receipt).unwrap();
        let (published_issue_id, _) = store
            .proposal_publication_marker(proposal.id)
            .unwrap()
            .expect("proposal publication should be marked for same-sync issues");
        assert_eq!(published_issue_id, format!("issue-{}", opportunity.id));
    }

    #[test]
    fn build_submission_bundle_includes_ready_proposals_for_known_issue_without_items() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Keyboard layout config investigation".to_string(),
                severity: "high".to_string(),
                fingerprint: "desktop-input-config-2".to_string(),
                summary: "Wayland keyboard layout switching is inconsistent".to_string(),
                details: json!({
                    "subsystem": "desktop-input-config",
                    "profile_target": { "name": "plasma-desktop" },
                }),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        store
            .save_synced_issue_link(opportunity.id, "issue-public-1")
            .unwrap();

        let source_root = dir.path().join("source");
        let workspace_root = dir.path().join("workspace");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&workspace_root).unwrap();
        fs::write(source_root.join("keyboard_daemon.cpp"), "before\n").unwrap();
        fs::write(workspace_root.join("keyboard_daemon.cpp"), "after\n").unwrap();

        let bundle_dir = dir.path().join("proposal-bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        let output_path = bundle_dir.join("codex-output.txt");
        fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": opportunity,
                "workspace": { "repo_root": workspace_root.display().to_string() },
                "source_workspace": { "repo_root": source_root.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(bundle_dir.join("prompt.md"), "Patch the keyboard daemon.\n").unwrap();
        fs::write(
            &output_path,
            "Ran `cmake --build build-fix --target kded_keyboard -j2` successfully.\n",
        )
        .unwrap();
        let proposal = store
            .create_proposal(
                opportunity.id,
                "codex",
                "ready",
                &bundle_dir,
                Some(&output_path),
            )
            .unwrap();
        fs::write(
            bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-2".to_string(),
                state: "ready".to_string(),
                started_at: "2026-04-04T12:00:00Z".to_string(),
                finished_at: "2026-04-04T12:05:00Z".to_string(),
                output_path: Some(output_path.clone()),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();

        let mut config = FixerConfig::default();
        config.network.max_submission_items = 0;
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();
        assert!(bundle.items.is_empty());
        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_proposal_id, proposal.id);
        assert_eq!(
            bundle.proposals[0].remote_issue_id.as_deref(),
            Some("issue-public-1")
        );
        assert_eq!(
            bundle.proposals[0]
                .result
                .attempt
                .details
                .get("validation_quality")
                .and_then(Value::as_str),
            Some("passed")
        );
        assert_eq!(
            bundle.proposals[0]
                .result
                .attempt
                .details
                .get("supersedes_best_patch")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn build_submission_bundle_skips_oversized_ready_proposals_and_continues() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();

        let small_finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Small ready patch".to_string(),
                severity: "high".to_string(),
                fingerprint: "small-ready-patch".to_string(),
                summary: "A small patch should still be submitted".to_string(),
                details: json!({"subsystem": "desktop-input-config"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let small_opportunity = store.get_opportunity_by_finding(small_finding_id).unwrap();
        store
            .save_synced_issue_link(small_opportunity.id, "issue-small")
            .unwrap();

        let large_finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Oversized ready patch".to_string(),
                severity: "high".to_string(),
                fingerprint: "oversized-ready-patch".to_string(),
                summary: "A too-large patch should not block later proposals".to_string(),
                details: json!({"subsystem": "desktop-input-config"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let large_opportunity = store.get_opportunity_by_finding(large_finding_id).unwrap();
        store
            .save_synced_issue_link(large_opportunity.id, "issue-large")
            .unwrap();

        let small_source = dir.path().join("small-source");
        let small_workspace = dir.path().join("small-workspace");
        fs::create_dir_all(&small_source).unwrap();
        fs::create_dir_all(&small_workspace).unwrap();
        fs::write(small_source.join("small.c"), "before\n").unwrap();
        fs::write(small_workspace.join("small.c"), "after\n").unwrap();
        let small_bundle = dir.path().join("small-bundle");
        fs::create_dir_all(&small_bundle).unwrap();
        let small_output = small_bundle.join("codex-output.txt");
        fs::write(
            small_bundle.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": small_opportunity,
                "workspace": { "repo_root": small_workspace.display().to_string() },
                "source_workspace": { "repo_root": small_source.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(small_bundle.join("prompt.md"), "Patch the small case.\n").unwrap();
        fs::write(&small_output, "Small patch completed.\n").unwrap();
        let small_proposal = store
            .create_proposal(
                small_opportunity.id,
                "codex",
                "ready",
                &small_bundle,
                Some(&small_output),
            )
            .unwrap();
        fs::write(
            small_bundle.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-small".to_string(),
                state: "ready".to_string(),
                started_at: "2026-05-29T00:00:00Z".to_string(),
                finished_at: "2026-05-29T00:01:00Z".to_string(),
                output_path: Some(small_output.clone()),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();

        let large_source = dir.path().join("large-source");
        let large_workspace = dir.path().join("large-workspace");
        fs::create_dir_all(&large_source).unwrap();
        fs::create_dir_all(&large_workspace).unwrap();
        fs::write(large_source.join("large.c"), "before\n").unwrap();
        fs::write(large_workspace.join("large.c"), "after\n".repeat(10_000)).unwrap();
        let large_bundle = dir.path().join("large-bundle");
        fs::create_dir_all(&large_bundle).unwrap();
        let large_output = large_bundle.join("codex-output.txt");
        fs::write(
            large_bundle.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "opportunity": large_opportunity,
                "workspace": { "repo_root": large_workspace.display().to_string() },
                "source_workspace": { "repo_root": large_source.display().to_string() },
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(large_bundle.join("prompt.md"), "Patch the large case.\n").unwrap();
        fs::write(&large_output, "Large patch completed.\n").unwrap();
        let large_proposal = store
            .create_proposal(
                large_opportunity.id,
                "codex",
                "ready",
                &large_bundle,
                Some(&large_output),
            )
            .unwrap();
        fs::write(
            large_bundle.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-large".to_string(),
                state: "ready".to_string(),
                started_at: "2026-05-29T00:02:00Z".to_string(),
                finished_at: "2026-05-29T00:03:00Z".to_string(),
                output_path: Some(large_output.clone()),
                selected_model: Some("codex-default".to_string()),
                models_used: vec!["codex-default".to_string()],
                rate_limit_fallback_used: false,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: Some(0),
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();

        let mut config = FixerConfig::default();
        config.network.max_submission_items = 0;
        config.network.max_submission_proposals = 1;
        config.network.max_submission_proposal_bytes = 16_000;
        let identity = store.ensure_install_identity().unwrap();
        let participation = ParticipationSnapshot {
            identity,
            state: ParticipationState {
                mode: ParticipationMode::SubmitterWorker,
                ..ParticipationState::default()
            },
            server_url: config.network.server_url.clone(),
            policy_text: "test policy".to_string(),
        };

        let bundle = build_submission_bundle(&store, &config, &participation).unwrap();

        assert_eq!(bundle.proposals.len(), 1);
        assert_eq!(bundle.proposals[0].local_proposal_id, small_proposal.id);
        assert_ne!(bundle.proposals[0].local_proposal_id, large_proposal.id);
        assert_eq!(
            bundle.proposals[0].remote_issue_id.as_deref(),
            Some("issue-small")
        );
    }
}
