use crate::models::{CodexAuthMode, LeaseBudgetPreset, PatchDriver};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixerConfig {
    #[serde(default)]
    pub service: ServiceConfig,
    #[serde(default)]
    pub patch: PatchConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub participation: ParticipationConfig,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub validation: ValidationConfig,
}

/// Automatic validation of proposals that carry a source diff: apply the diff
/// to the pristine source and build it in a transient systemd sandbox
/// (see `validation.rs`). Defaults are deliberately conservative.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationConfig {
    /// Master switch for automatic validation (`fixer validate` still works).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `MemoryMax=` of the build unit.
    #[serde(default = "default_validation_memory_max")]
    pub memory_max: String,
    /// `CPUQuota=` of the build unit (200% = two cores).
    #[serde(default = "default_validation_cpu_quota")]
    pub cpu_quota: String,
    /// `TasksMax=` of the build unit.
    #[serde(default = "default_validation_tasks_max")]
    pub tasks_max: u64,
    /// `RuntimeMaxSec=` of each sandboxed step; the build is killed after this.
    #[serde(default = "default_validation_wall_seconds")]
    pub wall_seconds: u64,
    /// How long to wait for another validation to finish before giving up with
    /// `skipped` (only one validation runs at a time).
    #[serde(default = "default_validation_lock_wait_seconds")]
    pub lock_wait_seconds: u64,
    /// Bound on the log excerpt kept in the database and shown to the next attempt.
    #[serde(default = "default_validation_log_excerpt_bytes")]
    pub log_excerpt_bytes: usize,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            memory_max: default_validation_memory_max(),
            cpu_quota: default_validation_cpu_quota(),
            tasks_max: default_validation_tasks_max(),
            wall_seconds: default_validation_wall_seconds(),
            lock_wait_seconds: default_validation_lock_wait_seconds(),
            log_excerpt_bytes: default_validation_log_excerpt_bytes(),
        }
    }
}

fn default_validation_memory_max() -> String {
    "4G".to_string()
}

fn default_validation_cpu_quota() -> String {
    "200%".to_string()
}

fn default_validation_tasks_max() -> u64 {
    1024
}

fn default_validation_wall_seconds() -> u64 {
    900
}

fn default_validation_lock_wait_seconds() -> u64 {
    60
}

fn default_validation_log_excerpt_bytes() -> usize {
    12 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    #[serde(default = "default_database_path")]
    pub database_path: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_seconds: u64,
    #[serde(default = "default_true")]
    pub collect_processes: bool,
    #[serde(default = "default_true")]
    pub collect_crashes: bool,
    #[serde(default = "default_true")]
    pub collect_warnings: bool,
    #[serde(default)]
    pub collect_perf: bool,
    #[serde(default)]
    pub collect_bpftrace: bool,
    #[serde(default = "default_perf_duration")]
    pub perf_duration_seconds: u64,
    #[serde(default = "default_perf_retention_days")]
    pub perf_retention_days: u64,
    #[serde(default = "default_perf_max_bytes")]
    pub perf_max_bytes: u64,
    #[serde(default = "default_true")]
    pub auto_investigate_hotspots: bool,
    #[serde(default = "default_true")]
    pub auto_investigate_stuck_processes: bool,
    #[serde(default = "default_hotspot_investigation_cooldown")]
    pub hotspot_investigation_cooldown_seconds: u64,
    #[serde(default = "default_hotspot_investigation_strace_duration")]
    pub hotspot_investigation_strace_seconds: u64,
    #[serde(default = "default_true")]
    pub hotspot_investigation_backtrace_enabled: bool,
    #[serde(default = "default_hotspot_investigation_backtrace_timeout")]
    pub hotspot_investigation_backtrace_timeout_seconds: u64,
    #[serde(default = "default_hotspot_investigation_backtrace_thread_limit")]
    pub hotspot_investigation_backtrace_thread_limit: usize,
    #[serde(default = "default_hotspot_investigation_backtrace_public_char_limit")]
    pub hotspot_investigation_backtrace_public_char_limit: usize,
    #[serde(default = "default_true")]
    pub hotspot_investigation_backtrace_full_enabled: bool,
    #[serde(default = "default_hotspot_investigation_limit")]
    pub hotspot_investigation_limit: usize,
    #[serde(default = "default_stuck_process_investigation_cooldown")]
    pub stuck_process_investigation_cooldown_seconds: u64,
    #[serde(default = "default_stuck_process_min_runtime")]
    pub stuck_process_min_runtime_seconds: u64,
    #[serde(default = "default_stuck_process_investigation_limit")]
    pub stuck_process_investigation_limit: usize,
    #[serde(default = "default_true")]
    pub auto_investigate_dbus_wedges: bool,
    #[serde(default = "default_dbus_wedge_investigation_cooldown")]
    pub dbus_wedge_investigation_cooldown_seconds: u64,
    #[serde(default = "default_dbus_wedge_recv_queue_threshold")]
    pub dbus_wedge_recv_queue_threshold_bytes: u64,
    #[serde(default = "default_dbus_wedge_sample_interval")]
    pub dbus_wedge_sample_interval_seconds: u64,
    #[serde(default = "default_dbus_wedge_investigation_limit")]
    pub dbus_wedge_investigation_limit: usize,
    #[serde(default = "default_hotspot_investigation_retention_days")]
    pub hotspot_investigation_retention_days: u64,
    #[serde(default = "default_proposal_bundle_retention_days")]
    pub proposal_bundle_retention_days: u64,
    #[serde(default = "default_proposal_bundle_keep_per_opportunity")]
    pub proposal_bundle_keep_per_opportunity: usize,
    #[serde(default = "default_coredump_limit")]
    pub coredump_limit: usize,
    #[serde(default = "default_journal_lines")]
    pub journal_lines: usize,
    #[serde(default)]
    pub watched_repos: Vec<PathBuf>,
    #[serde(default)]
    pub warning_logs: Vec<PathBuf>,
    #[serde(default)]
    pub bpftrace_script: Option<String>,
    #[serde(default = "default_bpftrace_timeout")]
    pub bpftrace_timeout_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchConfig {
    #[serde(default = "default_codex_command")]
    pub codex_command: String,
    #[serde(default = "default_codex_timeout")]
    pub codex_timeout_seconds: u64,
    #[serde(default)]
    pub codex_args: Vec<String>,
    #[serde(default)]
    pub codex_home: Option<PathBuf>,
    #[serde(default = "default_codex_memory_max")]
    pub codex_memory_max: Option<String>,
    #[serde(default = "default_patch_model")]
    pub model: Option<String>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default = "default_spark_model")]
    pub spark_model: Option<String>,
    #[serde(default)]
    pub sandbox: Option<String>,
    #[serde(default)]
    pub approval_policy: Option<String>,
    #[serde(default)]
    pub extra_instructions: Option<String>,
    #[serde(default = "default_true")]
    pub plan_before_patch: bool,
    #[serde(default = "default_true")]
    pub review_after_patch: bool,
    #[serde(default = "default_review_fix_passes")]
    pub review_fix_passes: u32,
    #[serde(default = "default_true")]
    pub spark_fallback_on_rate_limit: bool,
    #[serde(default = "default_spark_weekly_headroom_threshold")]
    pub spark_weekly_headroom_threshold: f64,
    #[serde(default = "default_rate_limit_cooldown")]
    pub rate_limit_cooldown_seconds: u64,
    #[serde(default)]
    pub opportunistic_worker: bool,
    #[serde(default = "default_opportunistic_admission_url")]
    pub opportunistic_admission_url: String,
    #[serde(default)]
    pub opportunistic_admission_token_file: Option<PathBuf>,
    #[serde(default)]
    pub auth_mode: CodexAuthMode,
    #[serde(default = "default_lease_budget_preset")]
    pub lease_budget_preset: LeaseBudgetPreset,
    #[serde(default = "default_lease_default_ttl")]
    pub lease_default_ttl_seconds: u64,
    #[serde(default = "default_lease_failure_pause_threshold")]
    pub lease_failure_pause_threshold: u32,
    #[serde(default = "default_lease_failure_pause_window")]
    pub lease_failure_pause_window_seconds: u64,
    #[serde(default = "default_true")]
    pub lease_bootstrap_enable_linger: bool,
    #[serde(default)]
    pub driver: PatchDriver,
    #[serde(default = "default_claude_command")]
    pub claude_command: String,
    #[serde(default)]
    pub claude_args: Vec<String>,
    #[serde(default = "default_gemini_command")]
    pub gemini_command: String,
    #[serde(default)]
    pub gemini_args: Vec<String>,
    #[serde(default = "default_ollama_base_url")]
    pub ollama_base_url: String,
    #[serde(default = "default_aider_command")]
    pub aider_command: String,
    #[serde(default)]
    pub aider_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default = "default_server_url")]
    pub server_url: String,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_seconds: u64,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_seconds: u64,
    #[serde(default = "default_request_timeout")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_submission_pow_difficulty")]
    pub submission_pow_difficulty: u32,
    #[serde(default = "default_worker_pow_difficulty")]
    pub worker_pow_difficulty: u32,
    #[serde(default = "default_max_submission_items")]
    pub max_submission_items: usize,
    #[serde(default = "default_max_submission_proposals")]
    pub max_submission_proposals: usize,
    #[serde(default = "default_max_submission_proposal_bytes")]
    pub max_submission_proposal_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipationConfig {
    #[serde(default)]
    pub mode: crate::models::ParticipationMode,
    #[serde(default)]
    pub richer_evidence_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
    #[serde(default = "default_true")]
    pub redact_known_secrets: bool,
    #[serde(default = "default_true")]
    pub require_opt_in_for_upload: bool,
    #[serde(default = "default_true")]
    pub require_secondary_opt_in_for_richer_evidence: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen_addr")]
    pub listen: String,
    #[serde(default = "default_postgres_url")]
    pub postgres_url: String,
    #[serde(default = "default_submission_pow_difficulty")]
    pub submission_pow_difficulty: u32,
    #[serde(default = "default_worker_pow_difficulty")]
    pub worker_pow_difficulty: u32,
    #[serde(default = "default_max_payload_bytes")]
    pub max_payload_bytes: usize,
    #[serde(default = "default_max_submission_items")]
    pub max_bundle_items: usize,
    #[serde(default = "default_quarantine_threshold")]
    pub quarantine_corroboration_threshold: i64,
    #[serde(default = "default_lease_seconds")]
    pub lease_seconds: u64,
    #[serde(default = "default_worker_attempt_cooldown")]
    pub worker_attempt_cooldown_seconds: u64,
    #[serde(default = "default_worker_trust_minimum")]
    pub worker_trust_minimum: i64,
    #[serde(default = "default_rate_limit_per_hour")]
    pub max_submissions_per_hour: i64,
    #[serde(default = "default_rate_limit_per_hour")]
    pub max_work_pulls_per_hour: i64,
    #[serde(default = "default_abuse_threshold")]
    pub max_abuse_events_before_ban: i64,
}

impl Default for FixerConfig {
    fn default() -> Self {
        Self {
            service: ServiceConfig::default(),
            patch: PatchConfig::default(),
            network: NetworkConfig::default(),
            participation: ParticipationConfig::default(),
            privacy: PrivacyConfig::default(),
            server: ServerConfig::default(),
            validation: ValidationConfig::default(),
        }
    }
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            database_path: default_database_path(),
            state_dir: default_state_dir(),
            poll_interval_seconds: default_poll_interval(),
            collect_processes: true,
            collect_crashes: true,
            collect_warnings: true,
            collect_perf: false,
            collect_bpftrace: false,
            perf_duration_seconds: default_perf_duration(),
            perf_retention_days: default_perf_retention_days(),
            perf_max_bytes: default_perf_max_bytes(),
            auto_investigate_hotspots: true,
            auto_investigate_stuck_processes: true,
            hotspot_investigation_cooldown_seconds: default_hotspot_investigation_cooldown(),
            hotspot_investigation_strace_seconds: default_hotspot_investigation_strace_duration(),
            hotspot_investigation_backtrace_enabled: true,
            hotspot_investigation_backtrace_timeout_seconds:
                default_hotspot_investigation_backtrace_timeout(),
            hotspot_investigation_backtrace_thread_limit:
                default_hotspot_investigation_backtrace_thread_limit(),
            hotspot_investigation_backtrace_public_char_limit:
                default_hotspot_investigation_backtrace_public_char_limit(),
            hotspot_investigation_backtrace_full_enabled: true,
            hotspot_investigation_limit: default_hotspot_investigation_limit(),
            stuck_process_investigation_cooldown_seconds:
                default_stuck_process_investigation_cooldown(),
            stuck_process_min_runtime_seconds: default_stuck_process_min_runtime(),
            stuck_process_investigation_limit: default_stuck_process_investigation_limit(),
            auto_investigate_dbus_wedges: true,
            dbus_wedge_investigation_cooldown_seconds: default_dbus_wedge_investigation_cooldown(),
            dbus_wedge_recv_queue_threshold_bytes: default_dbus_wedge_recv_queue_threshold(),
            dbus_wedge_sample_interval_seconds: default_dbus_wedge_sample_interval(),
            dbus_wedge_investigation_limit: default_dbus_wedge_investigation_limit(),
            hotspot_investigation_retention_days: default_hotspot_investigation_retention_days(),
            proposal_bundle_retention_days: default_proposal_bundle_retention_days(),
            proposal_bundle_keep_per_opportunity: default_proposal_bundle_keep_per_opportunity(),
            coredump_limit: default_coredump_limit(),
            journal_lines: default_journal_lines(),
            watched_repos: Vec::new(),
            warning_logs: Vec::new(),
            bpftrace_script: None,
            bpftrace_timeout_seconds: default_bpftrace_timeout(),
        }
    }
}

impl Default for PatchConfig {
    fn default() -> Self {
        Self {
            codex_command: default_codex_command(),
            codex_timeout_seconds: default_codex_timeout(),
            codex_args: Vec::new(),
            codex_home: None,
            codex_memory_max: default_codex_memory_max(),
            model: default_patch_model(),
            reasoning_effort: None,
            spark_model: default_spark_model(),
            sandbox: Some("workspace-write".to_string()),
            approval_policy: Some("never".to_string()),
            extra_instructions: None,
            plan_before_patch: true,
            review_after_patch: true,
            review_fix_passes: default_review_fix_passes(),
            spark_fallback_on_rate_limit: false,
            spark_weekly_headroom_threshold: default_spark_weekly_headroom_threshold(),
            rate_limit_cooldown_seconds: default_rate_limit_cooldown(),
            opportunistic_worker: false,
            opportunistic_admission_url: default_opportunistic_admission_url(),
            opportunistic_admission_token_file: None,
            auth_mode: CodexAuthMode::UserLease,
            lease_budget_preset: default_lease_budget_preset(),
            lease_default_ttl_seconds: default_lease_default_ttl(),
            lease_failure_pause_threshold: default_lease_failure_pause_threshold(),
            lease_failure_pause_window_seconds: default_lease_failure_pause_window(),
            lease_bootstrap_enable_linger: true,
            driver: PatchDriver::Codex,
            claude_command: default_claude_command(),
            claude_args: Vec::new(),
            gemini_command: default_gemini_command(),
            gemini_args: Vec::new(),
            ollama_base_url: default_ollama_base_url(),
            aider_command: default_aider_command(),
            aider_args: Vec::new(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            server_url: default_server_url(),
            sync_interval_seconds: default_sync_interval(),
            connect_timeout_seconds: default_connect_timeout(),
            request_timeout_seconds: default_request_timeout(),
            submission_pow_difficulty: default_submission_pow_difficulty(),
            worker_pow_difficulty: default_worker_pow_difficulty(),
            max_submission_items: default_max_submission_items(),
            max_submission_proposals: default_max_submission_proposals(),
            max_submission_proposal_bytes: default_max_submission_proposal_bytes(),
        }
    }
}

impl Default for ParticipationConfig {
    fn default() -> Self {
        Self {
            mode: crate::models::ParticipationMode::LocalOnly,
            richer_evidence_allowed: false,
        }
    }
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            policy_version: default_policy_version(),
            redact_known_secrets: true,
            require_opt_in_for_upload: true,
            require_secondary_opt_in_for_richer_evidence: true,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen_addr(),
            postgres_url: default_postgres_url(),
            submission_pow_difficulty: default_submission_pow_difficulty(),
            worker_pow_difficulty: default_worker_pow_difficulty(),
            max_payload_bytes: default_max_payload_bytes(),
            max_bundle_items: default_max_submission_items(),
            quarantine_corroboration_threshold: default_quarantine_threshold(),
            lease_seconds: default_lease_seconds(),
            worker_attempt_cooldown_seconds: default_worker_attempt_cooldown(),
            worker_trust_minimum: default_worker_trust_minimum(),
            max_submissions_per_hour: default_rate_limit_per_hour(),
            max_work_pulls_per_hour: default_rate_limit_per_hour(),
            max_abuse_events_before_ban: default_abuse_threshold(),
        }
    }
}

impl FixerConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = path.unwrap_or_else(|| Path::new("/etc/fixer/fixer.toml"));
        if !path.exists() {
            let mut config = Self::default();
            config.apply_env_overrides();
            return Ok(config);
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config at {}", path.display()))?;
        let mut config: Self =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        config.apply_env_overrides();
        Ok(config)
    }

    pub fn ensure_parent_dirs(&self) -> Result<()> {
        if let Some(parent) = self.service.database_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        fs::create_dir_all(&self.service.state_dir)
            .with_context(|| format!("failed to create {}", self.service.state_dir.display()))?;
        Ok(())
    }

    fn apply_env_overrides(&mut self) {
        if let Ok(url) = env::var("FIXER_SERVER_POSTGRES_URL") {
            if !url.trim().is_empty() {
                self.server.postgres_url = url;
            }
        }
        if let Ok(listen) = env::var("FIXER_SERVER_LISTEN") {
            if !listen.trim().is_empty() {
                self.server.listen = listen;
            }
        }
        if let Ok(server_url) = env::var("FIXER_NETWORK_SERVER_URL") {
            if !server_url.trim().is_empty() {
                self.network.server_url = server_url;
            }
        }
    }
}

fn default_database_path() -> PathBuf {
    PathBuf::from("/var/lib/fixer/fixer.sqlite3")
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/fixer")
}

fn default_poll_interval() -> u64 {
    300
}

fn default_perf_duration() -> u64 {
    3
}

fn default_perf_retention_days() -> u64 {
    7
}

fn default_perf_max_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}

fn default_coredump_limit() -> usize {
    10
}

fn default_hotspot_investigation_cooldown() -> u64 {
    3600
}

fn default_hotspot_investigation_strace_duration() -> u64 {
    5
}

fn default_hotspot_investigation_backtrace_timeout() -> u64 {
    8
}

fn default_hotspot_investigation_backtrace_thread_limit() -> usize {
    24
}

fn default_hotspot_investigation_backtrace_public_char_limit() -> usize {
    16_000
}

fn default_hotspot_investigation_limit() -> usize {
    3
}

fn default_stuck_process_investigation_cooldown() -> u64 {
    3600
}

fn default_stuck_process_min_runtime() -> u64 {
    120
}

fn default_stuck_process_investigation_limit() -> usize {
    3
}

fn default_dbus_wedge_investigation_cooldown() -> u64 {
    3600
}

fn default_dbus_wedge_recv_queue_threshold() -> u64 {
    65_536
}

fn default_dbus_wedge_sample_interval() -> u64 {
    5
}

fn default_dbus_wedge_investigation_limit() -> usize {
    3
}

fn default_hotspot_investigation_retention_days() -> u64 {
    7
}

fn default_proposal_bundle_retention_days() -> u64 {
    7
}

fn default_proposal_bundle_keep_per_opportunity() -> usize {
    2
}

fn default_journal_lines() -> usize {
    50
}

fn default_bpftrace_timeout() -> u64 {
    10
}

fn default_codex_command() -> String {
    "codex".to_string()
}

fn default_codex_timeout() -> u64 {
    900
}

fn default_spark_weekly_headroom_threshold() -> f64 {
    20.0
}

fn default_claude_command() -> String {
    "claude".to_string()
}

fn default_gemini_command() -> String {
    "gemini".to_string()
}

fn default_ollama_base_url() -> String {
    "http://localhost:11434".to_string()
}

fn default_aider_command() -> String {
    "aider".to_string()
}

fn default_lease_budget_preset() -> LeaseBudgetPreset {
    LeaseBudgetPreset::Conservative
}

fn default_lease_default_ttl() -> u64 {
    8 * 60 * 60
}

fn default_review_fix_passes() -> u32 {
    2
}

fn default_codex_memory_max() -> Option<String> {
    Some("8G".to_string())
}

fn default_patch_model() -> Option<String> {
    Some("gpt-5.6-luna".to_string())
}

fn default_spark_model() -> Option<String> {
    None
}

fn default_rate_limit_cooldown() -> u64 {
    6 * 60 * 60
}

fn default_opportunistic_admission_url() -> String {
    "http://127.0.0.1:2455/backend-api/codex/opportunistic/admission".to_string()
}

fn default_lease_failure_pause_threshold() -> u32 {
    3
}

fn default_lease_failure_pause_window() -> u64 {
    30 * 60
}

fn default_server_url() -> String {
    "https://fixer.maumap.com".to_string()
}

fn default_sync_interval() -> u64 {
    900
}

fn default_connect_timeout() -> u64 {
    20
}

/// How long a whole request may take, reaching the server included. A worker
/// pull on a busy board measured 35 seconds against fixer.maumap.com, so the
/// connect budget is nowhere near enough for it: with one timeout serving both,
/// every worker poll from this host died at twenty seconds and the daemon
/// accepted no work at all.
fn default_request_timeout() -> u64 {
    300
}

fn default_submission_pow_difficulty() -> u32 {
    4
}

fn default_worker_pow_difficulty() -> u32 {
    5
}

fn default_max_submission_items() -> usize {
    50
}

fn default_max_submission_proposals() -> usize {
    5
}

fn default_max_submission_proposal_bytes() -> usize {
    256 * 1024
}

fn default_policy_version() -> String {
    "2026-03-29".to_string()
}

fn default_listen_addr() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_postgres_url() -> String {
    "sqlite:///var/lib/fixer-server/fixer-server.sqlite3".to_string()
}

fn default_max_payload_bytes() -> usize {
    512 * 1024
}

fn default_quarantine_threshold() -> i64 {
    2
}

fn default_lease_seconds() -> u64 {
    3600
}

fn default_worker_attempt_cooldown() -> u64 {
    60 * 60
}

fn default_worker_trust_minimum() -> i64 {
    2
}

fn default_rate_limit_per_hour() -> i64 {
    60
}

fn default_abuse_threshold() -> i64 {
    8
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::FixerConfig;

    #[test]
    fn a_config_written_before_the_split_still_gets_a_request_timeout() {
        // Hosts carry /etc/fixer/fixer.toml from an older package. Reading a
        // whole-request budget out of the connect budget is what killed every
        // worker poll on nucat: v1/work/pull takes about 35 seconds against a
        // busy board, and the connect budget is 20.
        let config: FixerConfig = toml::from_str(
            "
[network]
server_url = \"https://fixer.maumap.com\"
connect_timeout_seconds = 20
",
        )
        .expect("an older config must still parse");

        assert_eq!(config.network.connect_timeout_seconds, 20);
        assert!(
            config.network.request_timeout_seconds >= 120,
            "a whole request needs far more than the connect budget, got {}",
            config.network.request_timeout_seconds
        );
    }
}
