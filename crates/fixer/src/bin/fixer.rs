use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use fixer::app::{App, is_permission_or_readonly_error};
use fixer::config::FixerConfig;
use fixer::gc::{GcEntryKind, GcOptions};
use fixer::models::{FindingRecord, LeaseBudgetPreset, ParticipationMode};
use fixer::proposal;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_OPPORTUNITY_LIMIT: usize = 50;

#[derive(Parser)]
#[command(
    name = "fixer",
    about = "Local evidence engine for Linux maintenance opportunities"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Collect,
    Status,
    Capabilities,
    Crashes,
    Warnings,
    Hotspots,
    Complain {
        #[arg(long)]
        no_collect: bool,
        #[arg(num_args = 1.., trailing_var_arg = true)]
        description: Vec<String>,
    },
    Owners,
    Opportunities {
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = DEFAULT_OPPORTUNITY_LIMIT, conflicts_with = "all")]
        limit: usize,
        #[arg(long)]
        all: bool,
    },
    HarvestCandidates {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, default_value_t = 200)]
        scan_limit: usize,
        #[arg(long)]
        include_published: bool,
    },
    Top {
        #[arg(long, default_value = "binary")]
        kind: TopKind,
    },
    Inspect {
        id: i64,
    },
    Validate {
        id: i64,
    },
    ProposeFix {
        id: i64,
        #[arg(long, default_value = "codex")]
        engine: EngineKind,
        #[arg(long)]
        force: bool,
    },
    PrepareSubmit {
        id: i64,
    },
    OptIn {
        #[arg(long, default_value = "submitter")]
        mode: OptInMode,
        #[arg(long)]
        richer_evidence: bool,
    },
    OptOut,
    Sync,
    Gc {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        skip_sync: bool,
        #[arg(long, conflicts_with = "perf_only")]
        include_sources: bool,
        /// Reclaim only raw collector perf captures.
        #[arg(long)]
        perf_only: bool,
        #[arg(long)]
        retention_days: Option<u64>,
    },
    Worker {
        #[command(subcommand)]
        command: WorkerCommands,
    },
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    Participation,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum TopKind {
    Package,
    Repo,
    Binary,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum EngineKind {
    Codex,
    Deterministic,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum OptInMode {
    LocalOnly,
    Submitter,
    SubmitterWorker,
}

#[derive(Subcommand)]
enum WorkerCommands {
    Run,
}

#[derive(Subcommand)]
enum AuthCommands {
    Lease {
        #[command(subcommand)]
        command: LeaseCommands,
    },
    #[command(hide = true)]
    ExecJob {
        #[arg(long)]
        job: PathBuf,
    },
}

#[derive(Subcommand)]
enum LeaseCommands {
    Bootstrap {
        user: String,
        #[arg(long)]
        enable_linger: bool,
    },
    Grant {
        user: String,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        budget: Option<LeaseBudgetKind>,
        #[arg(long)]
        allow_kernel: bool,
    },
    Status,
    Revoke,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum LeaseBudgetKind {
    Off,
    Conservative,
    Balanced,
    Aggressive,
}

impl From<LeaseBudgetKind> for LeaseBudgetPreset {
    fn from(value: LeaseBudgetKind) -> Self {
        match value {
            LeaseBudgetKind::Off => LeaseBudgetPreset::Off,
            LeaseBudgetKind::Conservative => LeaseBudgetPreset::Conservative,
            LeaseBudgetKind::Balanced => LeaseBudgetPreset::Balanced,
            LeaseBudgetKind::Aggressive => LeaseBudgetPreset::Aggressive,
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .without_time()
        .init();

    let cli = Cli::parse();
    if let Commands::Auth {
        command: AuthCommands::ExecJob { job },
    } = &cli.command
    {
        let config = FixerConfig::load(cli.config.as_deref())?;
        let job_spec = proposal::load_codex_job(job)?;
        let status = proposal::execute_codex_job(&config, &job_spec)?;
        println!("job_id: {}", status.job_id);
        println!("state: {}", status.state);
        if let Some(path) = status.output_path {
            println!("output_path: {}", path.display());
        }
        if let Some(kind) = status.failure_kind {
            println!("failure_kind: {kind}");
        }
        if let Some(error) = status.error {
            println!("error: {error}");
        }
        return Ok(());
    }
    let app = App::load(cli.config.as_deref()).map_err(|error| {
        if is_permission_or_readonly_error(&error) {
            permission_denied_cli_error(error, cli.config.as_deref(), env::args().collect())
        } else {
            error
        }
    })?;

    match cli.command {
        Commands::Collect => {
            let report = app.collect_once().map_err(|e| {
                if is_permission_or_readonly_error(&e) {
                    e.context("(are you superuser? try: sudo fixer collect)")
                } else {
                    e
                }
            })?;
            println!(
                "collected {} capabilities, {} artifacts, {} findings",
                report.capabilities_seen, report.artifacts_seen, report.findings_seen
            );
        }
        Commands::Status => {
            let status = app.store.status()?;
            println!("capabilities: {}", status.capabilities);
            println!("artifacts: {}", status.artifacts);
            println!("findings: {}", status.findings);
            println!("opportunities: {}", status.opportunities);
            println!("proposals: {}", status.proposals);
        }
        Commands::Capabilities => {
            for capability in app.store.list_capabilities()? {
                let state = if capability.available {
                    "available"
                } else {
                    "missing"
                };
                let path = capability
                    .path
                    .map(|x| x.display().to_string())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<12} {:<9} {:<30} {}",
                    capability.name,
                    state,
                    path,
                    capability.notes.unwrap_or_default()
                );
            }
        }
        Commands::Crashes => print_findings(app.store.list_findings("crash")?),
        Commands::Warnings => print_findings(app.store.list_findings("warning")?),
        Commands::Hotspots => print_findings(app.store.list_findings("hotspot")?),
        Commands::Complain {
            no_collect,
            description,
        } => {
            let description = complaint_text_from_args_or_input(description)?;
            let outcome = app.complain(&description, !no_collect)?;
            let can_submit = app
                .store
                .load_participation_state()?
                .map(|state| state.mode.can_submit())
                .unwrap_or(false);
            println!("complaint #{}", outcome.opportunity.id);
            if can_submit {
                println!("visibility: local triage first");
                println!("sharing: eligible for sync on next upload");
            } else {
                println!("visibility: private to this machine");
                println!("sharing: not eligible for sync until you opt in");
            }
            if let Some(report) = outcome.collection_report {
                println!(
                    "collected: {} capabilities, {} artifacts, {} findings",
                    report.capabilities_seen, report.artifacts_seen, report.findings_seen
                );
            } else {
                println!("collected: skipped");
            }
            println!("proposal #{}", outcome.proposal.id);
            println!("plan: {}", outcome.proposal.bundle_path.display());
            println!("workspace: {}", outcome.workspace_root.display());
            if outcome.used_overlay {
                println!("workspace fallback: using a private local complaint workspace");
            }
            if let Some(path) = outcome.proposal.output_path {
                println!("output: {}", path.display());
            }
            if !outcome.related_opportunity_ids.is_empty() {
                println!(
                    "related opportunities: {}",
                    outcome
                        .related_opportunity_ids
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        Commands::Owners => {
            for (name, repo_root, owners) in app.store.list_repo_owners()? {
                println!("{name}");
                println!(
                    "  repo: {}",
                    if repo_root.is_empty() {
                        "(none)"
                    } else {
                        &repo_root
                    }
                );
                println!(
                    "  owners: {}",
                    if owners.is_empty() { "(none)" } else { &owners }
                );
            }
        }
        Commands::Opportunities { state, limit, all } => {
            let items = if all {
                app.store.list_opportunities(state.as_deref())?
            } else {
                app.store
                    .list_opportunities_limited(state.as_deref(), Some(limit))?
            };
            let total = if all {
                items.len() as i64
            } else {
                app.store.count_opportunities(state.as_deref())?
            };
            for item in &items {
                println!(
                    "#{} [{}] score={} state={}",
                    item.id, item.kind, item.score, item.state
                );
                println!("  {}", item.title);
                println!("  {}", item.summary);
                if let Some(repo_root) = &item.repo_root {
                    println!("  repo: {}", repo_root.display());
                }
                if let Some(ecosystem) = &item.ecosystem {
                    println!("  ecosystem: {ecosystem}");
                }
            }
            if !all && total > items.len() as i64 {
                eprintln!(
                    "showing first {} of {}; use --limit N or --all",
                    items.len(),
                    total
                );
            }
        }
        Commands::HarvestCandidates {
            limit,
            scan_limit,
            include_published,
        } => {
            let unpublished_only = !include_published;
            let candidates = app
                .store
                .list_latest_ready_codex_proposals(scan_limit, false)?;
            let mut printed = 0usize;
            let mut skipped_published = 0usize;
            let mut skipped_missing_bundle = 0usize;
            let mut skipped_missing_patch_output = 0usize;
            let mut skipped_without_git_add_paths = 0usize;
            for (proposal, opportunity, remote_issue_id) in candidates.iter() {
                if unpublished_only && remote_issue_id.is_some() {
                    skipped_published += 1;
                    continue;
                }
                if !proposal.bundle_path.exists() {
                    skipped_missing_bundle += 1;
                    continue;
                }
                let Some(metadata) = read_harvest_candidate_metadata(&proposal.bundle_path)? else {
                    skipped_missing_patch_output += 1;
                    continue;
                };
                if metadata.git_add_paths.is_empty() {
                    skipped_without_git_add_paths += 1;
                    continue;
                }
                printed += 1;
                println!(
                    "#{} opp=#{} [{}] {}",
                    proposal.id, opportunity.id, opportunity.kind, opportunity.title
                );
                println!(
                    "  subject: {}",
                    metadata.subject.unwrap_or_else(|| "(none)".to_string())
                );
                println!(
                    "  confidence: {}",
                    metadata
                        .evidence_confidence
                        .unwrap_or_else(|| "(unknown)".to_string())
                );
                println!("  git_add_paths: {}", metadata.git_add_paths.join(", "));
                println!("  bundle: {}", proposal.bundle_path.display());
                if let Some(remote_issue_id) = remote_issue_id {
                    println!(
                        "  public_issue: {}/issues/{}",
                        app.config.network.server_url, remote_issue_id
                    );
                }
                if let Some(repo_root) = &opportunity.repo_root {
                    println!("  repo: {}", repo_root.display());
                }
                if let Some(ecosystem) = &opportunity.ecosystem {
                    println!("  ecosystem: {ecosystem}");
                }
                if printed >= limit {
                    break;
                }
            }
            if printed == 0 {
                let qualifier = if unpublished_only { "unpublished " } else { "" };
                println!(
                    "no {qualifier}ready Codex proposals with real Git Add Paths in latest {scan_limit}"
                );
            } else if printed >= limit {
                eprintln!("showing first {printed}; increase --limit for more");
            }
            eprintln!(
                "harvest scan summary: scanned_latest_ready={} skipped_published={} skipped_missing_bundle={} skipped_missing_patch_output={} skipped_without_git_add_paths={}",
                candidates.len(),
                skipped_published,
                skipped_missing_bundle,
                skipped_missing_patch_output,
                skipped_without_git_add_paths
            );
            if unpublished_only && skipped_published > 0 {
                eprintln!(
                    "hint: rerun with --include-published to audit already-published local bundles"
                );
            }
        }
        Commands::Top { kind } => {
            let kind = match kind {
                TopKind::Package => "package",
                TopKind::Repo => "repo",
                TopKind::Binary => "binary",
            };
            for entry in app.store.list_top(kind)? {
                println!("{:<5} {}", entry.count, entry.group);
            }
        }
        Commands::Inspect { id } => {
            let item = app.store.get_opportunity(id)?;
            println!("opportunity #{}", item.id);
            println!("title: {}", item.title);
            println!("kind: {}", item.kind);
            println!("score: {}", item.score);
            println!("state: {}", item.state);
            println!("summary: {}", item.summary);
            if let Some(repo_root) = item.repo_root {
                println!("repo_root: {}", repo_root.display());
            }
            if let Some(ecosystem) = item.ecosystem {
                println!("ecosystem: {ecosystem}");
            }
            println!(
                "evidence:\n{}",
                serde_json::to_string_pretty(&item.evidence)?
            );
            let validations = app.store.list_validations(id)?;
            if !validations.is_empty() {
                println!("validations:");
                for validation in validations {
                    println!("  [{}] {}", validation.status, validation.command);
                }
            }
        }
        Commands::Validate { id } => {
            for (command, status) in app.validate(id)? {
                println!("[{status}] {command}");
            }
        }
        Commands::ProposeFix { id, engine, force } => {
            let engine = match engine {
                EngineKind::Codex => "codex",
                EngineKind::Deterministic => "deterministic",
            };
            let proposal = app.propose_fix(id, engine, force)?;
            println!("proposal #{}", proposal.id);
            println!("state: {}", proposal.state);
            println!("bundle: {}", proposal.bundle_path.display());
            if let Some(path) = proposal.output_path {
                println!("output: {}", path.display());
            }
        }
        Commands::PrepareSubmit { id } => {
            let path = app.prepare_submit(id)?;
            println!("{}", path.display());
        }
        Commands::OptIn {
            mode,
            richer_evidence,
        } => {
            let mode = match mode {
                OptInMode::LocalOnly => ParticipationMode::LocalOnly,
                OptInMode::Submitter => ParticipationMode::Submitter,
                OptInMode::SubmitterWorker => ParticipationMode::SubmitterWorker,
            };
            let snapshot = app.opt_in(mode, richer_evidence).map_err(|e| {
                if is_permission_or_readonly_error(&e) {
                    e.context("(are you superuser? try: sudo fixer opt-in)")
                } else {
                    e
                }
            })?;
            println!("{}", snapshot.policy_text);
            println!();
            println!("install_id: {}", snapshot.identity.install_id);
            println!("server_url: {}", snapshot.server_url);
            println!("mode: {:?}", snapshot.state.mode);
            println!(
                "richer_evidence_allowed: {}",
                snapshot.state.richer_evidence_allowed
            );
        }
        Commands::OptOut => {
            let snapshot = app.opt_out()?;
            println!("install_id: {}", snapshot.identity.install_id);
            println!("mode: {:?}", snapshot.state.mode);
            println!(
                "opt_out_at: {}",
                snapshot.state.opt_out_at.unwrap_or_default()
            );
        }
        Commands::Sync => {
            let outcome = app.sync()?;
            println!("server_time: {}", outcome.hello.server_time);
            println!(
                "server_protocol_version: {}",
                outcome.hello.server_protocol_version
            );
            println!("items_uploaded: {}", outcome.items_uploaded);
            println!("submission_id: {}", outcome.receipt.submission_id);
            println!("duplicate: {}", outcome.receipt.duplicate);
            println!("quarantined: {}", outcome.receipt.quarantined);
            println!("promoted_clusters: {}", outcome.receipt.promoted_clusters);
            println!("message: {}", outcome.receipt.message);
            if let Some(message) = fixer::network::server_upgrade_message(&outcome.hello) {
                println!("upgrade: {message}");
            }
            if !outcome.redactions.is_empty() {
                println!("redactions: {}", outcome.redactions.join(", "));
            }
        }
        Commands::Gc {
            dry_run,
            skip_sync,
            include_sources,
            perf_only,
            retention_days,
        } => {
            let outcome = app.gc(GcOptions {
                dry_run,
                skip_sync,
                include_sources,
                perf_only,
                retention_days,
                ..GcOptions::default()
            })?;
            if outcome.sync_attempted {
                println!("sync: completed");
            } else if let Some(reason) = outcome.sync_skipped_reason {
                println!("sync: skipped ({reason})");
            }
            if let Some(warning) = outcome.sync_warning {
                println!("sync_warning: {warning}");
            }
            println!("candidates: {}", outcome.entries.len());
            if dry_run {
                let bytes = outcome.entries.iter().map(|entry| entry.bytes).sum();
                println!("would_reclaim: {}", format_bytes(bytes));
            } else {
                println!("reclaimed: {}", format_bytes(outcome.bytes_reclaimed));
            }
            for entry in outcome.entries {
                let action = if dry_run {
                    "would_remove"
                } else if entry.removed {
                    "removed"
                } else {
                    "kept"
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    action,
                    gc_entry_kind_label(entry.kind),
                    format_bytes(entry.bytes),
                    entry.reason,
                    entry.path.display()
                );
            }
        }
        Commands::Worker { command } => match command {
            WorkerCommands::Run => {
                let outcome = app.worker_once()?;
                println!("server_time: {}", outcome.hello.server_time);
                println!(
                    "server_protocol_version: {}",
                    outcome.hello.server_protocol_version
                );
                println!("message: {}", outcome.offer.message);
                if let Some(message) = fixer::network::server_upgrade_message(&outcome.hello) {
                    println!("upgrade: {message}");
                }
                if let Some(lease) = outcome.offer.lease {
                    println!("lease_id: {}", lease.lease_id);
                    println!("issue_id: {}", lease.issue.id);
                    println!("issue_title: {}", lease.issue.title);
                }
                if let Some(result) = outcome.result {
                    println!("result: {}", result.attempt.summary);
                    if let Some(path) = result.attempt.output_path {
                        println!("output_path: {path}");
                    }
                    if let Some(path) = result.attempt.bundle_path {
                        println!("bundle_path: {path}");
                    }
                }
            }
        },
        Commands::Auth { command } => match command {
            AuthCommands::Lease { command } => match command {
                LeaseCommands::Bootstrap {
                    user,
                    enable_linger,
                } => {
                    let status = app.auth_lease_bootstrap(
                        &user,
                        enable_linger || app.config.patch.lease_bootstrap_enable_linger,
                    )?;
                    print_lease_status(&status);
                }
                LeaseCommands::Grant {
                    user,
                    ttl,
                    budget,
                    allow_kernel,
                } => {
                    let ttl_seconds = ttl
                        .as_deref()
                        .map(parse_duration_seconds)
                        .transpose()?
                        .unwrap_or(app.config.patch.lease_default_ttl_seconds);
                    let budget = budget
                        .map(LeaseBudgetPreset::from)
                        .unwrap_or_else(|| app.config.patch.lease_budget_preset.clone());
                    let lease = app.auth_lease_grant(&user, ttl_seconds, budget, allow_kernel)?;
                    println!("user: {}", lease.user);
                    println!("uid: {}", lease.uid);
                    println!("granted_at: {}", lease.granted_at);
                    println!("expires_at: {}", lease.expires_at);
                    println!("budget: {}", lease.budget_preset.as_str());
                    println!("allow_kernel: {}", lease.allow_kernel);
                    println!(
                        "limits: active={} daily={} timeout={}s",
                        lease.budget.max_active_jobs,
                        lease.budget.max_jobs_per_day,
                        lease.budget.job_timeout_seconds
                    );
                }
                LeaseCommands::Status => {
                    let status = app.auth_lease_status()?;
                    print_lease_status(&status);
                }
                LeaseCommands::Revoke => match app.auth_lease_revoke()? {
                    Some(lease) => {
                        println!("user: {}", lease.user);
                        println!("revoked_at: {}", lease.revoked_at.unwrap_or_default());
                        if let Some(reason) = lease.paused_reason {
                            println!("reason: {reason}");
                        }
                    }
                    None => println!("no active Codex auth lease"),
                },
            },
            AuthCommands::ExecJob { .. } => unreachable!("handled before app startup"),
        },
        Commands::Participation => {
            let snapshot = app.participation()?;
            println!("install_id: {}", snapshot.identity.install_id);
            println!("server_url: {}", snapshot.server_url);
            println!("mode: {:?}", snapshot.state.mode);
            println!(
                "consented_at: {}",
                snapshot.state.consented_at.as_deref().unwrap_or("never")
            );
            println!(
                "policy_version: {}",
                snapshot
                    .state
                    .consent_policy_version
                    .as_deref()
                    .unwrap_or("none")
            );
            println!(
                "richer_evidence_allowed: {}",
                snapshot.state.richer_evidence_allowed
            );
        }
    }

    Ok(())
}

fn permission_denied_cli_error(
    error: anyhow::Error,
    config_path: Option<&std::path::Path>,
    args: Vec<String>,
) -> anyhow::Error {
    let database_path = FixerConfig::load(config_path)
        .ok()
        .map(|config| config.service.database_path)
        .unwrap_or_else(|| PathBuf::from("/var/lib/fixer/fixer.sqlite3"));
    let command = sudo_command_hint(&args);
    let use_color = io::stderr().is_terminal();
    let message = format!(
        "{}\n\n{}\n{}\n\n{} {}\n\n{}",
        colorize("Fixer cannot open its service database.", "1;31", use_color),
        format!("Database: `{}`", database_path.display()),
        "That path belongs to the root-owned Fixer daemon state, so an unprivileged CLI cannot update proposals or worker metadata there.",
        colorize("Try:", "1;36", use_color),
        colorize(&command, "1;36", use_color),
        "For local-only work, use a config whose database_path and state_dir are writable by your user."
    );
    error.context(message)
}

fn sudo_command_hint(args: &[String]) -> String {
    let mut command = Vec::with_capacity(args.len() + 1);
    command.push("sudo".to_string());
    if let Some(program) = args.first() {
        let program_name = std::path::Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("fixer");
        command.push(program_name.to_string());
    } else {
        command.push("fixer".to_string());
    }
    command.extend(args.iter().skip(1).cloned());
    command
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '='))
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

struct HarvestCandidateMetadata {
    subject: Option<String>,
    evidence_confidence: Option<String>,
    git_add_paths: Vec<String>,
}

fn read_harvest_candidate_metadata(
    bundle_path: &std::path::Path,
) -> Result<Option<HarvestCandidateMetadata>> {
    let patch_output = bundle_path.join("patch-output.txt");
    if !patch_output.exists() {
        return Ok(None);
    }
    let response = fs::read_to_string(&patch_output)
        .with_context(|| format!("failed to read {}", patch_output.display()))?;
    Ok(Some(HarvestCandidateMetadata {
        subject: extract_labeled_line(&response, "Subject:"),
        evidence_confidence: extract_markdown_section_raw(&response, "Evidence Confidence")
            .and_then(|section| {
                section
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .map(|line| line.trim_matches('`').to_string())
            }),
        git_add_paths: extract_markdown_section_raw(&response, "Git Add Paths")
            .map(|section| parse_git_add_path_notes(&section))
            .unwrap_or_default(),
    }))
}

fn extract_labeled_line(text: &str, label: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(label))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn extract_markdown_section_raw(text: &str, heading: &str) -> Option<String> {
    let target = heading.trim();
    let mut in_section = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(current) = markdown_heading_text(line) {
            if in_section {
                break;
            }
            in_section = current == target;
            continue;
        }
        if in_section {
            lines.push(line);
        }
    }
    in_section.then(|| lines.join("\n").trim().to_string())
}

fn markdown_heading_text(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('#')?;
    if !rest.starts_with('#') && !rest.starts_with(' ') {
        return None;
    }
    Some(rest.trim_start_matches('#').trim())
}

fn parse_git_add_path_notes(section: &str) -> Vec<String> {
    section
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let value = line
                .strip_prefix("- ")
                .or_else(|| line.strip_prefix("* "))
                .unwrap_or(line)
                .trim()
                .trim_matches('`')
                .trim();
            (!value.is_empty() && !value.eq_ignore_ascii_case("none")).then(|| value.to_string())
        })
        .collect()
}

fn colorize(text: &str, code: &str, use_color: bool) -> String {
    if use_color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn print_lease_status(status: &fixer::models::CodexAuthLeaseStatus) {
    println!("ready: {}", status.ready);
    if let Some(lease) = &status.lease {
        println!("user: {}", lease.user);
        println!("uid: {}", lease.uid);
        println!("granted_at: {}", lease.granted_at);
        println!("expires_at: {}", lease.expires_at);
        println!("budget: {}", lease.budget_preset.as_str());
        println!("allow_kernel: {}", lease.allow_kernel);
        println!("active_jobs: {}", lease.active_jobs);
        println!(
            "jobs_today: {}/{}",
            lease.jobs_started_today, lease.budget.max_jobs_per_day
        );
        println!("jobs_day: {}", lease.jobs_started_day);
        println!("timeout_seconds: {}", lease.budget.job_timeout_seconds);
        if let Some(reason) = lease.paused_reason.as_deref() {
            println!("paused_reason: {reason}");
        }
        if let Some(revoked_at) = lease.revoked_at.as_deref() {
            println!("revoked_at: {revoked_at}");
        }
        if !lease.recent_failures.is_empty() {
            println!("recent_failures: {}", lease.recent_failures.len());
            for failure in &lease.recent_failures {
                println!(
                    "  [{}] {}: {}",
                    failure.occurred_at, failure.kind, failure.message
                );
            }
        }
    }
    for note in &status.notes {
        println!("note: {note}");
    }
}

fn gc_entry_kind_label(kind: GcEntryKind) -> &'static str {
    match kind {
        GcEntryKind::ProposalBundle => "proposal",
        GcEntryKind::Investigation => "investigation",
        GcEntryKind::PerfSample => "perf",
        GcEntryKind::SourceCheckout => "source",
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn parse_duration_seconds(raw: &str) -> Result<u64> {
    let value = raw.trim();
    if value.is_empty() {
        anyhow::bail!("duration must not be empty");
    }
    let split = value
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(value.len());
    let (amount, suffix) = value.split_at(split);
    let amount: u64 = amount
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration `{raw}`"))?;
    let multiplier = match suffix {
        "" | "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        other => anyhow::bail!("unsupported duration suffix `{other}`"),
    };
    Ok(amount.saturating_mul(multiplier))
}

fn complaint_text_from_args_or_input(description: Vec<String>) -> Result<String> {
    if !description.is_empty() {
        return Ok(description.join(" "));
    }

    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        match read_complaint_from_editor() {
            Ok(text) if !text.trim().is_empty() => return Ok(text),
            Ok(_) => {}
            Err(error) => eprintln!("editor input unavailable, falling back to stdin: {error}"),
        }
    }

    read_complaint_from_stdin()
}

fn read_complaint_from_editor() -> Result<String> {
    let editor = env::var("VISUAL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            env::var("EDITOR")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .ok_or_else(|| anyhow!("no editor configured"))?;
    let path = complaint_draft_path();
    let template = concat!(
        "# Describe what went wrong. You can paste commands, logs, and stderr here.\n",
        "# Lines starting with # are ignored.\n\n"
    );
    fs::write(&path, template)
        .with_context(|| format!("failed to write complaint draft {}", path.display()))?;
    let status = Command::new(&editor)
        .arg(&path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to launch editor `{editor}`"))?;
    if !status.success() {
        let _ = fs::remove_file(&path);
        return Err(anyhow!("editor `{editor}` exited with status {status}"));
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read complaint draft {}", path.display()))?;
    let _ = fs::remove_file(&path);
    Ok(normalize_complaint_text(&raw))
}

fn read_complaint_from_stdin() -> Result<String> {
    if io::stdin().is_terminal() {
        eprintln!("Enter your complaint text, then press Ctrl-D when you are done.");
    }
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .context("failed to read complaint text from stdin")?;
    Ok(normalize_complaint_text(&raw))
}

fn normalize_complaint_text(raw: &str) -> String {
    raw.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn complaint_draft_path() -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    env::temp_dir().join(format!("fixer-complaint-{unique}.md"))
}

fn print_findings(items: Vec<FindingRecord>) {
    for item in items {
        println!("#{} [{}] {}", item.id, item.severity, item.title);
        println!("  {}", item.summary);
        if let Some(path) = item.artifact_path {
            println!("  path: {}", path.display());
        }
        if let Some(package_name) = item.package_name {
            println!("  package: {package_name}");
        }
        if let Some(repo_root) = item.repo_root {
            println!("  repo: {}", repo_root.display());
        }
        println!("  seen: {} -> {}", item.first_seen, item.last_seen);
    }
}

#[cfg(test)]
mod tests {
    use super::{colorize, normalize_complaint_text, shell_quote, sudo_command_hint};

    #[test]
    fn complaint_normalization_drops_comment_lines() {
        let raw = "# help\nsymptom line\nmore detail\n# ignored\n";
        assert_eq!(normalize_complaint_text(raw), "symptom line\nmore detail");
    }

    #[test]
    fn complaint_normalization_trims_outer_whitespace() {
        let raw = "\n  first line  \nsecond line\t\n\n";
        assert_eq!(normalize_complaint_text(raw), "first line\nsecond line");
    }

    #[test]
    fn sudo_hint_preserves_cli_arguments() {
        let args = vec![
            "/usr/bin/fixer".to_string(),
            "--config".to_string(),
            "/etc/fixer/fixer.toml".to_string(),
            "propose-fix".to_string(),
            "88863".to_string(),
            "--engine".to_string(),
            "codex".to_string(),
            "--force".to_string(),
        ];

        assert_eq!(
            sudo_command_hint(&args),
            "sudo fixer --config /etc/fixer/fixer.toml propose-fix 88863 --engine codex --force"
        );
    }

    #[test]
    fn shell_quote_handles_spaces_and_quotes() {
        assert_eq!(shell_quote("plain/path"), "plain/path");
        assert_eq!(shell_quote("two words"), "'two words'");
        assert_eq!(shell_quote("don't"), "'don'\"'\"'t'");
    }

    #[test]
    fn colorize_is_optional() {
        assert_eq!(colorize("Fixer", "1;31", false), "Fixer");
        assert_eq!(colorize("Fixer", "1;31", true), "\x1b[1;31mFixer\x1b[0m");
    }
}
