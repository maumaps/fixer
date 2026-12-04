use crate::config::FixerConfig;
use crate::models::{
    CodexJobSpec, CodexJobStatus, ComplaintCollectionReport, InstalledPackageMetadata,
    OpportunityRecord, PatchAttempt, PatchDriver, PreparedWorkspace, ProposalRecord,
    SharedOpportunity,
};
use crate::native_provenance::enrich_runaway_native_executable_provenance;
use crate::storage::Store;
use crate::util::{
    command_exists, command_output_with_timeout, command_run_in_dir_with_timeout,
    command_run_os_in_dir_with_timeout, command_run_os_with_timeout, command_run_with_timeout,
    command_status_in_dir_with_timeout, command_status_os_in_dir_with_timeout,
    command_status_os_with_timeout, now_rfc3339, read_text,
};
use crate::workspace::resolve_installed_package_metadata;
use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration as StdDuration;

const PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS: u64 = 10;
const PROPOSAL_COPY_TIMEOUT_SECONDS: u64 = 120;
const PROPOSAL_DIFF_TIMEOUT_SECONDS: u64 = 60;

fn create_bundle_dir(config: &FixerConfig, opportunity_id: i64) -> Result<PathBuf> {
    let fallback_root = std::env::temp_dir().join("fixer-proposals");
    let proposals_root = match fs::create_dir_all(config.service.state_dir.join("proposals")) {
        Ok(()) => config.service.state_dir.join("proposals"),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            fs::create_dir_all(&fallback_root).with_context(|| {
                format!(
                    "failed to create fallback proposal directory {}",
                    fallback_root.display()
                )
            })?;
            fallback_root.clone()
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to create proposal directory {}",
                    config.service.state_dir.join("proposals").display()
                )
            });
        }
    };
    if let Err(error) = prune_proposal_bundles(
        &proposals_root,
        config.service.proposal_bundle_retention_days,
        config.service.proposal_bundle_keep_per_opportunity,
    ) {
        if error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == ErrorKind::PermissionDenied)
        }) && proposals_root != fallback_root
        {
            fs::create_dir_all(&fallback_root).with_context(|| {
                format!(
                    "failed to create fallback proposal directory {}",
                    fallback_root.display()
                )
            })?;
            prune_proposal_bundles(
                &fallback_root,
                config.service.proposal_bundle_retention_days,
                config.service.proposal_bundle_keep_per_opportunity,
            )?;
            let bundle_dir = fallback_root.join(format!(
                "{}-{}",
                opportunity_id,
                now_rfc3339().replace(':', "-")
            ));
            fs::create_dir_all(&bundle_dir)?;
            return Ok(bundle_dir);
        }
        return Err(error);
    }
    let bundle_dir = proposals_root.join(format!(
        "{}-{}",
        opportunity_id,
        now_rfc3339().replace(':', "-")
    ));
    fs::create_dir_all(&bundle_dir)?;
    Ok(bundle_dir)
}

pub fn create_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
    engine: &str,
) -> Result<ProposalRecord> {
    create_proposal_with_prior_patch(store, config, opportunity, workspace, None, engine)
}

pub fn create_proposal_with_prior_patch(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
    prior_best_patch: Option<&PatchAttempt>,
    engine: &str,
) -> Result<ProposalRecord> {
    if engine == "codex" {
        reconcile_running_codex_proposals_for_opportunity(store, config, opportunity.id)?;
        let job = prepare_codex_job_with_prior_patch(
            config,
            opportunity,
            workspace,
            prior_best_patch,
            "",
            false,
        )?;
        let proposal = store.create_proposal(
            opportunity.id,
            "codex",
            "running",
            &job.bundle_dir,
            Some(&job.output_path),
        )?;
        let _ = attach_prior_validation_failure(
            store,
            opportunity.id,
            &job.bundle_dir.join("evidence.json"),
            &job.prompt_path,
        );
        let status = execute_codex_job(config, &job)
            .or_else(|error| record_failed_codex_job(&job, "runtime", Some(error.to_string())))?;
        let stored_state = stored_proposal_state(&status, &job.bundle_dir);
        record_codex_provider_outcome(store, config, &stored_state)?;
        let stored_state = crate::validation::validate_ready_proposal(
            store,
            config,
            opportunity.id,
            Some(proposal.id),
            &job.bundle_dir,
            &stored_state,
        )?;
        return store.update_proposal_state(
            proposal.id,
            &stored_state,
            status.output_path.as_deref().or(Some(&job.output_path)),
        );
    }

    let bundle_dir = create_bundle_dir(config, opportunity.id)?;

    let evidence_path = bundle_dir.join("evidence.json");
    let prompt_path = bundle_dir.join("prompt.md");
    let prior_patch_context = materialize_prior_patch_context(&bundle_dir, prior_best_patch)?;

    let mut evidence = json!({
        "opportunity": opportunity,
        "workspace": workspace,
    });
    if let Some(context) = prior_patch_context_json(&prior_patch_context) {
        evidence["prior_best_patch"] = context;
    }
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;

    let prompt = build_prompt(
        opportunity,
        &fs::canonicalize(&evidence_path).unwrap_or_else(|_| evidence_path.clone()),
        workspace,
        prior_patch_context.as_ref(),
        config,
    );
    fs::write(&prompt_path, prompt.as_bytes())?;

    match engine {
        "deterministic" => {
            let summary_path = bundle_dir.join("proposal.md");
            fs::write(
                &summary_path,
                format!(
                    "# Deterministic proposal\n\nInspect opportunity {} and apply a bounded fix based on {}\n",
                    opportunity.id,
                    evidence_path.display()
                ),
            )?;
            store.create_proposal(
                opportunity.id,
                engine,
                "ready",
                &bundle_dir,
                Some(&summary_path),
            )
        }
        "codex" => unreachable!("codex proposals are handled before deterministic bundle setup"),
        other => Err(anyhow!("unknown proposal engine `{other}`")),
    }
}

/// Proposal states beyond `ready`/`failed`:
///
/// * `deferred`: the engine never produced anything because the provider was
///   rate limited or unavailable (HTTP 429, usage limit, 503). Nothing about the
///   opportunity was learned, so this is "retry later", not a failed attempt.
/// * `diagnosis`: the engine finished but left no source diff. `ready` means
///   "has a diff"; a no-patch outcome is a diagnosis, not a patch.
pub const PROPOSAL_STATE_DEFERRED: &str = "deferred";
pub const PROPOSAL_STATE_DIAGNOSIS: &str = "diagnosis";

/// True when the engine log shows the provider refusing or dropping requests
/// (rate limit, exhausted usage, 503), judged from Codex's own error events and
/// not from the whole transcript: the transcript can quote evidence files that
/// merely contain words such as "quota" or "429".
pub fn transient_provider_failure(log: &str) -> bool {
    log.lines().any(|line| {
        let line = line.trim_start();
        let is_error_event =
            line.starts_with("{\"type\":\"error\"") || line.starts_with("{\"type\":\"turn.failed\"");
        if !is_error_event {
            return false;
        }
        let lower = line.to_ascii_lowercase();
        lower.contains("429")
            || lower.contains("too many requests")
            || lower.contains("usage limit")
            || lower.contains("rate limit")
            || lower.contains("rate_limit")
            || lower.contains("503 service unavailable")
            || lower.contains("burn window closed")
    })
}

fn failed_stage_state(stage_log: &str) -> &'static str {
    if transient_provider_failure(stage_log) {
        PROPOSAL_STATE_DEFERRED
    } else {
        "failed"
    }
}

/// The `proposals.state` to store for a finished Codex job. The job's own
/// `status.json` keeps saying `ready` for a completed run; only the stored row
/// is refined, so recovery of unpublished worker bundles is unaffected.
pub fn stored_proposal_state(status: &CodexJobStatus, bundle_dir: &Path) -> String {
    if status.state == "ready" && !codex_bundle_has_source_diff(bundle_dir) {
        return PROPOSAL_STATE_DIAGNOSIS.to_string();
    }
    status.state.clone()
}

/// What validation needs from a finished proposal bundle: the full (not
/// truncated) source diff, the proposal's workspace snapshot, and the pristine
/// source it was taken from. `None` when the proposal has no source diff.
#[derive(Debug, Clone)]
pub struct ProposalDiffInput {
    pub diff: String,
    pub workspace_root: PathBuf,
    pub source_workspace_root: Option<PathBuf>,
}

/// Accepts a path read from `evidence.json` (which the lease user can rewrite)
/// only if root may safely touch it: absolute, no `..`, canonical form equal to
/// its spelling (so no symlink component anywhere), and inside one of the
/// directories the daemon itself owns. Returns the canonical path.
pub fn trusted_evidence_path(path: &Path, allowed_roots: &[PathBuf]) -> Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(anyhow!(
            "evidence path {} is not an absolute path without `..`",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("evidence path {} cannot be resolved", path.display()))?;
    for root in allowed_roots {
        let Ok(root_canonical) = fs::canonicalize(root) else {
            continue;
        };
        let Ok(relative) = canonical.strip_prefix(&root_canonical) else {
            continue;
        };
        // A symlink anywhere below the root makes the spelling differ from the
        // canonical form. The root itself may be reached through its own
        // spelling or its canonical one (e.g. /var/lib behind a link).
        if path == root_canonical.join(relative) || path == root.join(relative) {
            return Ok(canonical);
        }
        return Err(anyhow!(
            "evidence path {} goes through a symlink",
            path.display()
        ));
    }
    Err(anyhow!(
        "evidence path {} is outside the directories Fixer owns",
        path.display()
    ))
}

/// `bundle_dir` and `source_roots` come from daemon-owned state (the proposal
/// row, the state dir, the opportunity row); only the paths inside
/// `evidence.json` are untrusted and are checked against them. The proposal
/// workspace must be exactly `<bundle>/workspace`; the pristine source must be
/// under one of `source_roots`, else it is ignored.
pub fn proposal_diff_input(
    bundle_dir: &Path,
    source_roots: &[PathBuf],
) -> Result<Option<ProposalDiffInput>> {
    let evidence: Value = serde_json::from_slice(&fs::read(bundle_dir.join("evidence.json"))?)?;
    let workspace_root = evidence
        .get("workspace")
        .and_then(|value| value.get("repo_root"))
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let Some(workspace_root) = workspace_root.filter(|root| root.exists()) else {
        return Ok(None);
    };
    let bundle_workspace = fs::canonicalize(bundle_dir)
        .with_context(|| format!("bundle {} cannot be resolved", bundle_dir.display()))?
        .join("workspace");
    let workspace_root = trusted_evidence_path(&workspace_root, &[bundle_workspace.clone()])?;
    if workspace_root != bundle_workspace {
        return Err(anyhow!(
            "evidence workspace {} is not the bundle workspace",
            workspace_root.display()
        ));
    }
    let source_workspace_root = source_workspace_root_from_bundle(bundle_dir)
        .and_then(|path| trusted_evidence_path(&path, source_roots).ok());
    let git_add_paths = read_text(&bundle_dir.join("codex-output.txt"))
        .map(|raw| extract_git_add_paths_from_response(&raw))
        .unwrap_or_default();
    if git_add_paths_declare_none(&git_add_paths) {
        return Ok(None);
    }
    let diff = match render_public_session_git_diff(&workspace_root, &git_add_paths)? {
        Some(diff) => Some(diff),
        None => render_public_session_diff(
            source_workspace_root.as_deref(),
            Some(&workspace_root),
            &git_add_paths,
        )?,
    };
    Ok(diff
        .filter(|diff| !diff.trim().is_empty())
        .map(|diff| ProposalDiffInput {
            diff,
            workspace_root,
            source_workspace_root,
        }))
}

/// Gives the next attempt the reason the previous diff failed validation: in
/// `evidence.json` (`prior_validation_failure`) and as a paragraph in the prompt.
pub fn attach_prior_validation_failure(
    store: &Store,
    opportunity_id: i64,
    evidence_path: &Path,
    prompt_path: &Path,
) -> Result<()> {
    let Some((command, reason, excerpt)) = store.latest_failed_validation(opportunity_id)? else {
        return Ok(());
    };
    let mut evidence: Value = serde_json::from_slice(&fs::read(evidence_path)?)?;
    evidence["prior_validation_failure"] = json!({
        "command": command,
        "reason": reason,
        "log_excerpt": excerpt,
    });
    fs::write(evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    let mut prompt = read_text(prompt_path).unwrap_or_default();
    prompt.push_str(&format!(
        "\n\n## Previous attempt failed validation\n\nFixer applied the previous diff for this issue to the pristine source and ran `{command}` in a sandbox: {}. The failure excerpt is in `prior_validation_failure` of the evidence file. Do not repeat that change; fix the cause shown there.\n",
        reason.as_deref().unwrap_or("it failed")
    ));
    fs::write(prompt_path, prompt)?;
    Ok(())
}

pub fn codex_bundle_has_source_diff(bundle_dir: &Path) -> bool {
    load_published_codex_session(bundle_dir)
        .ok()
        .and_then(|session| {
            session
                .get("diff")
                .and_then(Value::as_str)
                .map(|diff| !diff.trim().is_empty())
        })
        .unwrap_or(false)
}

const CODEX_DEFERRED_UNTIL_KEY: &str = "codex_provider_deferred_until";
const CODEX_DEFERRAL_STREAK_KEY: &str = "codex_provider_deferral_streak";
const CODEX_DEFERRAL_BASE_SECONDS: i64 = 900;

/// Backoff after a deferred run: 15 min doubling per consecutive deferral,
/// capped at `rate_limit_cooldown_seconds`. Any run that reaches the model
/// output resets it.
pub fn record_codex_provider_outcome(
    store: &Store,
    config: &FixerConfig,
    stored_state: &str,
) -> Result<()> {
    if stored_state != PROPOSAL_STATE_DEFERRED {
        store.set_local_state(CODEX_DEFERRAL_STREAK_KEY, &0u32)?;
        store.clear_local_state(CODEX_DEFERRED_UNTIL_KEY)?;
        return Ok(());
    }
    let streak: u32 = store
        .get_local_state(CODEX_DEFERRAL_STREAK_KEY)?
        .unwrap_or(0);
    let cap = (config.patch.rate_limit_cooldown_seconds as i64).max(CODEX_DEFERRAL_BASE_SECONDS);
    let delay = (CODEX_DEFERRAL_BASE_SECONDS << streak.min(16)).min(cap);
    store.set_local_state(CODEX_DEFERRAL_STREAK_KEY, &(streak + 1))?;
    store.set_local_state(
        CODEX_DEFERRED_UNTIL_KEY,
        &(Utc::now() + ChronoDuration::seconds(delay)).to_rfc3339(),
    )?;
    Ok(())
}

/// When the provider backoff ends, if it is still running.
pub fn codex_provider_deferred_until(store: &Store) -> Result<Option<DateTime<Utc>>> {
    let raw: Option<String> = store.get_local_state(CODEX_DEFERRED_UNTIL_KEY)?;
    Ok(raw
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|value| value.with_timezone(&Utc))
        .filter(|until| *until > Utc::now()))
}

pub fn record_failed_codex_job(
    job: &CodexJobSpec,
    failure_stage: &str,
    error: Option<String>,
) -> Result<CodexJobStatus> {
    let finished_at = now_rfc3339();
    let error = error.unwrap_or_else(|| "Codex job did not complete.".to_string());
    if !job.output_path.exists() {
        fs::write(
            &job.output_path,
            format!("## Workflow Note\n\nFixer could not complete the Codex job: {error}\n")
                .as_bytes(),
        )?;
    }
    let status = CodexJobStatus {
        job_id: job.job_id.clone(),
        state: "failed".to_string(),
        started_at: finished_at.clone(),
        finished_at,
        output_path: job.output_path.exists().then(|| job.output_path.clone()),
        selected_model: None,
        models_used: Vec::new(),
        rate_limit_fallback_used: false,
        failure_stage: Some(failure_stage.to_string()),
        failure_kind: Some(classify_codex_failure(&error)),
        error: Some(error),
        exit_status: None,
        last_stderr_excerpt: None,
        review_failure_category: None,
    };
    fs::write(
        job.bundle_dir.join("status.json"),
        serde_json::to_vec_pretty(&status)?,
    )?;
    Ok(status)
}

pub fn reconcile_running_codex_proposals_for_opportunity(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
) -> Result<usize> {
    reconcile_running_codex_proposals_with(store, config, opportunity_id, None)
}

pub fn reconcile_running_codex_proposals_with(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
    runner: Option<&dyn crate::validation::StepRunner>,
) -> Result<usize> {
    let mut reconciled = 0;
    let now = Utc::now();
    let stale_after = interrupted_codex_stale_after(config);
    for proposal in store.list_running_codex_proposals_for_opportunity(opportunity_id)? {
        if let Ok(status) = load_codex_job_status(&proposal.bundle_path) {
            // The runner wrote `ready` before validation could run (or finish):
            // that is not a verdict, so the proposal goes through validation
            // instead of becoming eligible for reuse and sync as it is.
            let state = crate::validation::validate_ready_proposal_with(
                store,
                config,
                opportunity_id,
                Some(proposal.id),
                &proposal.bundle_path,
                &status.state,
                runner,
            )?;
            store.update_proposal_state(
                proposal.id,
                &state,
                status
                    .output_path
                    .as_deref()
                    .or(proposal.output_path.as_deref()),
            )?;
            reconciled += 1;
            continue;
        }

        let marker = proposal.bundle_path.join("runner.json");
        if codex_runner_marker_is_active(&marker) {
            continue;
        }

        let updated_at = DateTime::parse_from_rfc3339(&proposal.updated_at)
            .map(|value| value.with_timezone(&Utc))
            .unwrap_or(now);
        let has_dead_marker = marker.exists();
        let stale_without_marker = now.signed_duration_since(updated_at) >= stale_after;
        if has_dead_marker || stale_without_marker {
            let output_path = proposal
                .output_path
                .clone()
                .unwrap_or_else(|| proposal.bundle_path.join("codex-output.txt"));
            if !output_path.exists() {
                fs::write(
                    &output_path,
                    "## Workflow Note\n\nFixer marked this proposal failed because its Codex runner disappeared before writing a final status.\n",
                )?;
            }
            let status = CodexJobStatus {
                job_id: format!("proposal-{}", proposal.id),
                state: "failed".to_string(),
                started_at: proposal.created_at.clone(),
                finished_at: now_rfc3339(),
                output_path: Some(output_path.clone()),
                selected_model: None,
                models_used: Vec::new(),
                rate_limit_fallback_used: false,
                failure_stage: Some("runtime".to_string()),
                failure_kind: Some("interrupted".to_string()),
                error: Some("Codex runner disappeared before writing a final status.".to_string()),
                exit_status: None,
                last_stderr_excerpt: None,
                review_failure_category: None,
            };
            fs::write(
                proposal.bundle_path.join("status.json"),
                serde_json::to_vec_pretty(&status)?,
            )?;
            let _ = fs::remove_file(marker);
            store.update_proposal_state(proposal.id, "failed", Some(&output_path))?;
            reconciled += 1;
        }
    }
    // A daemon that stopped between "the runner finished" and "validation
    // recorded its verdict" left these rows behind: they need validation again.
    for proposal in store.list_pending_validation_proposals(opportunity_id)? {
        let state = crate::validation::validate_ready_proposal_with(
            store,
            config,
            opportunity_id,
            Some(proposal.id),
            &proposal.bundle_path,
            "ready",
            runner,
        )?;
        store.update_proposal_state(proposal.id, &state, proposal.output_path.as_deref())?;
        reconciled += 1;
    }
    Ok(reconciled)
}

pub fn prepare_codex_job(
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
    run_as_user: &str,
    allow_kernel: bool,
) -> Result<CodexJobSpec> {
    prepare_codex_job_with_prior_patch(
        config,
        opportunity,
        workspace,
        None,
        run_as_user,
        allow_kernel,
    )
}

pub fn prepare_codex_job_with_prior_patch(
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
    prior_best_patch: Option<&PatchAttempt>,
    run_as_user: &str,
    allow_kernel: bool,
) -> Result<CodexJobSpec> {
    let bundle_dir = create_bundle_dir(config, opportunity.id)?;
    let job_workspace = snapshot_workspace_for_job(workspace, &bundle_dir)?;
    let evidence_path = bundle_dir.join("evidence.json");
    let prompt_path = bundle_dir.join("prompt.md");
    let output_path = bundle_dir.join("codex-output.txt");
    let prior_patch_context = materialize_prior_patch_context(&bundle_dir, prior_best_patch)?;

    let mut evidence = json!({
        "opportunity": opportunity,
        "workspace": job_workspace,
        "source_workspace": workspace,
    });
    if let Some(context) = prior_patch_context_json(&prior_patch_context) {
        evidence["prior_best_patch"] = context;
    }
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;

    let prompt = build_prompt(
        opportunity,
        &fs::canonicalize(&evidence_path).unwrap_or_else(|_| evidence_path.clone()),
        &job_workspace,
        prior_patch_context.as_ref(),
        config,
    );
    fs::write(&prompt_path, prompt.as_bytes())?;

    let mut job = write_codex_job_spec(
        config,
        opportunity,
        &job_workspace,
        &bundle_dir,
        &prompt_path,
        &output_path,
    )?;
    job.run_as_user = run_as_user.to_string();
    job.allow_kernel = allow_kernel;
    fs::write(
        bundle_dir.join("job.json"),
        serde_json::to_vec_pretty(&job)?,
    )?;
    Ok(job)
}

pub fn load_codex_job(job_dir: &std::path::Path) -> Result<CodexJobSpec> {
    let job_path = job_dir.join("job.json");
    let raw =
        fs::read(&job_path).with_context(|| format!("failed to read {}", job_path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("failed to parse {}", job_path.display()))
}

fn prune_proposal_bundles(
    root: &Path,
    retention_days: u64,
    keep_per_opportunity: usize,
) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }

    let keep_per_opportunity = keep_per_opportunity.max(1);
    let cutoff = (retention_days > 0).then(|| {
        Utc::now() - ChronoDuration::seconds((retention_days.saturating_mul(24 * 60 * 60)) as i64)
    });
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

    for bundles in grouped.values_mut() {
        bundles.sort_by(|left, right| right.0.cmp(&left.0));
        for (index, (modified, path)) in bundles.iter().enumerate() {
            let stale = cutoff.is_some_and(|cutoff| *modified < cutoff);
            if index >= keep_per_opportunity || stale {
                fs::remove_dir_all(path).with_context(|| {
                    format!("failed to prune proposal bundle {}", path.display())
                })?;
            }
        }
    }

    Ok(())
}

pub fn load_codex_job_status(bundle_dir: &Path) -> Result<CodexJobStatus> {
    let path = bundle_dir.join("status.json");
    let raw = fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

fn interrupted_codex_stale_after(config: &FixerConfig) -> ChronoDuration {
    let timeout = config.patch.codex_timeout_seconds;
    let seconds = if timeout == 0 {
        30 * 60
    } else {
        timeout.saturating_mul(2).max(30 * 60)
    };
    ChronoDuration::seconds(seconds.min(i64::MAX as u64) as i64)
}

fn codex_runner_marker_is_active(marker: &Path) -> bool {
    let raw = match fs::read(marker) {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };
    let Some(pid) = value.get("pid").and_then(Value::as_u64) else {
        return false;
    };
    Path::new("/proc").join(pid.to_string()).exists()
}

struct CodexJobRunMarker {
    path: PathBuf,
}

impl CodexJobRunMarker {
    fn create(job: &CodexJobSpec) -> Result<Self> {
        let path = job.bundle_dir.join("runner.json");
        fs::write(
            &path,
            serde_json::to_vec_pretty(&json!({
                "pid": std::process::id(),
                "job_id": job.job_id,
                "started_at": now_rfc3339(),
            }))?,
        )?;
        Ok(Self { path })
    }
}

impl Drop for CodexJobRunMarker {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn load_published_codex_session(bundle_dir: &Path) -> Result<Value> {
    let evidence_path = bundle_dir.join("evidence.json");
    let prompt_path = {
        let published = bundle_dir.join("published-prompt.md");
        if published.exists() {
            published
        } else {
            bundle_dir.join("prompt.md")
        }
    };
    let output_path = bundle_dir.join("codex-output.txt");
    let evidence_raw = fs::read(&evidence_path)
        .with_context(|| format!("failed to read {}", evidence_path.display()))?;
    let evidence: Value = serde_json::from_slice(&evidence_raw)
        .with_context(|| format!("failed to parse {}", evidence_path.display()))?;
    let workspace_root = evidence
        .get("workspace")
        .and_then(|value| value.get("repo_root"))
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let source_workspace_root = evidence
        .get("source_workspace")
        .and_then(|value| value.get("repo_root"))
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let prompt = truncate_public_session_text(
        &sanitize_public_session_text(
            &read_text(&prompt_path)
                .with_context(|| format!("failed to read {}", prompt_path.display()))?,
            bundle_dir,
            workspace_root.as_deref(),
            source_workspace_root.as_deref(),
        ),
        16 * 1024,
    );
    let raw_response = output_path
        .exists()
        .then(|| {
            read_text(&output_path)
                .with_context(|| format!("failed to read {}", output_path.display()))
        })
        .transpose()?;
    let git_add_paths = raw_response
        .as_deref()
        .map(extract_git_add_paths_from_response)
        .unwrap_or_default();
    let response = raw_response.as_ref().map(|raw| {
        truncate_public_session_text(
            &sanitize_public_session_text(
                raw,
                bundle_dir,
                workspace_root.as_deref(),
                source_workspace_root.as_deref(),
            ),
            64 * 1024,
        )
    });
    let diff = render_public_session_diff(
        source_workspace_root.as_deref(),
        workspace_root.as_deref(),
        &git_add_paths,
    )?;
    let status = load_codex_job_status(bundle_dir).ok();
    Ok(json!({
        "prompt": prompt,
        "response": response,
        "diff": diff,
        "model": status.as_ref().and_then(|value| value.selected_model.clone()),
        "models_used": status
            .as_ref()
            .map(|value| value.models_used.clone())
            .unwrap_or_default(),
        "rate_limit_fallback_used": status
            .as_ref()
            .map(|value| value.rate_limit_fallback_used)
            .unwrap_or(false),
    }))
}

struct PriorPatchContext {
    summary: String,
    created_at: String,
    fixer_version: Option<String>,
    patch_path: Option<PathBuf>,
    session_path: Option<PathBuf>,
    needs_source_mapping: bool,
    needs_public_diff_cleanup: bool,
}

fn materialize_prior_patch_context(
    bundle_dir: &Path,
    prior_best_patch: Option<&PatchAttempt>,
) -> Result<Option<PriorPatchContext>> {
    let Some(prior_best_patch) = prior_best_patch else {
        return Ok(None);
    };
    let mut context = PriorPatchContext {
        summary: prior_best_patch.summary.clone(),
        created_at: prior_best_patch.created_at.clone(),
        fixer_version: prior_patch_fixer_version(prior_best_patch).map(ToString::to_string),
        patch_path: None,
        session_path: None,
        needs_source_mapping: prior_patch_needs_source_mapping(prior_best_patch),
        needs_public_diff_cleanup: prior_patch_needs_public_diff_cleanup(prior_best_patch),
    };
    if let Some(diff) = prior_best_patch_diff(prior_best_patch) {
        let patch_path = bundle_dir.join("prior-best.patch");
        fs::write(&patch_path, diff.as_bytes())?;
        context.patch_path = Some(patch_path);
    }
    if let Some(session) = prior_best_patch_session(prior_best_patch) {
        let session_path = bundle_dir.join("prior-best-session.md");
        let mut rendered = String::from("# Prior Fixer patch attempt\n\n");
        if let Some(version) = context.fixer_version.as_deref() {
            rendered.push_str(&format!("- Fixer version: `{version}`\n"));
        } else {
            rendered.push_str("- Fixer version: legacy or unknown\n");
        }
        rendered.push_str(&format!("- Created at: `{}`\n", context.created_at));
        rendered.push_str(&format!("- Summary: {}\n", context.summary));
        if let Some(prompt) = session.get("prompt").and_then(Value::as_str) {
            rendered.push_str("\n## Prompt\n\n");
            rendered.push_str(prompt);
            rendered.push('\n');
        }
        if let Some(response) = session.get("response").and_then(Value::as_str) {
            rendered.push_str("\n## Response\n\n");
            rendered.push_str(response);
            rendered.push('\n');
        }
        if let Some(diff) = session.get("diff").and_then(Value::as_str) {
            rendered.push_str("\n## Diff\n\n```diff\n");
            rendered.push_str(diff);
            if !diff.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str("```\n");
        }
        fs::write(&session_path, rendered.as_bytes())?;
        context.session_path = Some(session_path);
    }
    Ok(Some(context))
}

fn prior_patch_context_json(context: &Option<PriorPatchContext>) -> Option<Value> {
    let context = context.as_ref()?;
    Some(json!({
        "summary": context.summary,
        "created_at": context.created_at,
        "fixer_version": context.fixer_version,
        "patch_path": context.patch_path.as_ref().map(|path| path.display().to_string()),
        "session_path": context.session_path.as_ref().map(|path| path.display().to_string()),
        "needs_source_mapping": context.needs_source_mapping,
        "needs_public_diff_cleanup": context.needs_public_diff_cleanup,
    }))
}

fn prior_patch_fixer_version(attempt: &PatchAttempt) -> Option<&str> {
    attempt
        .details
        .get("worker_fixer_version")
        .and_then(Value::as_str)
        .or_else(|| attempt.details.get("fixer_version").and_then(Value::as_str))
}

fn prior_best_patch_session(attempt: &PatchAttempt) -> Option<&Value> {
    attempt.details.get("published_session")
}

fn prior_best_patch_diff(attempt: &PatchAttempt) -> Option<&str> {
    prior_best_patch_session(attempt)
        .and_then(|session| session.get("diff"))
        .and_then(Value::as_str)
        .filter(|diff| !diff.trim().is_empty())
}

fn prior_patch_needs_source_mapping(attempt: &PatchAttempt) -> bool {
    prior_best_patch_diff(attempt).is_some()
        && prior_best_patch_session(attempt)
            .and_then(|session| session.get("response"))
            .and_then(Value::as_str)
            .is_some_and(response_declares_no_git_add_paths)
}

fn prior_patch_needs_public_diff_cleanup(attempt: &PatchAttempt) -> bool {
    prior_best_patch_diff(attempt).is_some_and(|diff| {
        let paths = public_diff_changed_paths(diff);
        !paths.is_empty() && paths.iter().all(|path| is_generated_public_diff_path(path))
    })
}

fn response_declares_no_git_add_paths(response: &str) -> bool {
    git_add_paths_declare_none(&extract_git_add_paths_from_response(response))
}

fn git_add_paths_declare_none(paths: &[String]) -> bool {
    !paths.is_empty()
        && paths.iter().all(|line| {
            let entry = line.trim();
            entry
                .strip_prefix("- ")
                .or_else(|| entry.strip_prefix("* "))
                .unwrap_or(entry)
                .trim()
                .trim_matches('`')
                .eq_ignore_ascii_case("none")
        })
}

pub fn execute_codex_job(config: &FixerConfig, job: &CodexJobSpec) -> Result<CodexJobStatus> {
    let _run_marker = CodexJobRunMarker::create(job)?;
    let started_at = now_rfc3339();
    let base_patch_prompt = read_text(&job.prompt_path)
        .with_context(|| format!("failed to read {}", job.prompt_path.display()))?;
    let source_workspace_root = source_workspace_root_from_bundle(&job.bundle_dir);
    let evidence_path = job.bundle_dir.join("evidence.json");
    let mut codex_resume_state = CodexResumeState::new(job.bundle_dir.join("codex-session-id.txt"));
    let mut transcripts = Vec::new();
    let mut logs = Vec::new();
    let mut patch_prompt = base_patch_prompt.clone();
    let mut plan_output_path: Option<PathBuf> = None;
    let mut models_used = Vec::<String>::new();
    let mut rate_limit_fallback_used = false;
    let mut selected_model: Option<String> = None;

    if should_run_plan_before_patch(config, job.subsystem.as_deref()) {
        let plan_prompt = build_plan_prompt(
            job.subsystem.as_deref(),
            &evidence_path,
            &job.workspace,
            source_workspace_root.as_deref(),
        );
        let plan_prompt_path = job.bundle_dir.join("plan-prompt.md");
        let current_plan_output_path = job.bundle_dir.join("plan-output.txt");
        let plan_stage = run_codex_stage(
            config,
            &job.workspace.repo_root,
            &plan_prompt_path,
            &current_plan_output_path,
            "Plan Pass",
            &plan_prompt,
            job.subsystem.as_deref(),
            Some(&mut codex_resume_state),
        )?;
        logs.push(render_stage_log(&plan_stage));
        models_used.extend(plan_stage.models_used.clone());
        rate_limit_fallback_used |= plan_stage.rate_limit_fallback_used;
        selected_model = plan_stage.selected_model.clone().or(selected_model);
        transcripts.push(CodexStageTranscript {
            label: plan_stage.label.to_string(),
            prompt: plan_prompt,
            response: plan_stage.output.clone(),
        });
        if !plan_stage.success {
            let published_prompt = render_combined_prompt(&transcripts);
            let published_output = render_combined_output(&transcripts, Some(&plan_stage.error));
            fs::write(
                job.bundle_dir.join("published-prompt.md"),
                published_prompt.as_bytes(),
            )?;
            fs::write(&job.output_path, published_output.as_bytes())?;
            let finished_at = now_rfc3339();
            fs::write(
                job.bundle_dir.join("codex-run.log"),
                logs.join("\n\n").as_bytes(),
            )?;
            let status = CodexJobStatus {
                job_id: job.job_id.clone(),
                state: failed_stage_state(&plan_stage.log).to_string(),
                started_at,
                finished_at,
                output_path: job.output_path.exists().then(|| job.output_path.clone()),
                selected_model,
                models_used: ordered_unique_strings(&models_used),
                rate_limit_fallback_used,
                failure_stage: Some("plan".to_string()),
                failure_kind: Some(classify_codex_failure(&plan_stage.log)),
                error: Some(plan_stage.error),
                exit_status: plan_stage.exit_status,
                last_stderr_excerpt: plan_stage.stderr_excerpt,
                review_failure_category: None,
            };
            fs::write(
                job.bundle_dir.join("status.json"),
                serde_json::to_vec_pretty(&status)?,
            )?;
            return Ok(status);
        }
        patch_prompt = build_patch_prompt_with_plan(&base_patch_prompt, &current_plan_output_path);
        plan_output_path = Some(current_plan_output_path);
    }

    let mut patch_stage_output_path = job.bundle_dir.join("patch-output.txt");
    let initial_patch_stage = run_codex_stage(
        config,
        &job.workspace.repo_root,
        &job.prompt_path,
        &patch_stage_output_path,
        "Patch Pass",
        &patch_prompt,
        job.subsystem.as_deref(),
        Some(&mut codex_resume_state),
    )?;
    logs.push(render_stage_log(&initial_patch_stage));
    models_used.extend(initial_patch_stage.models_used.clone());
    rate_limit_fallback_used |= initial_patch_stage.rate_limit_fallback_used;
    selected_model = initial_patch_stage
        .selected_model
        .clone()
        .or(selected_model);
    let mut patch_stage = initial_patch_stage;
    let mut patch_stage_prompt = patch_prompt.clone();
    if !patch_stage.success && should_retry_after_compaction_failure(&patch_stage.log) {
        let retry_prompt = build_compact_patch_retry_prompt(&base_patch_prompt);
        let retry_output_path = job.bundle_dir.join("patch-retry-output.txt");
        let retry_stage = run_codex_stage(
            config,
            &job.workspace.repo_root,
            &job.bundle_dir.join("patch-retry-prompt.md"),
            &retry_output_path,
            "Patch Pass Retry 1",
            &retry_prompt,
            job.subsystem.as_deref(),
            Some(&mut codex_resume_state),
        )?;
        logs.push(render_stage_log(&retry_stage));
        models_used.extend(retry_stage.models_used.clone());
        rate_limit_fallback_used |= retry_stage.rate_limit_fallback_used;
        selected_model = retry_stage.selected_model.clone().or(selected_model);
        patch_stage = retry_stage;
        patch_stage_prompt = retry_prompt;
        patch_stage_output_path = retry_output_path;
    }
    transcripts.push(CodexStageTranscript {
        label: patch_stage.label.to_string(),
        prompt: patch_stage_prompt.clone(),
        response: patch_stage.output.clone(),
    });
    if !patch_stage.success {
        let published_prompt = render_combined_prompt(&transcripts);
        let published_output = render_combined_output(&transcripts, Some(&patch_stage.error));
        fs::write(
            job.bundle_dir.join("published-prompt.md"),
            published_prompt.as_bytes(),
        )?;
        fs::write(&job.output_path, published_output.as_bytes())?;
        let finished_at = now_rfc3339();
        fs::write(
            job.bundle_dir.join("codex-run.log"),
            logs.join("\n\n").as_bytes(),
        )?;
        let status = CodexJobStatus {
            job_id: job.job_id.clone(),
            state: failed_stage_state(&patch_stage.log).to_string(),
            started_at,
            finished_at,
            output_path: job.output_path.exists().then(|| job.output_path.clone()),
            selected_model,
            models_used: ordered_unique_strings(&models_used),
            rate_limit_fallback_used,
            failure_stage: Some("patch".to_string()),
            failure_kind: Some(classify_codex_failure(&patch_stage.log)),
            error: Some(patch_stage.error),
            exit_status: patch_stage.exit_status,
            last_stderr_excerpt: patch_stage.stderr_excerpt,
            review_failure_category: None,
        };
        fs::write(
            job.bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&status)?,
        )?;
        return Ok(status);
    }

    let mut workflow_failure: Option<(String, String)> = None;
    let mut workflow_failure_stage: Option<String> = None;
    let mut workflow_exit_status: Option<i32> = None;
    let mut workflow_stderr_excerpt: Option<String> = None;
    let mut workflow_review_failure_category: Option<String> = None;
    let patch_output_indicates_triage = stage_output_marks_successful_triage(&patch_stage.output);
    let review_fix_passes = effective_review_fix_passes(config, job.subsystem.as_deref());
    let mut current_author_output_path = patch_stage_output_path;
    if config.patch.review_after_patch && !patch_output_indicates_triage {
        let mut refinement_round = 0;
        loop {
            let review_label = format!("Review Pass {}", refinement_round + 1);
            let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
            let review_output_path = job
                .bundle_dir
                .join(format!("review-{}-output.txt", refinement_round + 1));
            let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
            if let Some(local_review_output) =
                build_local_metadata_review(&current_author_output, &current_changed_paths)
            {
                fs::write(&review_output_path, local_review_output.as_bytes())?;
                transcripts.push(CodexStageTranscript {
                    label: format!("{review_label} (local metadata check)"),
                    prompt: "Local metadata consistency check".to_string(),
                    response: local_review_output.clone(),
                });
                if refinement_round >= review_fix_passes {
                    workflow_failure = Some((
                        "review".to_string(),
                        format!(
                            "{} still found unresolved metadata issues after {} refinement pass(es).",
                            review_label, refinement_round
                        ),
                    ));
                    workflow_failure_stage = Some("review".to_string());
                    workflow_review_failure_category = Some("git-add-paths-mismatch".to_string());
                    break;
                }
                refinement_round += 1;
                let refine_label = format!("Refinement Pass {}", refinement_round);
                let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
                let refine_prompt = build_refinement_prompt(
                    &evidence_path,
                    &job.workspace,
                    source_workspace_root.as_deref(),
                    plan_output_path.as_deref(),
                    &current_author_output_path,
                    &review_output_path,
                    refinement_round,
                    &current_changed_paths,
                );
                let refine_prompt_path = job
                    .bundle_dir
                    .join(format!("refine-{}-prompt.md", refinement_round));
                let refine_output_path = job
                    .bundle_dir
                    .join(format!("refine-{}-output.txt", refinement_round));
                let refine_stage = run_codex_stage(
                    config,
                    &job.workspace.repo_root,
                    &refine_prompt_path,
                    &refine_output_path,
                    &refine_label,
                    &refine_prompt,
                    job.subsystem.as_deref(),
                    Some(&mut codex_resume_state),
                )?;
                logs.push(render_stage_log(&refine_stage));
                models_used.extend(refine_stage.models_used.clone());
                rate_limit_fallback_used |= refine_stage.rate_limit_fallback_used;
                selected_model = refine_stage.selected_model.clone().or(selected_model);
                transcripts.push(CodexStageTranscript {
                    label: refine_stage.label.to_string(),
                    prompt: refine_prompt,
                    response: refine_stage.output.clone(),
                });
                if !refine_stage.success {
                    if should_attempt_refinement_timeout_recovery(&refine_stage) {
                        let recovery_label =
                            format!("Refinement Timeout Recovery {}", refinement_round);
                        let current_changed_paths =
                            workspace_changed_paths(&job.workspace.repo_root);
                        let recovery_prompt = build_refinement_timeout_recovery_prompt(
                            &evidence_path,
                            &job.workspace,
                            source_workspace_root.as_deref(),
                            &current_author_output_path,
                            &review_output_path,
                            &refine_output_path,
                            &refine_stage.error,
                            refinement_round,
                            &current_changed_paths,
                        );
                        let recovery_prompt_path = job
                            .bundle_dir
                            .join(format!("refine-{}-recovery-prompt.md", refinement_round));
                        let recovery_output_path = job
                            .bundle_dir
                            .join(format!("refine-{}-recovery-output.txt", refinement_round));
                        let recovery_stage = run_codex_stage(
                            config,
                            &job.workspace.repo_root,
                            &recovery_prompt_path,
                            &recovery_output_path,
                            &recovery_label,
                            &recovery_prompt,
                            job.subsystem.as_deref(),
                            Some(&mut codex_resume_state),
                        )?;
                        logs.push(render_stage_log(&recovery_stage));
                        models_used.extend(recovery_stage.models_used.clone());
                        rate_limit_fallback_used |= recovery_stage.rate_limit_fallback_used;
                        selected_model = recovery_stage.selected_model.clone().or(selected_model);
                        transcripts.push(CodexStageTranscript {
                            label: recovery_stage.label.to_string(),
                            prompt: recovery_prompt,
                            response: recovery_stage.output.clone(),
                        });
                        if recovery_stage.success {
                            current_author_output_path = recovery_output_path;
                            continue;
                        }
                    }
                    workflow_failure = Some((
                        classify_codex_failure(&refine_stage.log),
                        refine_stage.error,
                    ));
                    workflow_failure_stage = Some("refinement".to_string());
                    workflow_exit_status = refine_stage.exit_status;
                    workflow_stderr_excerpt = refine_stage.stderr_excerpt.clone();
                    break;
                }
                current_author_output_path = refine_output_path;
                continue;
            }
            let review_prompt = build_review_prompt(
                &evidence_path,
                &job.workspace,
                source_workspace_root.as_deref(),
                &current_author_output_path,
                refinement_round,
                &current_changed_paths,
            );
            let review_prompt_path = job
                .bundle_dir
                .join(format!("review-{}-prompt.md", refinement_round + 1));
            let review_stage = run_codex_stage(
                config,
                &job.workspace.repo_root,
                &review_prompt_path,
                &review_output_path,
                &review_label,
                &review_prompt,
                job.subsystem.as_deref(),
                Some(&mut codex_resume_state),
            )?;
            logs.push(render_stage_log(&review_stage));
            models_used.extend(review_stage.models_used.clone());
            rate_limit_fallback_used |= review_stage.rate_limit_fallback_used;
            selected_model = review_stage.selected_model.clone().or(selected_model);
            transcripts.push(CodexStageTranscript {
                label: review_stage.label.to_string(),
                prompt: review_prompt,
                response: review_stage.output.clone(),
            });
            if !review_stage.success {
                workflow_failure = Some((
                    classify_codex_failure(&review_stage.log),
                    review_stage.error,
                ));
                workflow_failure_stage = Some("review".to_string());
                workflow_exit_status = review_stage.exit_status;
                workflow_stderr_excerpt = review_stage.stderr_excerpt.clone();
                break;
            }
            let verdict = parse_review_verdict(&review_stage.output);
            match verdict {
                Some(CodexReviewVerdict::Ok) => break,
                Some(CodexReviewVerdict::FixNeeded) => {
                    if refinement_round >= review_fix_passes {
                        workflow_failure = Some((
                            "review".to_string(),
                            format!(
                                "{} still found unresolved issues after {} refinement pass(es).",
                                review_label, refinement_round
                            ),
                        ));
                        workflow_failure_stage = Some("review".to_string());
                        workflow_exit_status = review_stage.exit_status;
                        workflow_stderr_excerpt = review_stage.stderr_excerpt.clone();
                        workflow_review_failure_category = review_failure_category(
                            Some(&CodexReviewVerdict::FixNeeded),
                            &review_stage.output,
                        );
                        break;
                    }
                    refinement_round += 1;
                    let refine_label = format!("Refinement Pass {}", refinement_round);
                    let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
                    let refine_prompt = build_refinement_prompt(
                        &evidence_path,
                        &job.workspace,
                        source_workspace_root.as_deref(),
                        plan_output_path.as_deref(),
                        &current_author_output_path,
                        &review_output_path,
                        refinement_round,
                        &current_changed_paths,
                    );
                    let refine_prompt_path = job
                        .bundle_dir
                        .join(format!("refine-{}-prompt.md", refinement_round));
                    let refine_output_path = job
                        .bundle_dir
                        .join(format!("refine-{}-output.txt", refinement_round));
                    let refine_stage = run_codex_stage(
                        config,
                        &job.workspace.repo_root,
                        &refine_prompt_path,
                        &refine_output_path,
                        &refine_label,
                        &refine_prompt,
                        job.subsystem.as_deref(),
                        Some(&mut codex_resume_state),
                    )?;
                    logs.push(render_stage_log(&refine_stage));
                    models_used.extend(refine_stage.models_used.clone());
                    rate_limit_fallback_used |= refine_stage.rate_limit_fallback_used;
                    selected_model = refine_stage.selected_model.clone().or(selected_model);
                    transcripts.push(CodexStageTranscript {
                        label: refine_stage.label.to_string(),
                        prompt: refine_prompt,
                        response: refine_stage.output.clone(),
                    });
                    if !refine_stage.success {
                        if should_attempt_refinement_timeout_recovery(&refine_stage) {
                            let recovery_label =
                                format!("Refinement Timeout Recovery {}", refinement_round);
                            let current_changed_paths =
                                workspace_changed_paths(&job.workspace.repo_root);
                            let recovery_prompt = build_refinement_timeout_recovery_prompt(
                                &evidence_path,
                                &job.workspace,
                                source_workspace_root.as_deref(),
                                &current_author_output_path,
                                &review_output_path,
                                &refine_output_path,
                                &refine_stage.error,
                                refinement_round,
                                &current_changed_paths,
                            );
                            let recovery_prompt_path = job
                                .bundle_dir
                                .join(format!("refine-{}-recovery-prompt.md", refinement_round));
                            let recovery_output_path = job
                                .bundle_dir
                                .join(format!("refine-{}-recovery-output.txt", refinement_round));
                            let recovery_stage = run_codex_stage(
                                config,
                                &job.workspace.repo_root,
                                &recovery_prompt_path,
                                &recovery_output_path,
                                &recovery_label,
                                &recovery_prompt,
                                job.subsystem.as_deref(),
                                Some(&mut codex_resume_state),
                            )?;
                            logs.push(render_stage_log(&recovery_stage));
                            models_used.extend(recovery_stage.models_used.clone());
                            rate_limit_fallback_used |= recovery_stage.rate_limit_fallback_used;
                            selected_model =
                                recovery_stage.selected_model.clone().or(selected_model);
                            transcripts.push(CodexStageTranscript {
                                label: recovery_stage.label.to_string(),
                                prompt: recovery_prompt,
                                response: recovery_stage.output.clone(),
                            });
                            if recovery_stage.success {
                                current_author_output_path = recovery_output_path;
                                continue;
                            }
                        }
                        workflow_failure = Some((
                            classify_codex_failure(&refine_stage.log),
                            refine_stage.error,
                        ));
                        workflow_failure_stage = Some("refinement".to_string());
                        workflow_exit_status = refine_stage.exit_status;
                        workflow_stderr_excerpt = refine_stage.stderr_excerpt.clone();
                        break;
                    }
                    current_author_output_path = refine_output_path;
                }
                None => {
                    workflow_failure = Some((
                        "review".to_string(),
                        format!(
                            "{} did not return a `RESULT: ok` or `RESULT: fix-needed` line.",
                            review_label
                        ),
                    ));
                    workflow_failure_stage = Some("review".to_string());
                    workflow_exit_status = review_stage.exit_status;
                    workflow_stderr_excerpt = review_stage.stderr_excerpt.clone();
                    workflow_review_failure_category =
                        review_failure_category(None, &review_stage.output);
                    break;
                }
            }
        }
    }

    if workflow_failure.is_none()
        && matches!(job.subsystem.as_deref(), Some("desktop-input-config"))
    {
        let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
        let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
        if let Some(error) =
            desktop_input_config_semantic_failure(&current_author_output, &current_changed_paths)
        {
            workflow_failure = Some(("semantic-non-fix".to_string(), error));
            workflow_failure_stage = Some("review".to_string());
            workflow_review_failure_category = Some("semantic-non-fix".to_string());
        }
    }

    if workflow_failure.is_none()
        && matches!(job.subsystem.as_deref(), Some("desktop-graphics-session"))
    {
        let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
        let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
        if let Some(error) = desktop_graphics_session_semantic_failure(
            &current_author_output,
            &current_changed_paths,
        ) {
            workflow_failure = Some(("semantic-non-fix".to_string(), error));
            workflow_failure_stage = Some("review".to_string());
            workflow_review_failure_category = Some("semantic-non-fix".to_string());
        }
    }

    if workflow_failure.is_none() && matches!(job.subsystem.as_deref(), Some("apparmor")) {
        let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
        let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
        if let Some(error) = apparmor_policy_patch_quality_failure(
            &current_author_output,
            &job.workspace.repo_root,
            &current_changed_paths,
        ) {
            workflow_failure = Some(("apparmor-policy-review".to_string(), error));
            workflow_failure_stage = Some("review".to_string());
            workflow_review_failure_category = Some("apparmor-policy-review".to_string());
        }
    }

    if workflow_failure.is_none() {
        let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
        let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
        if !current_changed_paths.is_empty() {
            if let Some(error) =
                patch_explanation_quality_failure(&current_author_output, job.subsystem.as_deref())
            {
                workflow_failure = Some(("unclear-patch-explanation".to_string(), error));
                workflow_failure_stage = Some("review".to_string());
                workflow_review_failure_category = Some("unclear-patch-explanation".to_string());
            }
        }
    }

    if workflow_failure.is_none() {
        let current_changed_paths = workspace_changed_paths(&job.workspace.repo_root);
        let current_author_output = read_text(&current_author_output_path).unwrap_or_default();
        if !current_changed_paths.is_empty() {
            if let Some(error) = patch_validation_quality_failure(
                &current_author_output,
                &job.workspace,
                &current_changed_paths,
            ) {
                workflow_failure = Some(("weak-patch-validation".to_string(), error));
                workflow_failure_stage = Some("review".to_string());
                workflow_review_failure_category = Some("weak-patch-validation".to_string());
            }
        }
    }

    let finished_at = now_rfc3339();
    fs::write(
        job.bundle_dir.join("published-prompt.md"),
        render_combined_prompt(&transcripts).as_bytes(),
    )?;
    fs::write(
        &job.output_path,
        render_combined_output(
            &transcripts,
            workflow_failure.as_ref().map(|(_, error)| error),
        )
        .as_bytes(),
    )?;
    fs::write(
        job.bundle_dir.join("codex-run.log"),
        logs.join("\n\n").as_bytes(),
    )?;
    let status = CodexJobStatus {
        job_id: job.job_id.clone(),
        state: if workflow_failure.is_none() {
            "ready".to_string()
        } else {
            "failed".to_string()
        },
        started_at,
        finished_at,
        output_path: job.output_path.exists().then(|| job.output_path.clone()),
        selected_model,
        models_used: ordered_unique_strings(&models_used),
        rate_limit_fallback_used,
        failure_stage: workflow_failure_stage,
        failure_kind: workflow_failure.as_ref().map(|(kind, _)| kind.clone()),
        error: workflow_failure.map(|(_, error)| error),
        exit_status: workflow_exit_status,
        last_stderr_excerpt: workflow_stderr_excerpt,
        review_failure_category: workflow_review_failure_category,
    };
    fs::write(
        job.bundle_dir.join("status.json"),
        serde_json::to_vec_pretty(&status)?,
    )?;
    Ok(status)
}

pub fn create_external_report_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    acquisition_error: &str,
) -> Result<ProposalRecord> {
    let bundle_dir = create_bundle_dir(config, opportunity.id)?;

    let evidence_path = bundle_dir.join("evidence.json");
    let summary_path = bundle_dir.join("proposal.md");
    let package_name = opportunity
        .evidence
        .get("package_name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!(
                "opportunity {} has no package name for external report",
                opportunity.id
            )
        })?;
    let package = resolve_installed_package_metadata(package_name)?;
    let system = collect_system_context();
    let evidence = json!({
        "report_kind": "external-bug-report",
        "opportunity": opportunity,
        "package": package,
        "system": system,
        "workspace_error": acquisition_error,
    });
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    fs::write(
        &summary_path,
        render_external_bug_report(opportunity, &package, &system, &evidence_path),
    )?;
    store.create_proposal(
        opportunity.id,
        "deterministic",
        "ready",
        &bundle_dir,
        Some(&summary_path),
    )
}

pub fn supports_local_remediation(opportunity: &OpportunityRecord) -> bool {
    opportunity
        .evidence
        .get("details")
        .and_then(|details| details.get("subsystem"))
        .and_then(Value::as_str)
        == Some("postgres-collation")
}

pub fn supports_process_investigation_report(opportunity: &OpportunityRecord) -> bool {
    opportunity.kind == "investigation"
        && opportunity
            .evidence
            .get("details")
            .and_then(|details| details.get("subsystem"))
            .and_then(Value::as_str)
            .is_some_and(|subsystem| {
                matches!(
                    subsystem,
                    "runaway-process"
                        | "stuck-process"
                        | "oom-kill"
                        | "desktop-resume"
                        | "desktop-graphics-session"
                        | "desktop-input-config"
                        | "network-driver-hang"
                )
            })
}

pub fn process_investigation_blocker_kind(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("codex auth lease")
        || lower.contains("codex auth was not found")
        || lower.contains("log in as")
        || lower.contains("lease has expired")
        || lower.contains("lease is paused")
        || lower.contains("lease budget")
    {
        "codex-auth"
    } else if lower.contains("no repo root or package name")
        || lower.contains("patchable workspace")
        || lower.contains("workspace")
        || lower.contains("source package")
        || lower.contains("source tree")
    {
        "workspace"
    } else if lower.contains("evidence is too weak")
        || lower.contains("not specific enough")
        || lower.contains("specific source code path")
    {
        "evidence"
    } else {
        "automatic-patch"
    }
}

pub fn create_process_investigation_report_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    acquisition_error: Option<&str>,
) -> Result<ProposalRecord> {
    let bundle_dir = create_bundle_dir(config, opportunity.id)?;

    let evidence_path = bundle_dir.join("evidence.json");
    let summary_path = bundle_dir.join("proposal.md");
    let package = opportunity
        .evidence
        .get("package_name")
        .and_then(Value::as_str)
        .and_then(|package_name| resolve_installed_package_metadata(package_name).ok());
    let system = collect_system_context();
    let report_kind = opportunity
        .evidence
        .get("details")
        .and_then(|details| details.get("subsystem"))
        .and_then(Value::as_str)
        .unwrap_or("investigation");
    let blocker_kind = acquisition_error.map(process_investigation_blocker_kind);
    let evidence = json!({
        "report_kind": format!("{report_kind}-investigation"),
        "opportunity": opportunity,
        "package": package,
        "system": system,
        "automatic_patch_blocker": acquisition_error,
        "automatic_patch_blocker_kind": blocker_kind,
        "workspace_error": acquisition_error,
    });
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    fs::write(
        &summary_path,
        render_process_investigation_report(
            opportunity,
            package.as_ref(),
            &system,
            &evidence_path,
            acquisition_error,
        ),
    )?;
    store.create_proposal(
        opportunity.id,
        "deterministic",
        "ready",
        &bundle_dir,
        Some(&summary_path),
    )
}

pub fn create_local_remediation_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
) -> Result<ProposalRecord> {
    let bundle_dir = create_bundle_dir(config, opportunity.id)?;

    let evidence_path = bundle_dir.join("evidence.json");
    let summary_path = bundle_dir.join("proposal.md");
    let remediation_sql_path = bundle_dir.join("remediation.sql");
    let package = opportunity
        .evidence
        .get("package_name")
        .and_then(Value::as_str)
        .and_then(|package_name| resolve_installed_package_metadata(package_name).ok());
    let system = collect_system_context();
    let remediation_sql = render_local_remediation_sql(opportunity)?;
    let evidence = json!({
        "report_kind": "local-remediation",
        "opportunity": opportunity,
        "package": package,
        "system": system,
        "remediation_sql": remediation_sql,
    });
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    fs::write(&remediation_sql_path, remediation_sql.as_bytes())?;
    fs::write(
        &summary_path,
        render_local_remediation_report(
            opportunity,
            package.as_ref(),
            &system,
            &evidence_path,
            &remediation_sql_path,
        )?,
    )?;
    store.create_proposal(
        opportunity.id,
        "deterministic",
        "ready",
        &bundle_dir,
        Some(&summary_path),
    )
}

pub fn create_complaint_plan_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    complaint_text: &str,
    collection_report: Option<&ComplaintCollectionReport>,
    related: &[SharedOpportunity],
) -> Result<ProposalRecord> {
    let bundle_dir = create_bundle_dir(config, opportunity.id)?;

    let evidence_path = bundle_dir.join("evidence.json");
    let summary_path = bundle_dir.join("plan.md");
    let system = collect_system_context();
    let desktop_diagnosis = diagnose_desktop_app_failure(complaint_text, &system);
    let candidate_packages = rank_complaint_package_candidates(complaint_text, related);
    let runtime_constraints = summarize_related_input_config_constraints(&system, related);
    let related_desktop_summary = if desktop_diagnosis.get("summary").is_some() {
        summarize_related_desktop_signals(related)
    } else {
        Value::Null
    };
    let evidence = json!({
        "report_kind": "complaint-plan",
        "opportunity": opportunity,
        "complaint_text": complaint_text,
        "collection_report": collection_report,
        "related_opportunities": related,
        "system": system,
        "desktop_diagnosis": desktop_diagnosis,
        "candidate_packages": candidate_packages,
        "runtime_constraints": runtime_constraints,
        "related_desktop_summary": related_desktop_summary,
    });
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    fs::write(
        &summary_path,
        render_complaint_plan(
            opportunity,
            complaint_text,
            collection_report,
            related,
            evidence.get("system").unwrap_or(&Value::Null),
            evidence.get("desktop_diagnosis").unwrap_or(&Value::Null),
            evidence.get("candidate_packages").unwrap_or(&Value::Null),
            evidence.get("runtime_constraints").unwrap_or(&Value::Null),
            evidence
                .get("related_desktop_summary")
                .unwrap_or(&Value::Null),
            &evidence_path,
        ),
    )?;
    store.create_proposal(
        opportunity.id,
        "planner",
        "ready",
        &bundle_dir,
        Some(&summary_path),
    )
}

fn missing_proposal_message(store: &Store, id: i64, error: anyhow::Error) -> String {
    if store.get_opportunity(id).is_err() {
        return format!("no proposal {id} in this store: {error}");
    }
    let proposals = store.list_proposals_for_opportunity(id).unwrap_or_default();
    if proposals.is_empty() {
        return format!(
            "{id} is an opportunity, not a proposal, and it has no proposals yet; run `propose-fix {id}` first"
        );
    }
    let listed = proposals
        .iter()
        .map(|proposal| format!("{} ({})", proposal.id, proposal.state))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{id} is an opportunity, not a proposal; its proposals are {listed}")
}

pub fn prepare_submission(store: &Store, proposal_id: i64) -> Result<PathBuf> {
    let proposal = match store.get_proposal(proposal_id) {
        Ok(proposal) => proposal,
        // rusqlite says "Query returned no rows", which tells an operator who
        // passed an opportunity id nothing at all -- and that is the easy
        // mistake to make, since every other command in this CLI takes one.
        Err(error) => return Err(anyhow!(missing_proposal_message(store, proposal_id, error))),
    };
    let opportunity = store.get_opportunity(proposal.opportunity_id)?;
    let path = proposal.bundle_path.join("submission.md");
    let output_text = proposal
        .output_path
        .as_ref()
        .and_then(|path| read_text(path))
        .unwrap_or_default();
    let latest_response =
        latest_patch_authoring_response(&output_text).unwrap_or_else(|| output_text.clone());
    let subject = extract_patch_labeled_line(&latest_response, "Subject:");
    let evidence_confidence =
        extract_patch_markdown_section_raw(&latest_response, "Evidence Confidence")
            .or_else(|| extract_patch_markdown_section_raw(&latest_response, "Confidence"));
    let validation = extract_patch_markdown_section_raw(&latest_response, "Validation");
    let changed_paths = workspace_changed_paths(&proposal.bundle_path.join("workspace"));
    let evidence = read_text(&proposal.bundle_path.join("evidence.json"))
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
    let workspace_metadata = evidence
        .as_ref()
        .and_then(|value| value.get("workspace"))
        .cloned()
        .unwrap_or(Value::Null);
    let package_metadata = evidence
        .as_ref()
        .and_then(|value| {
            value
                .get("opportunity")
                .and_then(|opportunity| opportunity.get("evidence"))
                .and_then(|evidence| evidence.get("package_metadata"))
                .or_else(|| {
                    value
                        .get("opportunity")
                        .and_then(|opportunity| opportunity.get("evidence"))
                        .and_then(|evidence| evidence.get("details"))
                        .and_then(|details| details.get("package_metadata"))
                })
        })
        .cloned()
        .unwrap_or(Value::Null);
    let mut file = fs::File::create(&path)?;
    writeln!(file, "# Submission bundle")?;
    writeln!(file)?;
    writeln!(file, "- Proposal ID: {}", proposal.id)?;
    writeln!(file, "- Opportunity ID: {}", opportunity.id)?;
    writeln!(file, "- Title: {}", opportunity.title)?;
    writeln!(file, "- Summary: {}", opportunity.summary)?;
    writeln!(
        file,
        "- Ecosystem: {}",
        opportunity
            .ecosystem
            .unwrap_or_else(|| "unknown".to_string())
    )?;
    writeln!(
        file,
        "- Repo root: {}",
        opportunity
            .repo_root
            .map(|x| x.display().to_string())
            .unwrap_or_else(|| "(none)".to_string())
    )?;
    if let Some(subject) = subject {
        writeln!(file, "- Patch subject: {}", subject)?;
    }
    if let Some(confidence) = evidence_confidence.as_deref() {
        writeln!(file, "- Evidence confidence: {}", confidence.trim())?;
    }
    if !changed_paths.is_empty() {
        writeln!(file, "- Changed paths: {}", changed_paths.join(", "))?;
    }
    if let Some(output) = proposal.output_path {
        writeln!(file, "- Output artifact: {}", output.display())?;
    }
    writeln!(file)?;
    writeln!(file, "## Upstream handoff notes")?;
    writeln!(file)?;
    writeln!(
        file,
        "- Before opening a PR, inspect contribution docs and local helper APIs in the target upstream checkout. Prefer project wrappers such as compat/readfile helpers over generic libc/stdio APIs when the project already has them."
    )?;
    writeln!(
        file,
        "- If the apparent GitHub repository is a mirror, do not open a GitHub PR; follow the upstream contribution route instead."
    )?;
    writeln!(
        file,
        "- For public upstream merge requests, recreate or rebase the final patch on the upstream default integration branch, usually `master` or `main`. Installed/stable source trees are useful for reproducing and backport checks, but stable branch fixes should normally be cherry-picked after the default-branch MR is accepted."
    )?;
    writeln!(
        file,
        "- Keep the upstream message at or below the stated evidence confidence: `observed` means direct Fixer evidence but not independently reproduced, and `inferred` should become an issue/discussion or diagnosis rather than a pull request."
    )?;
    if let Some(homepage) = workspace_metadata
        .get("homepage")
        .and_then(Value::as_str)
        .or_else(|| package_metadata.get("homepage").and_then(Value::as_str))
    {
        writeln!(file, "- Homepage: {}", homepage)?;
    }
    if let Some(report_url) = package_metadata
        .get("report_url")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        writeln!(file, "- Report URL: {}", report_url)?;
    }
    if let Some(maintainer) = package_metadata
        .get("maintainer")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        writeln!(file, "- Package maintainer: {}", maintainer)?;
    }
    if let Some(validation) = validation {
        writeln!(file)?;
        writeln!(file, "## Validation from proposal")?;
        writeln!(file)?;
        writeln!(file, "{}", validation)?;
    }
    Ok(path)
}

fn write_codex_job_spec(
    config: &FixerConfig,
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
    bundle_dir: &std::path::Path,
    prompt_path: &std::path::Path,
    output_path: &std::path::Path,
) -> Result<CodexJobSpec> {
    let job = CodexJobSpec {
        job_id: format!("{}-{}", opportunity.id, now_rfc3339().replace(':', "-")),
        opportunity_id: opportunity.id,
        subsystem: investigation_subsystem(opportunity).map(ToString::to_string),
        run_as_user: String::new(),
        worker_lease_id: None,
        worker_issue_id: None,
        worker_install_id: None,
        workspace: workspace.clone(),
        bundle_dir: bundle_dir.to_path_buf(),
        prompt_path: prompt_path.to_path_buf(),
        output_path: output_path.to_path_buf(),
        failure_pause_threshold: config.patch.lease_failure_pause_threshold,
        failure_pause_window_seconds: config.patch.lease_failure_pause_window_seconds,
        allow_kernel: false,
    };
    fs::write(
        bundle_dir.join("job.json"),
        serde_json::to_vec_pretty(&job)?,
    )?;
    Ok(job)
}

fn snapshot_workspace_for_job(
    workspace: &PreparedWorkspace,
    bundle_dir: &std::path::Path,
) -> Result<PreparedWorkspace> {
    let target = bundle_dir.join("workspace");
    let used_git_snapshot = snapshot_git_head_workspace(&workspace.repo_root, &target, bundle_dir)?;
    if !used_git_snapshot {
        copy_directory_recursively(&workspace.repo_root, &target)?;
    }
    let _ = initialize_workspace_git_baseline(&target);
    let mut job_workspace = workspace.clone();
    job_workspace.repo_root = target;
    let snapshot_note = if used_git_snapshot {
        "Fixer created an isolated job snapshot from the source repository HEAD for autonomous Codex execution, omitting pre-existing uncommitted workspace state."
    } else {
        "Fixer created an isolated job snapshot for autonomous Codex execution."
    };
    job_workspace.acquisition_note = format!("{} {}", workspace.acquisition_note, snapshot_note);
    Ok(job_workspace)
}

fn initialize_workspace_git_baseline(workspace_root: &Path) -> Result<()> {
    if workspace_root.join(".git").exists() || !command_exists("git") {
        return Ok(());
    }

    let run = |args: &[&str]| -> Result<()> {
        let status = command_status_in_dir_with_timeout(
            "git",
            args,
            workspace_root,
            StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
        )
        .with_context(|| {
            format!(
                "failed to run git {:?} in {}",
                args,
                workspace_root.display()
            )
        })?;
        if status.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "git {:?} failed in {}",
                args,
                workspace_root.display()
            ))
        }
    };

    run(&["init", "-q"])?;
    run(&["config", "user.name", "Fixer"])?;
    run(&["config", "user.email", "fixer@localhost"])?;
    run(&["add", "-A", "."])?;
    run(&["commit", "-q", "-m", "Fixer baseline"])?;
    Ok(())
}

fn copy_directory_recursively(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> Result<()> {
    if destination.exists() {
        fs::remove_dir_all(destination).with_context(|| {
            format!(
                "failed to clear existing workspace snapshot {}",
                destination.display()
            )
        })?;
    }
    let status = command_status_os_with_timeout(
        "cp",
        &[
            std::ffi::OsStr::new("-a"),
            std::ffi::OsStr::new("--reflink=auto"),
            source.as_os_str(),
            destination.as_os_str(),
        ],
        StdDuration::from_secs(PROPOSAL_COPY_TIMEOUT_SECONDS),
    )
    .with_context(|| {
        format!(
            "failed to create workspace snapshot from {}",
            source.display()
        )
    })?;
    if !status.success() {
        return Err(anyhow!(
            "failed to snapshot workspace {} into {}",
            source.display(),
            destination.display()
        ));
    }
    Ok(())
}

fn snapshot_git_head_workspace(
    source: &Path,
    destination: &Path,
    bundle_dir: &Path,
) -> Result<bool> {
    if !source.join(".git").exists() || !command_exists("git") || !command_exists("tar") {
        return Ok(false);
    }
    if destination.exists() {
        fs::remove_dir_all(destination).with_context(|| {
            format!(
                "failed to clear existing workspace snapshot {}",
                destination.display()
            )
        })?;
    }
    fs::create_dir_all(destination).with_context(|| {
        format!(
            "failed to create workspace snapshot directory {}",
            destination.display()
        )
    })?;

    let archive_path = bundle_dir.join("workspace-head.tar");
    // `source` may belong to another user (an existing checkout), so git runs
    // as its owner. That user cannot write into our root-owned bundle: the
    // archive goes to a file we open and hand over as stdout.
    let archive_status = fs::File::create(&archive_path)
        .map_err(anyhow::Error::from)
        .and_then(|file| {
            crate::safe_git::run_to_file(
                Some(source),
                &[
                    std::ffi::OsStr::new("archive"),
                    std::ffi::OsStr::new("--format=tar"),
                    std::ffi::OsStr::new("HEAD"),
                ],
                file,
                StdDuration::from_secs(PROPOSAL_COPY_TIMEOUT_SECONDS),
            )
        });
    let Ok(status) = archive_status else {
        let _ = fs::remove_dir_all(destination);
        let _ = fs::remove_file(&archive_path);
        return Ok(false);
    };
    if !status.success() {
        let _ = fs::remove_dir_all(destination);
        let _ = fs::remove_file(&archive_path);
        return Ok(false);
    }

    let extract_status = command_status_os_with_timeout(
        "tar",
        &[
            std::ffi::OsStr::new("-xf"),
            archive_path.as_os_str(),
            std::ffi::OsStr::new("-C"),
            destination.as_os_str(),
        ],
        StdDuration::from_secs(PROPOSAL_COPY_TIMEOUT_SECONDS),
    )
    .with_context(|| format!("failed to extract {}", archive_path.display()))?;
    fs::remove_file(&archive_path)
        .with_context(|| format!("failed to remove {}", archive_path.display()))?;
    if !extract_status.success() {
        let _ = fs::remove_dir_all(destination);
        return Err(anyhow!(
            "failed to extract git HEAD snapshot from {} into {}",
            source.display(),
            destination.display()
        ));
    }
    Ok(true)
}

fn render_public_session_diff(
    source_workspace_root: Option<&Path>,
    workspace_root: Option<&Path>,
    git_add_paths: &[String],
) -> Result<Option<String>> {
    if git_add_paths_declare_none(git_add_paths) {
        return Ok(None);
    }
    let (Some(source_workspace_root), Some(workspace_root)) =
        (source_workspace_root, workspace_root)
    else {
        return Ok(None);
    };
    if !source_workspace_root.exists() || !workspace_root.exists() {
        return Ok(None);
    }

    if let Some(diff) = render_public_session_git_diff(workspace_root, git_add_paths)? {
        return Ok(Some(truncate_public_session_text(&diff, 128 * 1024)));
    }

    let output = command_run_os_with_timeout(
        "diff",
        &[
            std::ffi::OsStr::new("-urN"),
            std::ffi::OsStr::new("--exclude=.git"),
            std::ffi::OsStr::new("--exclude=.pc"),
            std::ffi::OsStr::new("--exclude=.deps"),
            std::ffi::OsStr::new("--exclude=.libs"),
            std::ffi::OsStr::new("--exclude=build"),
            std::ffi::OsStr::new("--exclude=autom4te.cache"),
            std::ffi::OsStr::new("--exclude=Makefile"),
            std::ffi::OsStr::new("--exclude=config.status"),
            std::ffi::OsStr::new("--exclude=config.cache"),
            std::ffi::OsStr::new("--exclude=config.log"),
            std::ffi::OsStr::new("--exclude=config.h"),
            std::ffi::OsStr::new("--exclude=stamp-h1"),
            source_workspace_root.as_os_str(),
            workspace_root.as_os_str(),
        ],
        StdDuration::from_secs(PROPOSAL_DIFF_TIMEOUT_SECONDS),
    )
    .context("failed to generate a public diff for the Codex session")?;
    match output.status.code() {
        Some(0) => Ok(None),
        Some(1) => {
            let diff = normalize_public_patch_diff(
                &String::from_utf8_lossy(&output.stdout),
                source_workspace_root,
                workspace_root,
            );
            if diff.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(truncate_public_session_text(&diff, 128 * 1024)))
            }
        }
        _ => Err(anyhow!(
            "failed to generate a public diff for the Codex session: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
}

fn render_public_session_git_diff(
    workspace_root: &Path,
    git_add_paths: &[String],
) -> Result<Option<String>> {
    if !workspace_root.join(".git").exists() || !command_exists("git") {
        return Ok(None);
    }
    let intended_paths = sanitize_git_add_paths(git_add_paths);
    if !intended_paths.is_empty() {
        let mut args = git_workspace_args(workspace_root, &["add", "-N", "--"]);
        args.extend(intended_paths.iter().map(OsString::from));
        let arg_refs = args.iter().map(OsString::as_os_str).collect::<Vec<_>>();
        let _ = command_status_os_in_dir_with_timeout(
            "git",
            &arg_refs,
            workspace_root,
            StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
        );
    }

    let args = git_workspace_args(
        workspace_root,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--binary",
            "--relative",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "HEAD",
            "--",
            ".",
        ],
    );
    let arg_refs = args.iter().map(OsString::as_os_str).collect::<Vec<_>>();
    let output = command_run_os_in_dir_with_timeout(
        "git",
        &arg_refs,
        workspace_root,
        StdDuration::from_secs(PROPOSAL_DIFF_TIMEOUT_SECONDS),
    )
    .context("failed to generate a git-backed public diff for the Codex session")?;
    if !output.status.success() {
        return Ok(None);
    }

    let diff = filter_generated_public_diff_blocks(&String::from_utf8_lossy(&output.stdout));
    if diff.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(diff))
    }
}

fn git_workspace_args(workspace_root: &Path, args: &[&str]) -> Vec<OsString> {
    let mut safe_args = vec![
        OsString::from("-c"),
        OsString::from(format!("safe.directory={}", workspace_root.display())),
        // The repository's own config is written by the lease user; a configured
        // fsmonitor would run its command with the daemon's privileges.
        OsString::from("-c"),
        OsString::from("core.fsmonitor=false"),
    ];
    safe_args.extend(args.iter().map(OsString::from));
    safe_args
}

fn workspace_changed_paths(workspace_root: &Path) -> Vec<String> {
    if !workspace_root.join(".git").exists() || !command_exists("git") {
        return Vec::new();
    }

    let tracked_args = git_workspace_args(workspace_root, &["diff", "--name-only", "--relative"]);
    let tracked_arg_refs = tracked_args
        .iter()
        .map(OsString::as_os_str)
        .collect::<Vec<_>>();
    let tracked_output = command_run_os_in_dir_with_timeout(
        "git",
        &tracked_arg_refs,
        workspace_root,
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    );
    let untracked_args = git_workspace_args(
        workspace_root,
        &["ls-files", "--others", "--exclude-standard"],
    );
    let untracked_arg_refs = untracked_args
        .iter()
        .map(OsString::as_os_str)
        .collect::<Vec<_>>();
    let untracked_output = command_run_os_in_dir_with_timeout(
        "git",
        &untracked_arg_refs,
        workspace_root,
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    );

    let mut paths = Vec::new();
    if let Ok(output) = tracked_output {
        if output.status.success() {
            paths.extend(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .filter(|line| !is_generated_workspace_metadata_path(line))
                    .map(ToString::to_string),
            );
        }
    }
    if let Ok(output) = untracked_output {
        if output.status.success() {
            paths.extend(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .filter(|line| !is_generated_workspace_metadata_path(line))
                    .map(ToString::to_string),
            );
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn build_local_metadata_review(
    authoring_response: &str,
    current_changed_paths: &[String],
) -> Option<String> {
    let actual_paths = sanitize_git_add_paths(
        &current_changed_paths
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    );
    if actual_paths.is_empty() {
        return None;
    }
    let declared_paths =
        sanitize_git_add_paths(&extract_git_add_paths_from_response(authoring_response));
    if declared_paths == actual_paths {
        return None;
    }

    let missing_paths = actual_paths
        .iter()
        .filter(|path| !declared_paths.contains(path))
        .cloned()
        .collect::<Vec<_>>();
    let extra_paths = declared_paths
        .iter()
        .filter(|path| !actual_paths.contains(path))
        .cloned()
        .collect::<Vec<_>>();

    let mut findings = vec![format!(
        "Patch metadata drift: the workspace currently changes `{}`, but `## Git Add Paths` lists `{}`. Update `## Git Add Paths` to match the real shipped file set exactly, and make sure `## Issue Connection` explains every functional file that remains in the patch.",
        actual_paths.join("`, `"),
        if declared_paths.is_empty() {
            "(nothing)".to_string()
        } else {
            declared_paths.join("`, `")
        }
    )];
    if !missing_paths.is_empty() {
        findings.push(format!(
            "Missing from `## Git Add Paths`: `{}`.",
            missing_paths.join("`, `")
        ));
    }
    if !extra_paths.is_empty() {
        findings.push(format!(
            "Listed in `## Git Add Paths` but not actually changed: `{}`.",
            extra_paths.join("`, `")
        ));
    }

    Some(format!(
        "RESULT: fix-needed\n\n## Findings\n1. {}",
        findings.join("\n2. ")
    ))
}

fn sanitize_git_add_paths(paths: &[String]) -> Vec<String> {
    let mut sanitized = paths
        .iter()
        .filter_map(|path| {
            let trimmed = path.trim().trim_matches('`').trim();
            if trimmed.is_empty() || trimmed.starts_with('/') {
                return None;
            }
            let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
            let path = Path::new(trimmed);
            if path.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            }) {
                return None;
            }
            (!is_generated_workspace_metadata_path(trimmed)).then(|| trimmed.to_string())
        })
        .collect::<Vec<_>>();
    sanitized.sort();
    sanitized.dedup();
    sanitized
}

fn is_generated_workspace_metadata_path(path: &str) -> bool {
    let normalized = path.trim().trim_start_matches("./").trim_start_matches('/');
    normalized == ".codex" || normalized.starts_with(".codex/")
}

fn normalize_public_patch_diff(
    text: &str,
    source_workspace_root: &Path,
    workspace_root: &Path,
) -> String {
    let mut replacements = vec![
        (workspace_root.to_path_buf(), "b".to_string()),
        (source_workspace_root.to_path_buf(), "a".to_string()),
    ];
    replacements.sort_by(|(left, _), (right, _)| {
        right
            .to_string_lossy()
            .len()
            .cmp(&left.to_string_lossy().len())
    });

    let mut normalized = text.to_string();
    for (from, to) in replacements {
        let from = from.to_string_lossy();
        if !from.is_empty() {
            normalized = normalized.replace(from.as_ref(), &to);
        }
    }

    let trailing_newline = normalized.ends_with('\n');
    let filtered = normalized
        .lines()
        .filter(|line| {
            !(line.starts_with("diff -ur")
                || line.starts_with("diff -r ")
                || line.starts_with("Only in ")
                || line.starts_with("Binary files "))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut filtered = filter_generated_public_diff_blocks(&filtered);
    if trailing_newline && !filtered.is_empty() {
        filtered.push('\n');
    }
    filtered
}

fn filter_generated_public_diff_blocks(diff: &str) -> String {
    let mut kept_blocks = Vec::new();
    let mut current_block = Vec::new();
    let mut current_path: Option<String> = None;

    let flush_block = |kept_blocks: &mut Vec<String>,
                       current_block: &mut Vec<String>,
                       current_path: &mut Option<String>| {
        if current_block.is_empty() {
            *current_path = None;
            return;
        }
        if current_path
            .as_deref()
            .is_none_or(|path| !is_generated_public_diff_path(path))
        {
            kept_blocks.push(current_block.join("\n"));
        }
        current_block.clear();
        *current_path = None;
    };

    for line in diff.lines() {
        if line.starts_with("--- ") {
            flush_block(&mut kept_blocks, &mut current_block, &mut current_path);
            current_path = Some(extract_public_diff_path(line));
        } else if current_path.is_none() && line.starts_with("+++ ") {
            current_path = Some(extract_public_diff_path(line));
        }
        current_block.push(line.to_string());
    }
    flush_block(&mut kept_blocks, &mut current_block, &mut current_path);
    kept_blocks.join("\n")
}

fn extract_public_diff_path(header_line: &str) -> String {
    header_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .trim()
        .trim_start_matches("a/")
        .trim_start_matches("b/")
        .to_string()
}

fn is_generated_public_diff_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return false;
    }
    let normalized = trimmed.trim_start_matches("./");
    if is_generated_workspace_metadata_path(normalized) {
        return true;
    }
    let basename = normalized.rsplit('/').next().unwrap_or(normalized);
    normalized.contains("/.deps/")
        || normalized.starts_with(".deps/")
        || normalized.contains("/.libs/")
        || normalized.starts_with(".libs/")
        || normalized.contains("/.pytest_cache/")
        || normalized.starts_with(".pytest_cache/")
        || normalized.contains("/autom4te.cache/")
        || normalized.starts_with("autom4te.cache/")
        || matches!(
            basename,
            "Makefile"
                | "GNUmakefile"
                | "config.status"
                | "config.cache"
                | "config.log"
                | "config.h"
                | "objfiles.txt"
                | "bootparse.c"
                | "bootparse.h"
                | "bootscanner.c"
                | "stamp-h1"
        )
}

fn public_diff_changed_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in diff.lines() {
        if line.starts_with("--- ") || line.starts_with("+++ ") {
            let path = extract_public_diff_path(line);
            if !path.is_empty() && path != "/dev/null" {
                paths.push(path);
            }
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            for token in rest.split_whitespace().take(2) {
                let path = token
                    .trim()
                    .trim_start_matches("a/")
                    .trim_start_matches("b/")
                    .trim_start_matches("./")
                    .to_string();
                if !path.is_empty() && path != "/dev/null" {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn extract_git_add_paths_from_response(response: &str) -> Vec<String> {
    let authoring_response =
        latest_patch_authoring_response(response).unwrap_or_else(|| response.trim().to_string());
    extract_markdown_section(&authoring_response, "Git Add Paths")
        .map(|section| {
            section
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .filter(|line| !line.starts_with('#'))
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn latest_patch_authoring_response(response: &str) -> Option<String> {
    let mut saw_heading = false;
    let mut current_label: Option<String> = None;
    let mut current_lines = Vec::new();
    let mut selected: Option<String> = None;
    let finalize_section =
        |label: Option<&str>, lines: &mut Vec<String>, selected: &mut Option<String>| {
            let content = lines.join("\n").trim().to_string();
            if label.is_some_and(is_patch_authoring_stage) && !content.is_empty() {
                *selected = Some(content);
            }
            lines.clear();
        };
    for line in response.lines() {
        if let Some(label) = line.strip_prefix("## ") {
            let label = label.trim();
            if is_codex_stage_heading(label) {
                saw_heading = true;
                finalize_section(current_label.as_deref(), &mut current_lines, &mut selected);
                current_label = Some(label.to_string());
                continue;
            }
        }
        current_lines.push(line.to_string());
    }
    finalize_section(current_label.as_deref(), &mut current_lines, &mut selected);
    if selected.is_some() {
        selected
    } else if saw_heading {
        None
    } else {
        let trimmed = response.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }
}

fn is_patch_authoring_stage(label: &str) -> bool {
    label == "Patch Pass" || label.starts_with("Refinement Pass ")
}

fn is_codex_stage_heading(label: &str) -> bool {
    label == "Plan Pass"
        || label == "Patch Pass"
        || label.starts_with("Review Pass ")
        || label.starts_with("Refinement Pass ")
        || label == "Workflow Note"
}

fn extract_markdown_section(text: &str, heading: &str) -> Option<String> {
    let mut in_section = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(current_heading) = line.strip_prefix("## ") {
            let current_heading = current_heading.trim();
            if in_section {
                break;
            }
            if current_heading == heading {
                in_section = true;
            }
            continue;
        }
        if in_section {
            lines.push(line);
        }
    }
    let content = lines.join("\n").trim().to_string();
    if content.is_empty() {
        None
    } else {
        Some(content)
    }
}

fn sanitize_public_session_text(
    text: &str,
    bundle_dir: &Path,
    workspace_root: Option<&Path>,
    source_workspace_root: Option<&Path>,
) -> String {
    let mut replacements = vec![
        (
            bundle_dir.join("evidence.json"),
            "./evidence.json".to_string(),
        ),
        (bundle_dir.join("workspace"), "./workspace".to_string()),
        (bundle_dir.to_path_buf(), ".".to_string()),
    ];
    if let Some(workspace_root) = workspace_root {
        replacements.push((workspace_root.to_path_buf(), "./workspace".to_string()));
    }
    if let Some(source_workspace_root) = source_workspace_root {
        replacements.push((source_workspace_root.to_path_buf(), "./source".to_string()));
    }
    replacements.sort_by(|(left, _), (right, _)| {
        right
            .to_string_lossy()
            .len()
            .cmp(&left.to_string_lossy().len())
    });

    let mut sanitized = text.to_string();
    for (from, to) in replacements {
        let from = from.to_string_lossy();
        if !from.is_empty() {
            sanitized = sanitized.replace(from.as_ref(), &to);
        }
    }
    sanitized
}

fn truncate_public_session_text(text: &str, max_len: usize) -> String {
    if text.len() <= max_len {
        return text.to_string();
    }
    let mut boundary = max_len;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    format!(
        "{}\n\n[truncated {} bytes]",
        &text[..boundary],
        text.len() - boundary
    )
}

struct CodexProcessOutcome {
    success: bool,
    log: String,
    stderr: String,
    model_used: Option<String>,
    exit_status: Option<i32>,
    session_id: Option<String>,
}

struct CodexStageOutcome {
    label: String,
    success: bool,
    output: String,
    log: String,
    error: String,
    selected_model: Option<String>,
    models_used: Vec<String>,
    rate_limit_fallback_used: bool,
    exit_status: Option<i32>,
    stderr_excerpt: Option<String>,
}

struct CodexStageTranscript {
    label: String,
    prompt: String,
    response: String,
}

#[derive(Debug, Clone)]
struct CodexResumeState {
    path: PathBuf,
    session_id: Option<String>,
}

impl CodexResumeState {
    fn new(path: PathBuf) -> Self {
        let session_id = fs::read_to_string(&path)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        Self { path, session_id }
    }

    fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    fn remember_from_outcome(&mut self, outcome: &CodexProcessOutcome) -> Result<()> {
        let Some(session_id) = outcome.session_id.as_deref() else {
            return Ok(());
        };
        if self.session_id.as_deref() == Some(session_id) {
            return Ok(());
        }
        self.session_id = Some(session_id.to_string());
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.path, format!("{session_id}\n"))?;
        Ok(())
    }
}

enum CodexReviewVerdict {
    Ok,
    FixNeeded,
}

fn review_failure_category(verdict: Option<&CodexReviewVerdict>, output: &str) -> Option<String> {
    match verdict {
        Some(CodexReviewVerdict::FixNeeded) => Some("findings-persisted".to_string()),
        Some(CodexReviewVerdict::Ok) => None,
        None if output.trim().is_empty() => Some("missing-review-output".to_string()),
        None => Some("invalid-review-verdict".to_string()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CodexModelLimitState {
    primary_model: Option<String>,
    primary_rate_limited_until: Option<String>,
    updated_at: Option<String>,
}

fn configured_primary_model_label(config: &FixerConfig) -> String {
    if let Some(m) = config
        .patch
        .model
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return m.to_string();
    }
    match config.patch.driver {
        PatchDriver::Codex => "codex-default",
        PatchDriver::Claude => "claude-default",
        PatchDriver::Gemini => "gemini-default",
        PatchDriver::Aider => "aider-default",
    }
    .to_string()
}

fn configured_spark_model(config: &FixerConfig) -> Option<String> {
    config
        .patch
        .spark_model
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn configured_reasoning_effort(config: &FixerConfig) -> Option<String> {
    config
        .patch
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn model_is_spark(config: &FixerConfig, model: Option<&str>) -> bool {
    let Some(model) = model else {
        return false;
    };
    configured_spark_model(config).as_deref() == Some(model)
}

fn should_run_plan_before_patch(config: &FixerConfig, subsystem: Option<&str>) -> bool {
    let _ = subsystem;
    config.patch.plan_before_patch
}

fn effective_review_fix_passes(config: &FixerConfig, subsystem: Option<&str>) -> u32 {
    if matches!(
        subsystem,
        Some("desktop-input-config" | "desktop-graphics-session" | "runaway-process")
    ) {
        return config.patch.review_fix_passes.max(3);
    }
    config.patch.review_fix_passes
}

fn effective_codex_reasoning_effort(
    config: &FixerConfig,
    subsystem: Option<&str>,
    model: Option<&str>,
) -> Option<String> {
    if let Some(reasoning_effort) = configured_reasoning_effort(config) {
        return Some(reasoning_effort);
    }
    if matches!(
        subsystem,
        Some("desktop-input-config" | "desktop-graphics-session")
    ) && !model_is_spark(config, model)
    {
        return Some("xhigh".to_string());
    }
    None
}

fn codex_supports_reasoning_effort_flag(config: &FixerConfig) -> bool {
    let Ok(output) =
        command_run_with_patch_command_timeout(&config.patch.codex_command, &["exec", "--help"])
    else {
        return false;
    };
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    help.contains("--reasoning-effort")
}

fn codex_supports_json_events_flag(config: &FixerConfig) -> bool {
    let Ok(output) =
        command_run_with_patch_command_timeout(&config.patch.codex_command, &["exec", "--help"])
    else {
        return false;
    };
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    help.contains("--json")
}

fn command_run_with_patch_command_timeout(
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    command_run_with_timeout(
        program,
        args,
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    )
}

fn codex_model_limit_state_path(config: &FixerConfig) -> PathBuf {
    config.service.state_dir.join("codex-model-state.json")
}

fn load_codex_model_limit_state(config: &FixerConfig) -> CodexModelLimitState {
    let path = codex_model_limit_state_path(config);
    let Ok(raw) = fs::read(&path) else {
        return CodexModelLimitState::default();
    };
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn save_codex_model_limit_state(config: &FixerConfig, state: &CodexModelLimitState) -> Result<()> {
    let path = codex_model_limit_state_path(config);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(state)?)?;
    Ok(())
}

fn primary_model_rate_limit_active(config: &FixerConfig) -> bool {
    let state = load_codex_model_limit_state(config);
    let Some(until_raw) = state.primary_rate_limited_until.as_deref() else {
        return false;
    };
    let Some(primary_model) = state.primary_model.as_deref() else {
        return false;
    };
    if primary_model != configured_primary_model_label(config) {
        return false;
    }
    DateTime::parse_from_rfc3339(until_raw)
        .map(|until| until.with_timezone(&Utc) > Utc::now())
        .unwrap_or(false)
}

fn remember_primary_model_rate_limit(config: &FixerConfig) -> Result<()> {
    let mut state = load_codex_model_limit_state(config);
    state.primary_model = Some(configured_primary_model_label(config));
    state.primary_rate_limited_until = Some(
        (Utc::now() + ChronoDuration::seconds(config.patch.rate_limit_cooldown_seconds as i64))
            .to_rfc3339(),
    );
    state.updated_at = Some(Utc::now().to_rfc3339());
    save_codex_model_limit_state(config, &state)
}

fn clear_primary_model_rate_limit(config: &FixerConfig) -> Result<()> {
    let path = codex_model_limit_state_path(config);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn initial_stage_model(config: &FixerConfig, subsystem: Option<&str>) -> Option<String> {
    let _ = subsystem;
    if config.patch.driver != PatchDriver::Codex {
        return config.patch.model.clone();
    }
    let spark_model = configured_spark_model(config);
    if config.patch.spark_fallback_on_rate_limit
        && spark_model.is_some()
        && primary_model_rate_limit_active(config)
    {
        return spark_model;
    }
    config.patch.model.clone()
}

fn should_retry_with_spark(
    config: &FixerConfig,
    should_fallback: bool,
    attempted_model: Option<&str>,
) -> Option<String> {
    if config.patch.driver != PatchDriver::Codex {
        return None;
    }
    if !should_fallback || !config.patch.spark_fallback_on_rate_limit {
        return None;
    }
    let spark_model = configured_spark_model(config)?;
    if attempted_model.is_some_and(|model| model == spark_model) {
        return None;
    }
    Some(spark_model)
}

fn ordered_unique_strings(values: &[String]) -> Vec<String> {
    let mut unique = Vec::new();
    for value in values {
        if unique.iter().any(|item| item == value) {
            continue;
        }
        unique.push(value.clone());
    }
    unique
}

fn run_codex_stage(
    config: &FixerConfig,
    repo_root: &Path,
    prompt_path: &Path,
    output_path: &Path,
    label: impl Into<String>,
    prompt: &str,
    subsystem: Option<&str>,
    codex_resume_state: Option<&mut CodexResumeState>,
) -> Result<CodexStageOutcome> {
    let label = label.into();
    fs::write(prompt_path, prompt.as_bytes())?;
    let mut models_used = Vec::new();
    let mut logs = Vec::new();
    let initial_model = initial_stage_model(config, subsystem);
    let mut codex_resume_state = codex_resume_state;
    let mut outcome = run_driver_process(
        config,
        repo_root,
        prompt_path,
        output_path,
        prompt,
        subsystem,
        initial_model.as_deref(),
        codex_resume_state.as_deref(),
    )?;
    if let Some(state) = codex_resume_state.as_deref_mut() {
        state.remember_from_outcome(&outcome)?;
    }
    if let Some(model) = outcome.model_used.clone() {
        models_used.push(model);
    }
    logs.push(render_process_attempt_log(&outcome));
    let mut rate_limit_fallback_used = false;
    // Check proactively whether the primary model's weekly budget is running low,
    // even if the current run succeeded, so we can fall back to spark before the
    // hard rate-limit hits next time.
    let proactive_spark_fallback = should_use_spark_for_weak_weekly_budget(
        config,
        &outcome.log,
        config.patch.spark_weekly_headroom_threshold,
    );

    if proactive_spark_fallback {
        let _ = remember_primary_model_rate_limit(config);
    }

    let primary_label = configured_primary_model_label(config);
    if !outcome.success {
        let failure_kind = classify_codex_failure(&outcome.log);
        let should_retry_with_spark_now = failure_kind == "rate-limit" || proactive_spark_fallback;

        if failure_kind == "rate-limit" {
            let attempted_model = outcome.model_used.as_deref();
            if attempted_model.unwrap_or("codex-default") == primary_label {
                let _ = remember_primary_model_rate_limit(config);
            }
        }
        if let Some(spark_model) = should_retry_with_spark(
            config,
            should_retry_with_spark_now,
            outcome.model_used.as_deref(),
        ) {
            let retry_outcome = run_driver_process(
                config,
                repo_root,
                prompt_path,
                output_path,
                prompt,
                subsystem,
                Some(&spark_model),
                codex_resume_state.as_deref(),
            )?;
            if let Some(state) = codex_resume_state.as_deref_mut() {
                state.remember_from_outcome(&retry_outcome)?;
            }
            if let Some(model) = retry_outcome.model_used.clone() {
                models_used.push(model);
            }
            logs.push(render_process_attempt_log(&retry_outcome));
            outcome = retry_outcome;
            rate_limit_fallback_used = true;
        }
    } else if outcome.model_used.as_deref() == Some(primary_label.as_str())
        && !proactive_spark_fallback
    {
        let _ = clear_primary_model_rate_limit(config);
    }
    let output = if output_path.exists() {
        read_text(output_path)
            .with_context(|| format!("failed to read {}", output_path.display()))?
    } else {
        String::new()
    };
    let error = if outcome.success {
        String::new()
    } else if let Some(summary) = timeout_error_summary(&outcome.log) {
        summary
    } else {
        summarize_failure_log(&logs.join("\n\n"))
    };
    let stderr_excerpt = if let Some(summary) = timeout_error_summary(&outcome.log) {
        Some(summary)
    } else {
        (!outcome.stderr.trim().is_empty()).then(|| summarize_failure_log(&outcome.stderr))
    };
    Ok(CodexStageOutcome {
        label,
        success: outcome.success,
        output,
        log: logs.join("\n\n"),
        error,
        selected_model: outcome.model_used,
        models_used,
        rate_limit_fallback_used,
        exit_status: outcome.exit_status,
        stderr_excerpt,
    })
}

fn render_process_attempt_log(outcome: &CodexProcessOutcome) -> String {
    format!(
        "model: {}\n\n{}",
        outcome.model_used.as_deref().unwrap_or("unknown"),
        outcome.log
    )
}

fn render_stage_log(stage: &CodexStageOutcome) -> String {
    format!(
        "== {} ==\nstatus: {}\nmodel: {}\nmodels-tried: {}\nrate-limit-fallback: {}\n\n{}",
        stage.label,
        if stage.success { "ok" } else { "failed" },
        stage.selected_model.as_deref().unwrap_or("codex-default"),
        if stage.models_used.is_empty() {
            "codex-default".to_string()
        } else {
            stage.models_used.join(", ")
        },
        stage.rate_limit_fallback_used,
        stage.log
    )
}

fn render_combined_prompt(stages: &[CodexStageTranscript]) -> String {
    stages
        .iter()
        .map(|stage| format!("## {}\n\n{}", stage.label, stage.prompt))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn render_combined_output(stages: &[CodexStageTranscript], note: Option<&String>) -> String {
    let mut sections = stages
        .iter()
        .map(|stage| format!("## {}\n\n{}", stage.label, stage.response))
        .collect::<Vec<_>>();
    if let Some(note) = note.filter(|value| !value.trim().is_empty()) {
        sections.push(format!("## Workflow Note\n\n{}", note));
    }
    sections.join("\n\n")
}

fn parse_review_verdict(output: &str) -> Option<CodexReviewVerdict> {
    for line in output.lines() {
        let normalized = line.trim().to_ascii_lowercase();
        if normalized == "result: ok" {
            return Some(CodexReviewVerdict::Ok);
        }
        if normalized == "result: fix-needed" {
            return Some(CodexReviewVerdict::FixNeeded);
        }
    }
    None
}

fn stage_output_marks_successful_triage(output: &str) -> bool {
    [
        "No source change landed.",
        "outside this repository",
        "outside this source tree",
        "speculative and unsafe",
        "no safe code change was made",
    ]
    .iter()
    .any(|marker| output.contains(marker))
}

fn source_workspace_root_from_bundle(bundle_dir: &Path) -> Option<PathBuf> {
    let evidence_path = bundle_dir.join("evidence.json");
    let raw = fs::read(&evidence_path).ok()?;
    let evidence = serde_json::from_slice::<Value>(&raw).ok()?;
    evidence
        .get("source_workspace")
        .and_then(|value| value.get("repo_root"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
}

fn codex_approval_policy_override(policy: &str) -> String {
    format!("approval_policy=\"{policy}\"")
}

fn run_codex_process(
    config: &FixerConfig,
    repo_root: &std::path::Path,
    output_path: &std::path::Path,
    prompt: &str,
    subsystem: Option<&str>,
    model: Option<&str>,
    resume_state: Option<&CodexResumeState>,
) -> Result<CodexProcessOutcome> {
    if !command_exists(&config.patch.codex_command) {
        return Err(anyhow!(
            "Codex CLI `{}` was not found in PATH",
            config.patch.codex_command
        ));
    }
    let use_timeout_wrapper = config.patch.codex_timeout_seconds > 0 && command_exists("timeout");
    let mut cmd = if use_timeout_wrapper {
        let mut wrapped = Command::new("timeout");
        wrapped
            .arg("--signal=TERM")
            .arg(format!("{}s", config.patch.codex_timeout_seconds))
            .arg(&config.patch.codex_command);
        wrapped
    } else {
        Command::new(&config.patch.codex_command)
    };
    if let Some(codex_home) = &config.patch.codex_home {
        cmd.env("CODEX_HOME", codex_home);
    }
    cmd.arg("exec");
    // `codex exec --help` has no `-a/--ask-for-approval`; only the top-level
    // `codex -a` has, and it never reaches a resumed thread, whose saved
    // reviewer then makes every approval request fail ("This thread is
    // configured to ask a human for approval"). `-c approval_policy=...` is the
    // documented exec-level override and `exec resume` takes it as well.
    let approval_override = config
        .patch
        .approval_policy
        .as_deref()
        .map(codex_approval_policy_override);
    if let Some(approval_override) = &approval_override {
        cmd.arg("-c").arg(approval_override);
    }
    cmd.arg("--skip-git-repo-check");
    let explicit_json_events = config.patch.codex_args.iter().any(|arg| arg == "--json");
    let supports_json_events = explicit_json_events || codex_supports_json_events_flag(config);
    if supports_json_events && !explicit_json_events {
        cmd.arg("--json");
    }
    if let Some(model) = model {
        cmd.arg("-m").arg(model);
    }
    if let Some(reasoning_effort) = effective_codex_reasoning_effort(config, subsystem, model)
        .filter(|_| codex_supports_reasoning_effort_flag(config))
    {
        cmd.arg("--reasoning-effort").arg(reasoning_effort);
    }
    if let Some(sandbox) = &config.patch.sandbox {
        cmd.arg("-s").arg(sandbox);
    }
    cmd.arg("-C").arg(&repo_root).arg("-o").arg(output_path);
    for arg in &config.patch.codex_args {
        cmd.arg(arg);
    }
    if let Some(session_id) = resume_state.and_then(CodexResumeState::session_id) {
        cmd.arg("resume").arg(session_id);
        if let Some(approval_override) = &approval_override {
            cmd.arg("-c").arg(approval_override);
        }
    }
    cmd.arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch {}", config.patch.codex_command))?;
    if let Some(stdin) = child.stdin.as_mut() {
        write_prompt_to_child(stdin, prompt)?;
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let timed_out = output.status.code() == Some(124) && use_timeout_wrapper;
    let mut log = format!("{stdout}{stderr}");
    if timed_out {
        if !log.trim().is_empty() {
            log.push('\n');
        }
        log.push_str(&format!(
            "Codex stage timed out after {} second(s).",
            config.patch.codex_timeout_seconds
        ));
    }
    Ok(CodexProcessOutcome {
        success: output.status.success(),
        session_id: extract_codex_session_id_from_log(&log),
        log,
        stderr,
        model_used: Some(
            model
                .map(ToString::to_string)
                .unwrap_or_else(|| "codex-default".to_string()),
        ),
        exit_status: output.status.code(),
    })
}

fn run_driver_process(
    config: &FixerConfig,
    repo_root: &Path,
    prompt_path: &Path,
    output_path: &Path,
    prompt: &str,
    subsystem: Option<&str>,
    model: Option<&str>,
    codex_resume_state: Option<&CodexResumeState>,
) -> Result<CodexProcessOutcome> {
    match config.patch.driver {
        PatchDriver::Codex => run_codex_process(
            config,
            repo_root,
            output_path,
            prompt,
            subsystem,
            model,
            codex_resume_state,
        ),
        PatchDriver::Claude => run_claude_process(config, repo_root, output_path, prompt, model),
        PatchDriver::Gemini => run_gemini_process(config, repo_root, output_path, prompt, model),
        PatchDriver::Aider => run_aider_process(config, repo_root, prompt_path, output_path, model),
    }
}

fn run_claude_process(
    config: &FixerConfig,
    repo_root: &Path,
    output_path: &Path,
    prompt: &str,
    model: Option<&str>,
) -> Result<CodexProcessOutcome> {
    if !command_exists(&config.patch.claude_command) {
        return Err(anyhow!(
            "Claude CLI `{}` was not found in PATH",
            config.patch.claude_command
        ));
    }
    let model_used = model
        .map(ToString::to_string)
        .unwrap_or_else(|| "claude-default".to_string());
    let mut cmd = Command::new(&config.patch.claude_command);
    for arg in &config.patch.claude_args {
        cmd.arg(arg);
    }
    if let Some(m) = model {
        cmd.arg("--model").arg(m);
    }
    // --dangerously-skip-permissions is safe here: repo_root is an isolated
    // temporary workspace prepared by create_proposal_with_prior_patch, not the
    // user's live tree.
    cmd.arg("--dangerously-skip-permissions")
        .arg("--output-format")
        .arg("text")
        .arg("-p")
        .arg("-")
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch {}", config.patch.claude_command))?;
    if let Some(stdin) = child.stdin.as_mut() {
        write_prompt_to_child(stdin, prompt)?;
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let log = format!("{stdout}{stderr}");
    if output.status.success() {
        fs::write(output_path, stdout.as_bytes())?;
    }
    Ok(CodexProcessOutcome {
        success: output.status.success(),
        log,
        stderr,
        model_used: Some(model_used),
        exit_status: output.status.code(),
        session_id: None,
    })
}

fn run_gemini_process(
    config: &FixerConfig,
    repo_root: &Path,
    output_path: &Path,
    prompt: &str,
    model: Option<&str>,
) -> Result<CodexProcessOutcome> {
    if !command_exists(&config.patch.gemini_command) {
        return Err(anyhow!(
            "Gemini CLI `{}` was not found in PATH",
            config.patch.gemini_command
        ));
    }
    let model_used = model
        .map(ToString::to_string)
        .unwrap_or_else(|| "gemini-default".to_string());
    let mut cmd = Command::new(&config.patch.gemini_command);
    for arg in &config.patch.gemini_args {
        cmd.arg(arg);
    }
    if let Some(m) = model {
        cmd.arg("-m").arg(m);
    }
    cmd.arg("-p")
        .arg("-")
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch {}", config.patch.gemini_command))?;
    if let Some(stdin) = child.stdin.as_mut() {
        write_prompt_to_child(stdin, prompt)?;
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let log = format!("{stdout}{stderr}");
    if output.status.success() {
        fs::write(output_path, stdout.as_bytes())?;
    }
    Ok(CodexProcessOutcome {
        success: output.status.success(),
        log,
        stderr,
        model_used: Some(model_used),
        exit_status: output.status.code(),
        session_id: None,
    })
}

fn run_aider_process(
    config: &FixerConfig,
    repo_root: &Path,
    prompt_path: &Path,
    output_path: &Path,
    model: Option<&str>,
) -> Result<CodexProcessOutcome> {
    if !command_exists(&config.patch.aider_command) {
        return Err(anyhow!(
            "aider `{}` was not found in PATH",
            config.patch.aider_command
        ));
    }
    let model_name = model.unwrap_or("llama3");
    let model_used = format!("ollama/{}", model_name);
    let mut cmd = Command::new(&config.patch.aider_command);
    cmd.env("OLLAMA_API_BASE", &config.patch.ollama_base_url);
    cmd.arg("--model").arg(&model_used);
    cmd.arg("--yes")
        .arg("--no-pretty")
        .arg("--no-check-update")
        .arg("--no-show-model-warnings")
        .arg("--message-file")
        .arg(prompt_path);
    for arg in &config.patch.aider_args {
        cmd.arg(arg);
    }
    cmd.current_dir(repo_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to launch {}", config.patch.aider_command))?;
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let log = format!("{stdout}{stderr}");
    if output.status.success() {
        fs::write(output_path, stdout.as_bytes())?;
    }
    Ok(CodexProcessOutcome {
        success: output.status.success(),
        log,
        stderr,
        model_used: Some(model_used),
        exit_status: output.status.code(),
        session_id: None,
    })
}

fn extract_codex_session_id_from_log(log: &str) -> Option<String> {
    for line in log.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(session_id) = find_codex_session_id(&value) {
            return Some(session_id);
        }
    }
    None
}

fn find_codex_session_id(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for key in ["session_id", "sessionId", "conversation_id", "thread_id"] {
                if let Some(session_id) = map
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    return Some(session_id.to_string());
                }
            }
            for (key, nested) in map {
                if key.to_ascii_lowercase().contains("session") {
                    if let Some(session_id) = nested
                        .as_str()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        return Some(session_id.to_string());
                    }
                }
                if let Some(session_id) = find_codex_session_id(nested) {
                    return Some(session_id);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(find_codex_session_id),
        _ => None,
    }
}

fn write_prompt_to_child(stdin: &mut impl Write, prompt: &str) -> Result<()> {
    match stdin.write_all(prompt.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn classify_codex_failure(log: &str) -> String {
    let lower = log.to_ascii_lowercase();
    if lower.contains("timed out after") || lower.contains("timeout: sending signal") {
        "timeout".to_string()
    } else if lower.contains("401 unauthorized") || lower.contains("missing bearer") {
        "auth".to_string()
    } else if lower.contains("rate-limit")
        || lower.contains("rate limit")
        || lower.contains("ratelimit")
        || lower.contains("rate_limit")
        || lower.contains("rate limit exceeded")
        || lower.contains("too many requests")
        || lower.contains("429")
        || lower.contains("quota")
        || lower.contains("usage limit")
        || lower.contains("x-ratelimit")
        || lower.contains("insufficient quota")
    {
        "rate-limit".to_string()
    } else if lower.contains("500 internal server error")
        || lower.contains("failed to connect to websocket")
    {
        "api".to_string()
    } else {
        "execution".to_string()
    }
}

fn timeout_error_summary(log: &str) -> Option<String> {
    (classify_codex_failure(log) == "timeout").then(|| {
        log.lines()
            .rev()
            .find(|line| line.to_ascii_lowercase().contains("timed out after"))
            .map(str::trim)
            .unwrap_or("Codex stage timed out.")
            .to_string()
    })
}

fn should_retry_after_compaction_failure(log: &str) -> bool {
    let lower = log.to_ascii_lowercase();
    lower.contains("compact_remote")
        || (lower.contains("remote compaction failed")
            && (lower.contains("high demand")
                || lower.contains("context window")
                || lower.contains("context_length_exceeded")))
}

fn should_use_spark_for_weak_weekly_budget(
    config: &FixerConfig,
    log: &str,
    fallback_threshold_percent: f64,
) -> bool {
    if !config.patch.spark_fallback_on_rate_limit {
        return false;
    }
    if log.trim().is_empty() {
        return false;
    }
    if fallback_threshold_percent <= 0.0 {
        return false;
    }
    if fallback_threshold_percent >= 100.0 {
        return true;
    }

    if parse_codex_status_weekly_limit_threshold(log, fallback_threshold_percent) {
        return true;
    }

    static WEEKLY_KEYWORD_RE: OnceLock<Regex> = OnceLock::new();
    static PERCENT_RE: OnceLock<Regex> = OnceLock::new();
    static REMAINING_TO_LIMIT_RE: OnceLock<Regex> = OnceLock::new();

    let weekly_keyword_re = WEEKLY_KEYWORD_RE
        .get_or_init(|| Regex::new(r"(?i)(week|weekly|per\s+week|7\s*day|7-day|7d)").unwrap());
    let percent_re = PERCENT_RE.get_or_init(|| Regex::new(r"(?i)(\d+(?:\.\d+)?)\s*%").unwrap());
    let remaining_to_limit_re = REMAINING_TO_LIMIT_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:remaining|left)\s*[:=]?\s*(\d+(?:\.\d+)?)(?:\s*(?:/|of)\s*)(\d+(?:\.\d+)?)",
        )
        .unwrap()
    });

    let lower = log.to_ascii_lowercase();
    for line in lower.lines() {
        if !weekly_keyword_re.is_match(line) {
            continue;
        }

        if let Some(capture) = percent_re.captures(line) {
            if let Some(value_raw) = capture.get(1).and_then(|v| v.as_str().parse::<f64>().ok()) {
                if value_raw <= fallback_threshold_percent {
                    return true;
                }
            }
        }

        if let Some(capture) = remaining_to_limit_re.captures(line) {
            let remaining = capture.get(1).and_then(|v| v.as_str().parse::<f64>().ok());
            let limit = capture.get(2).and_then(|v| v.as_str().parse::<f64>().ok());
            if let (Some(remaining), Some(limit)) = (remaining, limit) {
                if limit > 0.0 && (remaining / limit) * 100.0 <= fallback_threshold_percent {
                    return true;
                }
            }
        }
    }

    false
}

fn parse_codex_status_weekly_limit_threshold(log: &str, fallback_threshold_percent: f64) -> bool {
    if fallback_threshold_percent <= 0.0 {
        return false;
    }
    for value in extract_json_objects(log) {
        if codex_json_has_weekly_headroom_below_threshold(&value, fallback_threshold_percent, false)
        {
            return true;
        }
    }
    false
}

fn extract_json_objects(log: &str) -> Vec<Value> {
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (index, ch) in log.char_indices() {
        if ch == '{' {
            if depth == 0 {
                start = Some(index);
            }
            depth += 1;
        } else if ch == '}' {
            if depth > 0 {
                depth -= 1;
                if depth == 0 {
                    if let Some(start_index) = start {
                        let raw = &log[start_index..=index];
                        if let Ok(value) = serde_json::from_str::<Value>(raw) {
                            objects.push(value);
                        }
                    }
                    start = None;
                }
            }
        }
    }
    objects
}

fn codex_json_has_weekly_headroom_below_threshold(
    value: &Value,
    threshold_percent: f64,
    in_weekly_context: bool,
) -> bool {
    match value {
        Value::Object(map) => {
            let mut remaining = None;
            let mut limit = None;
            let mut weekly_context = in_weekly_context;
            let mut remaining_percent = None;
            for (key, nested) in map {
                let key_lower = key.to_ascii_lowercase();
                let is_weekly_key = is_weekly_context_key(&key_lower);
                if is_weekly_key {
                    weekly_context = true;
                }
                if let Value::String(raw) = nested {
                    if is_weekly_context_hint_key(&key_lower) && is_weekly_duration_hint(raw) {
                        weekly_context = true;
                    }
                    if is_weekly_period_hint_field(key_lower.as_str(), raw) {
                        weekly_context = true;
                    }
                }
                if is_remaining_key(&key_lower) {
                    remaining = parse_f64_from_value(nested);
                    continue;
                }
                if is_limit_key(&key_lower) {
                    limit = parse_f64_from_value(nested);
                    continue;
                }
                if is_remaining_percent_key(&key_lower) {
                    remaining_percent = parse_f64_from_value(nested);
                    continue;
                }
                if key_lower.contains("percent") {
                    if key_lower.contains("remaining") && remaining_percent.is_none() {
                        remaining_percent = parse_f64_from_value(nested);
                    }
                }
            }
            if weekly_context {
                if let Some(raw_percent) = remaining_percent {
                    if raw_percent >= 0.0 && raw_percent <= threshold_percent {
                        return true;
                    }
                }
                if let (Some(remaining), Some(limit)) = (remaining, limit) {
                    if limit > 0.0 {
                        let remaining_percent = (remaining / limit) * 100.0;
                        if remaining_percent <= threshold_percent {
                            return true;
                        }
                    }
                }
            }
            // Second pass: recurse into child objects with the weekly_context flag
            // that may have been set during the first pass above.
            for (key, nested) in map {
                let key_lower = key.to_ascii_lowercase();
                let child_weekly_context = weekly_context || is_weekly_context_key(&key_lower);
                if codex_json_has_weekly_headroom_below_threshold(
                    nested,
                    threshold_percent,
                    child_weekly_context,
                ) {
                    return true;
                }
            }
            false
        }
        Value::Array(values) => values.iter().any(|value| {
            codex_json_has_weekly_headroom_below_threshold(
                value,
                threshold_percent,
                in_weekly_context,
            )
        }),
        _ => false,
    }
}

fn is_weekly_context_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("week") || key == "7d" || key == "weekly" || key == "per_week"
}

fn is_weekly_context_hint_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("period")
        || key.contains("window")
        || key.contains("interval")
        || key == "duration"
}

fn is_weekly_period_hint_field(key: &str, raw: &str) -> bool {
    if !key.contains("period") && !key.contains("duration") && !key.contains("window") {
        return false;
    }
    is_weekly_duration_hint(raw)
}

fn parse_f64_from_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(raw) => parse_f64_string(raw),
        _ => None,
    }
}

fn parse_f64_string(raw: &str) -> Option<f64> {
    raw.trim()
        .trim_end_matches('%')
        .replace(',', "")
        .trim()
        .parse::<f64>()
        .ok()
}

fn is_remaining_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == "remaining" || key == "remaining_requests" || key == "remaining_tokens"
}

fn is_remaining_percent_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == "remaining_percent"
        || key == "remaining_ratio"
        || key == "remaining_pct"
        || key == "remaining_percentage"
        || key == "remaining_ratio_percentage"
}

fn is_limit_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == "limit" || key == "limit_requests" || key == "limit_tokens"
}

fn is_weekly_duration_hint(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.contains("week")
        || value.contains("weekly")
        || value.contains("7d")
        || value.contains("7 day")
        || value.contains("7 days")
        || value.contains("7-day")
        || value.contains("7_days")
}

fn summarize_failure_log(log: &str) -> String {
    let summary = log
        .lines()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    if summary.trim().is_empty() {
        "codex execution failed without additional output".to_string()
    } else {
        summary
    }
}

fn codex_subagent_prompt_hint() -> &'static str {
    "\n\nCodex subagent/fan-out expectation: for any non-trivial investigation, do not keep all checking in the lead context. Proactively spawn bounded leaf subagents for independent source inspection, duplicate/upstream search, implementation sanity checks, and verification while the lead owns integration. Use the newest available mini model for read-only scouts, and use `gpt-5.3-codex-spark` aggressively for tiny coding, test, and verification leaves even when the lead model is `gpt-5.6-luna`. Pass model names explicitly when spawning. Keep subagents as leaves: tell them not to spawn their own agents, not to run recursive `codex review`, not to perform public/external/destructive actions, and not to duplicate the same live-state operation. Merge their evidence into the final patch/report instead of merely saying a subagent looked."
}

fn build_prompt(
    opportunity: &OpportunityRecord,
    evidence_path: &std::path::Path,
    workspace: &PreparedWorkspace,
    prior_patch_context: Option<&PriorPatchContext>,
    config: &FixerConfig,
) -> String {
    let extra = config.patch.extra_instructions.as_deref().unwrap_or(
        "Keep the patch narrowly scoped, validate locally, and explain any uncertainty.",
    );
    let investigation_hint = investigation_prompt_hint(opportunity);
    let prior_patch_hint = prior_patch_context
        .map(|context| {
            let version = context
                .fixer_version
                .as_deref()
                .map(|value| format!("It was generated by Fixer `{value}`."))
                .unwrap_or_else(|| {
                    "It was generated by an older or legacy Fixer version.".to_string()
                });
            let patch_path = context
                .patch_path
                .as_ref()
                .map(|path| format!("\n- Prior patch: `{}`", path.display()))
                .unwrap_or_default();
            let session_path = context
                .session_path
                .as_ref()
                .map(|path| format!("\n- Prior published session: `{}`", path.display()))
                .unwrap_or_default();
            let source_mapping_hint = if context.needs_source_mapping {
                " The prior attempt retained a diff but did not identify real git add paths. Do not discard that patch: find or reacquire the correct upstream git/source tree, map the diff onto real repo-relative source paths, and only return `## Git Add Paths: None` if the retained diff is proven non-source or unsafe after that mapping attempt."
            } else {
                ""
            };
            let public_diff_cleanup_hint = if context.needs_public_diff_cleanup {
                " The prior attempt retained only generated, cache, or build-output paths in its public diff. Do not treat that as a successful patch and do not merely go silent: reacquire or clean the workspace, map the intended source change onto real repo-relative source/test files, and return a source diff only if such a patch remains valid after that cleanup."
            } else {
                ""
            };
            format!(
                "\n\nA previous Fixer patch attempt already exists for this issue. {version} Review that patch before changing code, improve it instead of starting blind, and clean up anything awkward or underexplained. In particular, remove avoidable `goto`, tighten the explanation of what the patch is doing, and make the resulting diff feel ready for upstream git review.{source_mapping_hint}{public_diff_cleanup_hint}{patch_path}{session_path}"
            )
        })
        .unwrap_or_default();
    let validation_hint = investigation_validation_hint(opportunity, workspace);
    let build_validation_hint = workspace_build_validation_hint(workspace);
    let upstream_style_hint = upstream_style_prompt_hint(workspace);
    let subagent_hint = codex_subagent_prompt_hint();
    format!(
        "You are working on a bounded fixer proposal.\n\nRead the evidence bundle at `{}`. The prepared workspace is `{}` and it was acquired via `{}`. Produce the smallest reasonable patch for the target repository, keep the change upstreamable, prefer the clearest control flow available, and do not keep avoidable `goto` when a simpler structure would read better. Before introducing new file, process, allocation, locking, networking, or platform APIs, inspect nearby code and project contribution docs for existing helpers or compatibility wrappers and use those local patterns unless you can explain why they do not fit. Validate from a reproducible workspace-root entrypoint before falling back to focused leaf commands; if a build or test cannot run, report the exact command, the exact blocker, and any narrower check you ran instead. During validation, also try one bounded independent reproduction of the collected failure signal when it is safe and cheap, such as a failing test, smoke command, perf/strace comparison, or before/after runtime check. Only use `reproduced` if that command or test actually reproduced the failure; otherwise keep `observed` and report the reproduction blocker. The final explanation must connect the observed issue evidence to the actual code change, not just paraphrase the diff. Write like a maintainer is going to read the patch mail cold: explain the bug in plain language, define subsystem-specific jargon the first time you need it, and make the causal story obvious. Explicitly classify evidence confidence as `reproduced`, `observed`, or `inferred`: `reproduced` means you reproduced the failure locally; `observed` means Fixer has direct crash/log/trace evidence but you did not independently reproduce it; `inferred` means the source patch is not pull-request-ready, so do not leave a source diff unless you first gather stronger observed/reproduced evidence; otherwise return a no-patch diagnosis/report. For any source-changing `observed` patch, say explicitly in `## Issue Connection` that the failure was observed by Fixer and not independently reproduced. Security-sensitive areas such as authentication, authorization, credentials, cryptography, sandboxing, permissions, and timing/throttling behavior need reproduced evidence plus explicit security-impact analysis before leaving a source diff; otherwise return a no-patch diagnosis/report for human review. If you introduce non-obvious state translation, index remapping, or backend split logic, add a short source comment that explains the invariant being preserved.{}{}{}{}{}{} \n\n{}\n\n{}",
        evidence_path.display(),
        workspace.repo_root.display(),
        workspace.source_kind,
        investigation_hint,
        prior_patch_hint,
        validation_hint,
        build_validation_hint,
        upstream_style_hint,
        subagent_hint,
        extra,
        patch_response_contract(),
    )
}

fn build_plan_prompt(
    subsystem: Option<&str>,
    evidence_path: &Path,
    workspace: &PreparedWorkspace,
    source_workspace_root: Option<&Path>,
) -> String {
    let source_hint = source_workspace_root
        .map(|path| {
            format!(
                " The original pre-edit snapshot is available at `{}` if you need to inspect it.",
                path.display()
            )
        })
        .unwrap_or_default();
    let investigation_focus = investigation_plan_focus_hint(subsystem);
    let validation_hint = plan_validation_hint(subsystem, workspace);
    let build_validation_hint = workspace_build_validation_hint(workspace);
    let upstream_style_hint = upstream_style_prompt_hint(workspace);
    let subagent_hint = codex_subagent_prompt_hint();
    format!(
        "You are planning a fixer patch before any edits happen.\n\nRead the evidence bundle at `{}`. The prepared workspace is `{}` and it was acquired via `{}`.{}{}{}{}{}{} Inspect the relevant code, nearby callers, project contribution docs, and local helper/compat APIs, but do not edit files in this pass.\n\nReturn a short markdown plan with these exact sections:\n\n## Problem\n## Evidence Confidence\n## Proposed Subject\n## Patch Plan\n## Risks\n## Validation\n\nClassify `## Evidence Confidence` as exactly one of `reproduced`, `observed`, or `inferred`. Use `inferred` only for a no-patch diagnosis/report plan unless you can name the extra evidence you will collect before editing; inferred source patches are blocked by Fixer because they are not pull-request-ready. For `observed` source-patch plans, plan to say in the final `## Issue Connection` that the failure was observed by Fixer and not independently reproduced. If the plan touches authentication, authorization, credentials, cryptography, sandboxing, permissions, timing/throttling behavior, or PostgreSQL database-core behavior such as dynamic library resolution, extension loading, transaction semantics, locking, planner/executor behavior, catalog changes, or storage changes, treat it as high-risk: do not plan a source patch unless validation can reproduce the behavior and analyze the semantic impact; otherwise plan a no-patch diagnosis/report. The plan must explain how the proposed code change addresses the observed issue evidence, call out any prior Fixer patch that should be improved or replaced, reject awkward control flow such as avoidable `goto` if there is a cleaner bounded alternative, name any local helper APIs or maintainer conventions the patch should follow, and keep the intended maintainer-facing explanation clear enough that someone unfamiliar with the local complaint wording can still follow the fix. In `## Validation`, name the reproducible configure/build/test entrypoint you will try from the workspace root before any focused leaf compile or smoke check, and include one bounded independent reproduction attempt for the collected failure signal when it is safe and cheap. Do not plan to claim `reproduced` unless that reproduction command or test can actually show the failure.",
        evidence_path.display(),
        workspace.repo_root.display(),
        workspace.source_kind,
        source_hint,
        investigation_focus,
        validation_hint,
        build_validation_hint,
        upstream_style_hint,
        subagent_hint,
    )
}

fn build_patch_prompt_with_plan(patch_prompt: &str, plan_output_path: &Path) -> String {
    format!(
        "{}\n\nBefore editing, read the plan at `{}` and follow it unless the code proves part of it wrong. If you change course, say so explicitly in the final write-up instead of silently drifting from the plan.",
        patch_prompt,
        plan_output_path.display()
    )
}

fn build_compact_patch_retry_prompt(base_patch_prompt: &str) -> String {
    format!(
        "{base_patch_prompt}\n\nWorkflow note: A previous patch pass failed during Codex remote compaction under high demand. Re-run this patch pass from a fresh context, keep the explanation concise, and avoid rehashing long evidence verbatim."
    )
}

fn upstream_style_prompt_hint(workspace: &PreparedWorkspace) -> String {
    let mut hint = String::from(
        "\n\nUpstream-style expectation: before planning or editing, check for contribution/style docs (`CONTRIBUTING`, `HACKING`, `README-hacking`, `README.md`, `docs/`, `dev-docs/`) and scan the touched subsystem for local helpers. If the project has wrappers for file IO, path-relative IO, process spawning, memory allocation, logging, locking, or platform compatibility, prefer those wrappers over generic libc/std APIs. For public upstream review, prepare the final patch against the upstream default integration branch, usually `master` or `main`; use installed or stable source trees for reproduction/backport validation, not as the default merge-request base unless the contribution docs explicitly say to target a stable branch. Do not invent a reproducer or user-visible failure that is not in the evidence bundle; if the evidence is profiler-only or indirect, describe it as a targeted mitigation or stop with a diagnosis instead of presenting a speculative patch as a confirmed bug fix. In the plan and final validation, name any such helper, convention, branch-base choice, or evidence limit you found, or say that no relevant local helper was found.",
    );
    if let Some(package) = workspace
        .source_package
        .as_deref()
        .or(workspace.package_name.as_deref())
    {
        hint.push_str(&format!(
            " Treat this as a `{package}` upstream patch, not just a Debian-local workaround."
        ));
    }
    if workspace
        .homepage
        .as_deref()
        .is_some_and(|homepage| homepage.contains("invent.kde.org"))
    {
        hint.push_str(
            " This appears to be a KDE project; prefer KDE Invent/GitLab contribution flow over GitHub mirrors.",
        );
    }
    hint
}

fn workspace_build_validation_hint(workspace: &PreparedWorkspace) -> String {
    let root = &workspace.repo_root;
    let mut candidates = Vec::new();
    if root.join("autogen.sh").is_file() && root.join("configure.ac").is_file() {
        candidates.push("`./autogen.sh && ./configure && make`");
    } else if root.join("configure").is_file() {
        candidates.push("`./configure && make`");
    } else if root.join("configure.ac").is_file() {
        candidates.push("`autoreconf -fi && ./configure && make`");
    }
    if root.join("meson.build").is_file() {
        candidates.push(
            "`meson setup build-fix && meson compile -C build-fix && meson test -C build-fix`",
        );
    }
    if root.join("CMakeLists.txt").is_file() {
        candidates
            .push("`cmake -S . -B build-fix -G Ninja && cmake --build build-fix && ctest --test-dir build-fix --output-on-failure`");
    }
    if root.join("Configure").is_file() && root.join("Porting").is_dir() && root.join("t").is_dir()
    {
        candidates.push("`./Configure -des -Dusedevel && make -j2 && make test_harness`");
    }
    if root.join("Cargo.toml").is_file() {
        candidates.push("`cargo test`");
    }
    if root.join("Makefile").is_file() || root.join("GNUmakefile").is_file() {
        candidates.push("`make` and, if available, `make check`");
    }
    if candidates.is_empty() {
        return String::new();
    }
    format!(
        "\n\nValidation expectation: try the project-level build/test entrypoint from the workspace root before reporting only a focused leaf compile. Detected candidate(s): {}. If the project-level command fails because dependencies or generated files are missing, include the exact command and failure reason in `## Validation`, then run the narrowest relevant compile/test that is still reproducible from a clean checkout.",
        candidates.join(", ")
    )
}

fn investigation_subsystem(opportunity: &OpportunityRecord) -> Option<&str> {
    opportunity
        .evidence
        .get("details")
        .and_then(|details| details.get("subsystem"))
        .and_then(Value::as_str)
}

fn investigation_subsystem_from_bundle(evidence_path: &Path) -> Option<String> {
    let raw = fs::read(evidence_path).ok()?;
    let evidence = serde_json::from_slice::<Value>(&raw).ok()?;
    evidence
        .get("opportunity")
        .and_then(|value| value.get("evidence"))
        .and_then(|value| value.get("details"))
        .and_then(|value| value.get("subsystem"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn extract_patch_labeled_line(text: &str, prefix: &str) -> Option<String> {
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix(prefix)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
    })
}

fn extract_patch_markdown_section_raw(text: &str, heading: &str) -> Option<String> {
    let mut in_section = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(current_heading) = line.strip_prefix("## ") {
            let current_heading = current_heading.trim();
            if in_section {
                break;
            }
            if current_heading == heading {
                in_section = true;
            }
            continue;
        }
        if in_section {
            lines.push(line);
        }
    }
    let content = lines.join("\n");
    (!content.trim().is_empty()).then(|| content.trim().to_string())
}

fn sentence_count(text: &str) -> usize {
    text.split(['.', '!', '?'])
        .map(str::trim)
        .filter(|fragment| !fragment.is_empty())
        .count()
}

fn patch_explanation_quality_failure(
    authoring_response: &str,
    subsystem: Option<&str>,
) -> Option<String> {
    let response = latest_patch_authoring_response(authoring_response)
        .unwrap_or_else(|| authoring_response.trim().to_string());
    if response.is_empty() {
        return Some(
            "Patch authoring response is empty, so Fixer cannot publish a clear maintainer-facing explanation."
                .to_string(),
        );
    }
    if extract_patch_labeled_line(&response, "Subject:").is_none() {
        return Some(
            "Patch explanation is missing the `Subject:` line, so it is not ready to publish as maintainer-facing patch mail."
                .to_string(),
        );
    }
    let commit_message = extract_patch_markdown_section_raw(&response, "Commit Message")?;
    let issue_connection = extract_patch_markdown_section_raw(&response, "Issue Connection")?;
    let validation =
        extract_patch_markdown_section_raw(&response, "Validation").unwrap_or_default();
    if let Some(error) =
        evidence_confidence_quality_failure(&response, &issue_connection, &validation)
    {
        return Some(error);
    }
    let commit_lower = commit_message.to_ascii_lowercase();
    let issue_lower = issue_connection.to_ascii_lowercase();

    let has_change_language = [
        "fix", "keep", "preserve", "update", "change", "rebuild", "track", "remember", "avoid",
        "restore",
    ]
    .iter()
    .any(|needle| commit_lower.contains(needle) || issue_lower.contains(needle));
    let has_effect_language = [
        "expected effect",
        "this should",
        "should reduce",
        "should prevent",
        "should avoid",
        "should keep",
        "so that",
        "this keeps",
        "this prevents",
        "this avoids",
        "this restores",
        "which means",
        "so the",
        "so users",
        "so it",
    ]
    .iter()
    .any(|needle| issue_lower.contains(needle));
    let has_symptom_language = [
        "issue",
        "problem",
        "bug",
        "symptom",
        "user",
        "reported",
        "observed",
        "complaint",
        "layout",
        "switch",
        "hang",
        "loop",
        "crash",
    ]
    .iter()
    .any(|needle| issue_lower.contains(needle));

    if commit_message.trim().len() < 40 || sentence_count(&issue_connection) < 2 {
        return Some("Patch explanation is too thin for maintainers: `## Commit Message` must explain the change plainly, and `## Issue Connection` must spell out the symptom, cause, change, and effect in at least two readable sentences.".to_string());
    }
    if !(has_change_language && has_effect_language && has_symptom_language) {
        return Some("Patch explanation is incomplete for maintainers: it should clearly describe the user-visible symptom, the code-level cause, the change that was made, and the effect of that change, instead of assuming the reader already knows the local context.".to_string());
    }
    if matches!(subsystem, Some("desktop-input-config")) {
        let uses_xkb = issue_lower.contains("xkb");
        let explains_xkb = issue_lower.contains("keyboard backend")
            || issue_lower.contains("live layout")
            || issue_lower.contains("configured layout")
            || issue_lower.contains("saved layout")
            || issue_lower.contains("temporary");
        let opaque_keyboard_terms = [
            "logical layout",
            "runtime xkb list",
            "transient spare-layout runtime shuffle",
            "xkb 2-layout shuffle",
        ];
        if (uses_xkb && !explains_xkb)
            || opaque_keyboard_terms
                .iter()
                .any(|needle| issue_lower.contains(needle))
        {
            return Some("Desktop-input-config explanation is still too jargon-heavy: define XKB- or layout-order terms in plain language so a maintainer can understand what is saved, what is live, and how the patch keeps them aligned.".to_string());
        }
    }

    None
}

fn evidence_confidence_quality_failure(
    response: &str,
    issue_connection: &str,
    validation: &str,
) -> Option<String> {
    let Some(confidence_raw) = extract_patch_markdown_section_raw(response, "Evidence Confidence")
        .or_else(|| extract_patch_markdown_section_raw(response, "Confidence"))
    else {
        return Some("Patch explanation is missing `## Evidence Confidence`. Add exactly one of `reproduced`, `observed`, or `inferred` so maintainers can tell how strong the evidence is before reading the patch.".to_string());
    };
    let confidence = confidence_raw
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('`')
        .trim_start_matches("- ")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let allowed = ["reproduced", "observed", "inferred"];
    if !allowed.contains(&confidence.as_str()) {
        return Some(
            "`## Evidence Confidence` must be exactly one of `reproduced`, `observed`, or `inferred` so maintainers can tell whether Fixer actually reproduced the failure, observed it directly, or only inferred a mitigation."
                .to_string(),
        );
    }

    let issue_lower = issue_connection.to_ascii_lowercase();
    let validation_lower = validation.to_ascii_lowercase();
    let has_source_changes = response_lists_source_changes(response);
    if has_source_changes
        && confidence != "reproduced"
        && response_has_security_sensitive_patch_surface(response, issue_connection)
    {
        return Some("Security-sensitive source patches touching authentication, authorization, credentials, cryptography, sandboxing, permissions, or timing/throttling behavior must not be marked pull-request-ready from observed-only or inferred evidence. Reproduce the behavior and include security-impact analysis, or publish a no-patch diagnosis/report for human review.".to_string());
    }
    if confidence == "reproduced" {
        // What backs a `reproduced` claim is a named reproducer with its result,
        // and `## Validation` is where a command and its before/after belong. The
        // guard used to demand the word in `## Issue Connection` as well, which
        // failed write-ups that had done the work: a gpt-5.6-luna sshpass patch
        // listed the crashing command, both exit statuses and a negative control,
        // and was rejected for narrating the crash without repeating "reproduced".
        // The Issue Connection still has to name the symptom -- that is checked
        // below for every patch, reproduced or not.
        if !validation_names_reproduction(&validation_lower) {
            return Some("`## Evidence Confidence` says `reproduced`, but `## Validation` does not name the concrete reproduction command/test and result. Add the reproducer evidence there or lower confidence to `observed`/`inferred`.".to_string());
        }
    }

    if confidence == "observed" {
        let observed_markers = [
            "observed", "coredump", "stack", "trace", "journal", "log", "crash", "sample",
        ];
        if !observed_markers
            .iter()
            .any(|marker| issue_lower.contains(marker))
        {
            return Some("`## Evidence Confidence` says `observed`, but `## Issue Connection` does not name the direct evidence such as a coredump, stack trace, journal line, or captured runtime trace.".to_string());
        }
        if issue_lower.contains("reproduced")
            && !observed_response_has_reproduction_caveat(&issue_lower)
        {
            return Some("Observed-only patches must not imply an independently reproduced failure. Say explicitly that the failure was observed by Fixer and not independently reproduced, or provide the reproduced command/test and use `reproduced`.".to_string());
        }
        if has_source_changes && !observed_response_has_reproduction_caveat(&issue_lower) {
            return Some("Observed source patches must say explicitly that the failure was observed by Fixer and not independently reproduced, or provide the reproduced command/test and use `reproduced`.".to_string());
        }
    }

    if confidence == "inferred" && has_source_changes {
        return Some("`## Evidence Confidence` is `inferred`, so Fixer must not mark this source-changing patch as pull-request-ready. Convert it into a diagnosis/report or gather direct observed/reproduced evidence first.".to_string());
    }

    None
}

fn observed_response_has_reproduction_caveat(issue_lower: &str) -> bool {
    issue_lower.contains("not reproduced")
        || issue_lower.contains("not independently reproduced")
        || issue_lower.contains("did not independently reproduce")
        || issue_lower.contains("didn't independently reproduce")
}

fn response_has_security_sensitive_patch_surface(response: &str, issue_connection: &str) -> bool {
    let issue_lower = issue_connection.to_ascii_lowercase();
    let commit_lower = extract_patch_markdown_section_raw(response, "Commit Message")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let security_text = security_sensitive_scan_text(&format!("{commit_lower}\n{issue_lower}"));
    let changed_paths = sanitize_git_add_paths(&extract_git_add_paths_from_response(response));
    let has_sensitive_path = changed_paths.iter().any(|path| {
        let path = path.to_ascii_lowercase();
        path.split(['/', '-', '_', '.']).any(|component| {
            matches!(
                component,
                "auth"
                    | "auth2"
                    | "authn"
                    | "authz"
                    | "login"
                    | "passwd"
                    | "password"
                    | "credential"
                    | "credentials"
                    | "secret"
                    | "crypto"
                    | "crypt"
                    | "tls"
                    | "ssl"
                    | "pam"
                    | "sandbox"
                    | "seccomp"
                    | "apparmor"
                    | "permission"
                    | "permissions"
                    | "privilege"
                    | "privileges"
            )
        })
    });
    let has_sensitive_text = [
        "authentication",
        "authorization",
        "failed-auth",
        "failed authentication",
        "login",
        "password",
        "credential",
        "secret",
        "timing secret",
        "cryptograph",
        "sandboxing",
        "seccomp",
        "apparmor",
        "permission",
        "privilege",
    ]
    .iter()
    .any(|marker| security_text.contains(marker));
    let has_timing_or_throttle_text = [
        "timing",
        "delay",
        "throttle",
        "rate limit",
        "ratelimit",
        "brute force",
        "bruteforce",
        "enumeration",
        "failed-authentication",
        "failed authentication",
        "failed login",
    ]
    .iter()
    .any(|marker| security_text.contains(marker));

    has_sensitive_text || (has_sensitive_path && has_timing_or_throttle_text)
}

fn security_sensitive_scan_text(text: &str) -> String {
    text.lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            let marker_index = ["security impact:", "security-impact:", "security note:"]
                .iter()
                .filter_map(|marker| lower.find(marker))
                .min();
            marker_index.map(|index| &line[..index]).unwrap_or(line)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn validation_names_reproduction(validation_lower: &str) -> bool {
    let reproduction_terms = [
        // "reproduc" on purpose: the authoring prompt asks for the
        // "independent reproduction command", and that noun matched none of
        // the past-tense spellings, so a patch that named its reproducer and
        // its exit code was rejected for wording.
        "reproduc",
        "failing command",
        "failing test",
        "before/after",
        "before and after",
        "confirmed the failure",
        "confirmed failure",
        "repro command",
    ];
    reproduction_terms
        .iter()
        .any(|marker| validation_lower.contains(marker))
}

fn response_lists_source_changes(response: &str) -> bool {
    extract_git_add_paths_from_response(response)
        .into_iter()
        .map(|path| {
            path.trim()
                .trim_matches('`')
                .trim_start_matches("- ")
                .trim()
                .to_ascii_lowercase()
        })
        .any(|path| {
            !path.is_empty() && !matches!(path.as_str(), "none" | "(none)" | "no changes" | "n/a")
        })
}

fn desktop_input_config_semantic_failure(
    authoring_response: &str,
    current_changed_paths: &[String],
) -> Option<String> {
    let response = latest_patch_authoring_response(authoring_response)
        .unwrap_or_else(|| authoring_response.trim().to_string());
    if response.is_empty() {
        return None;
    }
    let normalized = response.to_ascii_lowercase();
    let changed_paths = sanitize_git_add_paths(
        &current_changed_paths
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    );

    let feature_removal_markers = [
        "avoid exporting a dead layout switcher",
        "stop advertising",
        "no longer registering the d-bus layout service",
        "no longer register",
        "does not advertise an interactive",
        "keep the keyboard daemon's x11 availability check",
        "removing the wayland-only static-layout fallback",
        "the daemon now caches x11/xkb availability",
    ];
    let runtime_stub_markers = [
        "current layout was always synthetic",
        "mutating methods were no-ops",
        "could not actually change anything",
        "static config state",
        "synthetic",
        "no-op",
        "inert methods",
    ];
    let switching_fix_markers = [
        "setlayout",
        "getlayoutslist",
        "layoutloopcount",
        "spare layout",
        "spare-layout",
        "caps lock",
        "legacy xkb",
        "shortcuthelper",
        "switching.qml",
        "keyboard_config.cpp",
        "layout loop",
    ];
    let daemon_only_paths = !changed_paths.is_empty()
        && changed_paths.iter().all(|path| {
            matches!(
                path.as_str(),
                "kcms/keyboard/keyboard_daemon.cpp" | "kcms/keyboard/keyboard_daemon.h"
            )
        });
    let removes_surface = feature_removal_markers
        .iter()
        .any(|marker| normalized.contains(marker));
    let admits_stubbed_runtime = runtime_stub_markers
        .iter()
        .any(|marker| normalized.contains(marker));
    let addresses_switching_logic = switching_fix_markers
        .iter()
        .any(|marker| normalized.contains(marker));

    if (removes_surface || admits_stubbed_runtime)
        && daemon_only_paths
        && !addresses_switching_logic
    {
        return Some("Desktop-input-config patch regressed into a narrower non-fix: it changes only the keyboard daemon surface and explains the result in terms of hiding, unregistering, or deadening the interactive switcher instead of fixing the reported switching behavior. For this subsystem, that must not be marked ready; either land a real behavioral fix in the switching path or return triage/report output.".to_string());
    }

    None
}

fn desktop_graphics_session_semantic_failure(
    authoring_response: &str,
    current_changed_paths: &[String],
) -> Option<String> {
    let response = latest_patch_authoring_response(authoring_response)
        .unwrap_or_else(|| authoring_response.trim().to_string());
    if response.is_empty() {
        return None;
    }
    let normalized = response.to_ascii_lowercase();
    let changed_paths = sanitize_git_add_paths(
        &current_changed_paths
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    );
    if changed_paths.is_empty() {
        return None;
    }

    let touches_runtime_source = changed_paths.iter().any(|path| {
        path.starts_with("src/")
            || path.starts_with("autotests/")
            || path.starts_with("plugins/")
            || path.starts_with("backends/")
    });
    let touches_graphics_path = changed_paths.iter().any(|path| {
        path.starts_with("src/backends/")
            || path.starts_with("src/compositor")
            || path.starts_with("src/output")
            || path.starts_with("src/workspace")
            || path.starts_with("autotests/drm/")
            || path.starts_with("autotests/integration/")
    });
    let packaging_only = changed_paths
        .iter()
        .all(|path| path.starts_with("debian/") || path == "debian/changelog");
    let metadata_retarget_markers = [
        "packaging metadata only",
        "rename the debian patch",
        "rename the downstream patch",
        "changelog",
        "debian patch",
        "debian metadata",
        "patch name",
        "series points",
    ];
    let looks_like_packaging_cleanup = metadata_retarget_markers
        .iter()
        .any(|marker| normalized.contains(marker));
    let session_fd_markers = [
        "qdbusunixfiledescriptor",
        "sleep inhibitor",
        "delaysleep",
        "openrestricted",
        "consolekit",
        "logind",
        "dbus-owned",
        "file descriptor",
        "fd_cloexec",
    ];
    let looks_like_session_fd_detour = session_fd_markers
        .iter()
        .any(|marker| normalized.contains(marker));

    if !touches_runtime_source && (packaging_only || looks_like_packaging_cleanup) {
        return Some("Desktop-graphics-session patch regressed into packaging cleanup instead of a runtime graphics/session fix. For this subsystem, a proposal must stay anchored to the implicated source-level DRM/compositor/output path when that code is present in the workspace; Debian patch renames, series edits, or changelog-only churn are not an acceptable substitute.".to_string());
    }

    if !touches_graphics_path && looks_like_session_fd_detour {
        return Some("Desktop-graphics-session patch drifted into an unrelated session/DBus file-descriptor cleanup without touching graphics/output code. For this subsystem, when the workspace contains DRM/compositor/output sources, proposals must stay anchored to the graphics-session runtime path implicated by the evidence instead of retargeting to a broader session helper refactor.".to_string());
    }

    None
}

fn apparmor_policy_patch_quality_failure(
    authoring_response: &str,
    workspace_root: &Path,
    current_changed_paths: &[String],
) -> Option<String> {
    let response = latest_patch_authoring_response(authoring_response)
        .unwrap_or_else(|| authoring_response.trim().to_string());
    let response_lower = response.to_ascii_lowercase();
    let confidence = response_evidence_confidence(&response);
    let changed_paths = sanitize_git_add_paths(
        &current_changed_paths
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    );
    if changed_paths.is_empty() {
        return None;
    }

    for path in changed_paths
        .iter()
        .filter(|path| is_apparmor_profile_source_path(path))
    {
        let profile_path = workspace_root.join(path);
        let content = read_text(&profile_path).unwrap_or_default();
        let new_profile = apparmor_profile_path_is_new(workspace_root, path);
        if new_profile
            && apparmor_profile_has_author_header(&content)
            && !apparmor_response_mentions_profile_provenance(&response_lower)
        {
            return Some(format!(
                "New AppArmor profile `{path}` contains an `Author:` header, but the patch explanation does not say where that authorship came from. For new policy files, either preserve a documented existing upstream/installed profile header and mention that provenance, or omit/infer no author instead of copying stale boilerplate into a public patch."
            ));
        }

        if apparmor_profile_adds_root_read(workspace_root, path, &content)
            && confidence.as_deref() != Some("reproduced")
        {
            return Some(format!(
                "AppArmor profile `{path}` grants read access to the root directory (`/ r,`) without reproduced evidence. Root-directory grants are broad enough that Fixer must first reproduce the confined command or collect a direct trace showing the access is normal for the program; otherwise publish a diagnosis/report or investigate whether the confined program should avoid opening `/`."
            ));
        }
    }

    None
}

fn response_evidence_confidence(response: &str) -> Option<String> {
    extract_patch_markdown_section_raw(response, "Evidence Confidence")
        .or_else(|| extract_patch_markdown_section_raw(response, "Confidence"))
        .and_then(|raw| {
            raw.lines()
                .next()
                .map(str::trim)
                .map(|value| value.trim_matches('`').trim_start_matches("- ").trim())
                .map(|value| value.trim_end_matches('.').to_ascii_lowercase())
                .filter(|value| !value.is_empty())
        })
}

fn is_apparmor_profile_source_path(path: &str) -> bool {
    (path.starts_with("profiles/apparmor.d/") || path.starts_with("etc/apparmor.d/"))
        && !path.contains("/abstractions/")
        && !path.contains("/tunables/")
        && !path.contains("/abi/")
        && !path.ends_with(".md")
}

fn apparmor_profile_path_is_new(workspace_root: &Path, path: &str) -> bool {
    let Ok(output) = command_run_in_dir_with_timeout(
        "git",
        &["status", "--porcelain", "--", path],
        workspace_root,
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    ) else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.starts_with("?? ") || line.starts_with("A ") || line.starts_with("AM "))
}

fn apparmor_profile_has_author_header(content: &str) -> bool {
    content.lines().any(|line| {
        line.trim_start_matches(['#', ' ', '\t'])
            .trim_start()
            .starts_with("Author:")
    })
}

fn apparmor_response_mentions_profile_provenance(response_lower: &str) -> bool {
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

fn apparmor_profile_adds_root_read(workspace_root: &Path, path: &str, content: &str) -> bool {
    if apparmor_profile_path_is_new(workspace_root, path) {
        return content.lines().any(apparmor_profile_line_is_root_read_rule);
    }
    let Ok(output) = command_run_in_dir_with_timeout(
        "git",
        &["diff", "--unified=0", "--", path],
        workspace_root,
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    ) else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        line.strip_prefix('+')
            .filter(|added| !added.starts_with("++"))
            .is_some_and(apparmor_profile_line_is_root_read_rule)
    })
}

fn apparmor_profile_line_is_root_read_rule(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed
        .strip_prefix('/')
        .is_some_and(|rest| rest.trim_start().starts_with("r,"))
}

#[derive(Debug, Clone, Copy)]
struct ProjectValidationCommand {
    display: &'static str,
    kind: ProjectValidationCommandKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectValidationCommandKind {
    Autogen,
    Configure,
    Autoreconf,
    Meson,
    Cmake,
    Perl,
    Cargo,
    Make,
}

fn workspace_project_validation_commands(workspace_root: &Path) -> Vec<ProjectValidationCommand> {
    let mut candidates = Vec::new();
    if workspace_root.join("autogen.sh").is_file() && workspace_root.join("configure.ac").is_file()
    {
        candidates.push(ProjectValidationCommand {
            display: "`./autogen.sh && ./configure && make`",
            kind: ProjectValidationCommandKind::Autogen,
        });
    } else if workspace_root.join("configure").is_file() {
        candidates.push(ProjectValidationCommand {
            display: "`./configure && make`",
            kind: ProjectValidationCommandKind::Configure,
        });
    } else if workspace_root.join("configure.ac").is_file() {
        candidates.push(ProjectValidationCommand {
            display: "`autoreconf -fi && ./configure && make`",
            kind: ProjectValidationCommandKind::Autoreconf,
        });
    }
    if workspace_root.join("meson.build").is_file() {
        candidates.push(ProjectValidationCommand {
            display:
                "`meson setup build-fix && meson compile -C build-fix && meson test -C build-fix`",
            kind: ProjectValidationCommandKind::Meson,
        });
    }
    if workspace_root.join("CMakeLists.txt").is_file() {
        candidates.push(ProjectValidationCommand {
            display:
                "`cmake -S . -B build-fix -G Ninja && cmake --build build-fix && ctest --test-dir build-fix --output-on-failure`",
            kind: ProjectValidationCommandKind::Cmake,
        });
    }
    if workspace_root.join("Configure").is_file()
        && workspace_root.join("Porting").is_dir()
        && workspace_root.join("t").is_dir()
    {
        candidates.push(ProjectValidationCommand {
            display: "`./Configure -des -Dusedevel && make -j2 && make test_harness`",
            kind: ProjectValidationCommandKind::Perl,
        });
    }
    if workspace_root.join("Cargo.toml").is_file() {
        candidates.push(ProjectValidationCommand {
            display: "`cargo test`",
            kind: ProjectValidationCommandKind::Cargo,
        });
    }
    if workspace_root.join("Makefile").is_file() || workspace_root.join("GNUmakefile").is_file() {
        candidates.push(ProjectValidationCommand {
            display: "`make` and, if available, `make check`",
            kind: ProjectValidationCommandKind::Make,
        });
    }
    candidates
}

fn validation_mentions_project_command(
    validation_lower: &str,
    command: ProjectValidationCommand,
) -> bool {
    let mentions_make = validation_lower.contains("make")
        || validation_lower.contains("ninja")
        || validation_lower.contains("cmake --build");
    match command.kind {
        ProjectValidationCommandKind::Autogen => {
            validation_lower.contains("./autogen.sh")
                && validation_lower.contains("./configure")
                && mentions_make
        }
        ProjectValidationCommandKind::Configure => {
            validation_lower.contains("./configure") && mentions_make
        }
        ProjectValidationCommandKind::Autoreconf => {
            validation_lower.contains("autoreconf")
                && validation_lower.contains("./configure")
                && mentions_make
        }
        ProjectValidationCommandKind::Meson => {
            validation_lower.contains("meson setup")
                && (validation_lower.contains("meson compile")
                    || validation_lower.contains("meson test"))
        }
        ProjectValidationCommandKind::Cmake => {
            (validation_lower.contains("cmake -s")
                || validation_lower.contains("cmake --build")
                || validation_lower.contains("ctest"))
                && (validation_lower.contains("cmake --build")
                    || validation_lower.contains("ctest"))
        }
        ProjectValidationCommandKind::Perl => {
            (validation_lower.contains("./configure") || validation_lower.contains("configure -d"))
                && validation_lower.contains("make")
                && validation_lower.contains("test_harness")
        }
        ProjectValidationCommandKind::Cargo => {
            validation_lower.contains("cargo test") || validation_lower.contains("cargo build")
        }
        ProjectValidationCommandKind::Make => mentions_make,
    }
}

fn patch_validation_quality_failure(
    authoring_response: &str,
    workspace: &PreparedWorkspace,
    current_changed_paths: &[String],
) -> Option<String> {
    let response = latest_patch_authoring_response(authoring_response)
        .unwrap_or_else(|| authoring_response.trim().to_string());
    if response.is_empty() || current_changed_paths.is_empty() {
        return None;
    }
    let validation =
        extract_patch_markdown_section_raw(&response, "Validation").unwrap_or_default();
    let validation_lower = validation.to_ascii_lowercase();
    if validation.trim().is_empty() {
        return Some("Patch validation is missing. A source-changing proposal must either run a reproducible build/test command from the workspace root or state the exact command that failed and the exact local blocker.".to_string());
    }

    let only_diff_check = validation_lower.contains("git diff --check")
        && ![
            "make",
            "ninja",
            "cmake",
            "meson",
            "cargo",
            "pytest",
            "ctest",
            "configure",
            "gcc",
            "clang",
            "dpkg-buildpackage",
        ]
        .iter()
        .any(|marker| validation_lower.contains(marker));
    if only_diff_check {
        return Some("Patch validation only reports `git diff --check`. Formatting is useful, but a source-changing proposal also needs a build/test attempt or a precise explanation of why the project-level build/test command could not run.".to_string());
    }

    let build_candidates = workspace_project_validation_commands(&workspace.repo_root);
    if let Some(perl_candidate) = build_candidates
        .iter()
        .find(|candidate| candidate.kind == ProjectValidationCommandKind::Perl)
    {
        if !validation_mentions_project_command(&validation_lower, *perl_candidate) {
            return Some(format!(
                "Patch validation did not attempt the detected Perl full test suite from the workspace root. Try {}. Focused porting tests, syntax-only checks, smoke tests, plain `make`, or plain `make test` can be useful follow-ups, but they are not a substitute unless `make test_harness` is shown failing with a concrete local blocker.",
                perl_candidate.display
            ));
        }
    }
    if !build_candidates.is_empty()
        && !build_candidates
            .iter()
            .any(|candidate| validation_mentions_project_command(&validation_lower, *candidate))
    {
        let candidate_list = build_candidates
            .iter()
            .map(|candidate| candidate.display)
            .collect::<Vec<_>>()
            .join(", ");
        return Some(format!(
            "Patch validation did not attempt the detected project-level build/test entrypoint from the workspace root. Try one of: {candidate_list}. Focused object builds, syntax-only checks, smoke tests, or Debian package builds can be useful follow-ups, but they are not a substitute unless the project-level command is shown failing with a concrete local blocker."
        ));
    }

    let failure_words = [
        "could not",
        "failed",
        "unable",
        "not installed",
        "missing",
        "no rule to make target",
    ];
    let reports_failure = failure_words
        .iter()
        .any(|marker| validation_lower.contains(marker));
    if reports_failure
        && !validation.contains('`')
        && !validation_lower.contains("command")
        && !validation_lower.contains("because")
    {
        return Some("Patch validation reports that a build/test could not run, but it does not include an exact command and blocker. Make the failure reproducible for maintainers by naming the command and the missing dependency, generated file, or failing step.".to_string());
    }

    None
}

fn investigation_prompt_hint(opportunity: &OpportunityRecord) -> String {
    let base = match investigation_subsystem(opportunity) {
        Some("desktop-input-config") => {
            "\n\nStart by explaining the likely root cause from the collected keyboard-layout configuration evidence, including Plasma `kxkbrc`, shortcut state, loop-count settings, and `/etc/default/keyboard`. Focus on `kcms/keyboard` and closely related keyboard-layout code paths first. Treat the actual user-facing switching behavior as the acceptance criteria: if the complaint mentions spare layouts, Caps Lock switching, or a mismatch between the main shortcut path and legacy XKB options, your patch must preserve an interactive layout switcher and fix that behavior rather than hiding, disabling, or deadening the runtime surface. For Plasma keyboard complaints like this one, inspect `setLayout`, `getLayoutsList`, spare-layout loop handling, and the split between the KGlobalAccel shortcut path and legacy XKB option handling before considering daemon/service-registration changes. Ignore unrelated panel, wallpaper, graphics, and generic desktop-session code unless the evidence explicitly pulls you there. If you cannot land a safe behavioral fix, leave a diagnosis that is strong enough for an upstream bug report instead of shipping a narrower non-fix."
        }
        Some("desktop-graphics-session") => {
            "\n\nTreat this as a graphics/session code fix, not a packaging cleanup task. Start in the source paths implicated by the evidence, such as KWin DRM/backend, compositor, output, or closely related graphics-session tests. Do not pivot to renaming Debian patches, changelog wording, or other packaging-only metadata unless the evidence itself is specifically about packaging breakage. If the prepared source tree already contains the relevant code, stay anchored to that source-level fix path and keep the patch focused on the runtime bug."
        }
        Some("apparmor") => {
            "\n\nFor AppArmor denials, first decide whether the right fix belongs in the profile policy or in the confined program. A denial against `/` is especially suspicious: do not add a root-directory read rule unless you reproduce the confined command or collect direct trace evidence showing that access is normal and intentional for that program. If you add a new profile file, verify its provenance. Do not copy an `Author:` line, stale year, or old copyright header from a different profile unless the file is explicitly derived from that existing upstream or installed profile and you say so in the final explanation."
        }
        _ if supports_process_investigation_report(opportunity) => {
            "\n\nStart by explaining the likely root cause from the collected perf, strace, and /proc evidence. If you cannot land a safe patch, leave a diagnosis that is strong enough for an upstream bug report."
        }
        _ => "",
    };
    let mut hint = base.to_string();
    if interpreter_process_from_opportunity(opportunity).is_some() {
        hint.push_str("\n\nInterpreter process expectation: when the hot process is Python, Perl, shell, Node, Ruby, PHP, Lua, or another interpreter, inspect both the runtime and the script/application entrypoint from `details.interpreter_process`. Prefer the script or application package when evidence points there; do not patch the interpreter runtime merely because the hot binary is `python`, `perl`, `bash`, or similar. Runtime fixes are welcome only after checking the entrypoint and explaining why the runtime mishandles the workload or why running bad code faster/safer is itself the right upstream fix.");
    }
    hint
}

fn investigation_plan_focus_hint(subsystem: Option<&str>) -> String {
    let base = match subsystem {
        Some("desktop-input-config") => {
            " Focus first on keyboard-layout code under `kcms/keyboard` and any directly related keyboard layout UI or daemon helpers. Treat the evidence as a Plasma keyboard configuration/runtime mismatch, not a generic graphics or panel issue. The plan must preserve the affected user-visible feature surface and fix the reported switching semantics; hiding the switcher, disabling the service, or converting runtime APIs into static-config mirrors is a regression, not an acceptable patch."
        }
        Some("desktop-graphics-session") => {
            " Focus first on source-level graphics/session code such as DRM, compositor, outputs, or directly related graphics tests. Do not spend the plan on Debian patch renames, changelog edits, or other packaging-only cleanup unless the evidence explicitly points to packaging metadata as the user-visible failure."
        }
        Some("apparmor") => {
            " Focus first on ownership and causality: determine whether the denial is a missing AppArmor profile permission or an avoidable access by the confined program. For root-directory accesses such as `name=\"/\"`, plan a bounded reproduction or trace before proposing a policy grant. If the plan creates a new profile file, it must say how the profile header and authorship are derived, or plan to omit copied author metadata."
        }
        _ => "",
    };
    let mut hint = base.to_string();
    if matches!(subsystem, Some("runaway-process")) {
        hint.push_str(" For interpreter processes, plan from the script/application entrypoint evidence first and include the runtime only as a second investigation target unless the evidence proves a runtime bug.");
    }
    hint
}

fn interpreter_process_from_opportunity(opportunity: &OpportunityRecord) -> Option<&Value> {
    opportunity
        .evidence
        .get("details")?
        .get("interpreter_process")
        .filter(|value| !value.is_null())
}

fn investigation_validation_hint(
    opportunity: &OpportunityRecord,
    workspace: &PreparedWorkspace,
) -> String {
    match (
        investigation_subsystem(opportunity),
        workspace.package_name.as_deref().or(workspace.source_package.as_deref()),
    ) {
        (Some("desktop-input-config"), Some("plasma-desktop")) => {
            "\n\nValidation expectation: after editing, configure and build the relevant Plasma keyboard targets in this workspace unless your patch makes that impossible. Prefer these commands: `cmake -S . -B build-fix -G Ninja -DBUILD_DOC=OFF`, `cmake --build build-fix --target kded_keyboard -j2`, and `cmake --build build-fix --target kcm_keyboard -j2`. If one step fails, report the exact failing command and why.".to_string()
        }
        _ => String::new(),
    }
}

fn plan_validation_hint(subsystem: Option<&str>, workspace: &PreparedWorkspace) -> String {
    match (
        subsystem,
        workspace.package_name.as_deref().or(workspace.source_package.as_deref()),
    ) {
        (Some("desktop-input-config"), Some("plasma-desktop")) => {
            " In `## Validation`, name the concrete commands you expect to run after editing: `cmake -S . -B build-fix -G Ninja -DBUILD_DOC=OFF`, `cmake --build build-fix --target kded_keyboard -j2`, and `cmake --build build-fix --target kcm_keyboard -j2`.".to_string()
        }
        _ => String::new(),
    }
}

fn build_review_prompt(
    evidence_path: &Path,
    workspace: &PreparedWorkspace,
    source_workspace_root: Option<&Path>,
    latest_patch_output_path: &Path,
    refinement_round: u32,
    current_changed_paths: &[String],
) -> String {
    let source_hint = source_workspace_root
        .map(|path| {
            format!(
                " The original pre-edit snapshot is available at `{}` for diffing.",
                path.display()
            )
        })
        .unwrap_or_default();
    let round_hint = if refinement_round == 0 {
        "Review the first patch pass."
    } else {
        "Review the patch again after the latest refinement."
    };
    let changed_paths_hint = if current_changed_paths.is_empty() {
        String::new()
    } else {
        format!(
            " The workspace currently changes these repo-relative paths: {}. Verify that `## Git Add Paths` matches this exact set and that `## Issue Connection` explains every shipped functional file.",
            current_changed_paths.join(", ")
        )
    };
    let upstream_style_hint = upstream_style_prompt_hint(workspace);
    let build_validation_hint = workspace_build_validation_hint(workspace);
    let subagent_hint = codex_subagent_prompt_hint();
    let subsystem_hint = match investigation_subsystem_from_bundle(evidence_path).as_deref() {
        Some("desktop-input-config") => {
            "\n\nFor `desktop-input-config` patches, also verify semantic correctness: reject any patch that only hides, disables, unregisters, or de-interactivates the keyboard-layout runtime surface instead of fixing the reported behavior. A patch is `fix-needed` if it preserves only static config state, makes current-layout reporting synthetic, turns switching methods into no-ops, or otherwise removes the user-visible switcher path to avoid the original bug."
        }
        Some("desktop-graphics-session") => {
            "\n\nFor `desktop-graphics-session` patches, reject packaging-only answers when the workspace contains the implicated source code. A patch is `fix-needed` if it mainly renames Debian patches, rewrites changelog text, or otherwise changes packaging metadata instead of addressing the runtime graphics/session code path tied to the evidence."
        }
        Some("apparmor") => {
            "\n\nFor `apparmor` patches, verify policy causality and profile provenance. A patch is `fix-needed` if it grants `/ r,` from observed-only evidence without reproducing or tracing the confined command, or if it adds a new profile with an `Author:`/copyright header copied from elsewhere without explaining that provenance."
        }
        _ => "",
    };
    format!(
        "You are reviewing a freshly generated fixer patch.\n\nRead the evidence bundle at `{}`. The prepared workspace is `{}` and it was acquired via `{}`. {}{}{}{}{}{}{} The latest author response is at `{}`. Inspect the current code and changed paths like a strict code reviewer. Focus on correctness, regressions, maintainability, awkward control flow such as avoidable `goto`, missing validation, weak or non-gittable commit message text, and explanations that fail to connect the observed issue evidence to the code change. Also review the maintainer experience: the patch mail should be easy to accept upstream, the user-visible bug should be explained in plain language, subsystem-specific jargon should be defined when first used, and any non-obvious state translation or index remapping in code should have a short explanatory comment. Reject patches that omit `## Evidence Confidence`, use anything other than `reproduced`, `observed`, or `inferred`, or sound more certain than that evidence level allows. Reject patches that claim `reproduced` unless `## Validation` names the concrete reproduction command or test and its result. Reject source patches in security-sensitive areas such as authentication, authorization, credentials, cryptography, sandboxing, permissions, and timing/throttling behavior unless the author reproduced the behavior and explicitly analyzed the security impact of the change; observed-only evidence should become a diagnosis/report, not a PR-ready source diff. Reject patches that invent a reproducer, command line, crash, or user-visible failure not present in the evidence bundle; indirect profiler or strace evidence may justify a cautious mitigation, but the author must say it is indirect instead of presenting it as a confirmed upstream bug. Reject patches that introduce generic libc/std APIs when nearby code or project docs provide a local compat/helper API for the same job, unless the author explicitly justifies the exception. Reject validation that only reports a leaf object/syntax build when a project-level configure/build/test entrypoint exists and was not attempted; if a full build cannot run, the author must show the exact failed command and blocker.\n\nDo not apply code changes in this pass.\n\nReturn a short markdown review report. The first non-empty line must be exactly one of:\n\nRESULT: ok\nRESULT: fix-needed\n\nIf you choose `RESULT: fix-needed`, add a `## Findings` section with concrete, actionable items.",
        evidence_path.display(),
        workspace.repo_root.display(),
        workspace.source_kind,
        round_hint,
        source_hint,
        changed_paths_hint,
        subsystem_hint,
        upstream_style_hint,
        build_validation_hint,
        subagent_hint,
        latest_patch_output_path.display(),
    )
}

fn build_refinement_prompt(
    evidence_path: &Path,
    workspace: &PreparedWorkspace,
    source_workspace_root: Option<&Path>,
    plan_output_path: Option<&Path>,
    latest_patch_output_path: &Path,
    review_output_path: &Path,
    refinement_round: u32,
    current_changed_paths: &[String],
) -> String {
    let source_hint = source_workspace_root
        .map(|path| {
            format!(
                " The original pre-edit snapshot is available at `{}` if you need to compare the current patch against it.",
                path.display()
            )
        })
        .unwrap_or_default();
    let plan_hint = plan_output_path
        .map(|path| {
            format!(
                " Re-read the planning pass at `{}` before editing.",
                path.display()
            )
        })
        .unwrap_or_default();
    let changed_paths_hint = if current_changed_paths.is_empty() {
        String::new()
    } else {
        format!(
            " The workspace currently changes these repo-relative paths: {}. Either keep that exact set synchronized with `## Git Add Paths` and `## Issue Connection`, or revert any unintended file before you answer.",
            current_changed_paths.join(", ")
        )
    };
    let subsystem_hint = match investigation_subsystem_from_bundle(evidence_path).as_deref() {
        Some("desktop-graphics-session") => {
            " For `desktop-graphics-session`, stay on the runtime graphics/session fix path. If the review points out a correctness bug in the source patch, refine that source patch; do not sidestep into Debian patch renames, changelog edits, or other packaging-only metadata churn unless the review explicitly says the bug is in packaging."
        }
        Some("apparmor") => {
            " For `apparmor`, address review findings by proving policy causality or narrowing/removing the policy change. Do not paper over a suspicious `/` access with a broad profile grant, and do not keep copied author/copyright headers in new profile files without documented provenance."
        }
        _ => "",
    };
    let upstream_style_hint = upstream_style_prompt_hint(workspace);
    let build_validation_hint = workspace_build_validation_hint(workspace);
    let subagent_hint = codex_subagent_prompt_hint();
    format!(
        "You are refining a fixer patch after an explicit code review.\n\nRead the evidence bundle at `{}`. The prepared workspace is `{}` and it was acquired via `{}`. Read the latest author response at `{}`. Read the review report at `{}`. This is refinement round {}.{}{}{}{}{}{}{} Address the review findings with the smallest reasonable follow-up changes. If the review identifies a runtime or correctness bug in the changed code, you must update the code itself before answering; a metadata-only response is not sufficient. Keep the patch upstream-friendly, use local project helpers and compat APIs when available, avoid awkward control flow when a simpler structure will do, keep the final response gittable, make the maintainer-facing explanation plain and direct, keep `## Evidence Confidence` honest, add short comments for any non-obvious translation or remapping logic, run relevant project-level build/tests from the workspace root before narrower checks when possible, try a bounded independent reproduction command/test if the review or plan shows one is safe, and summarize which review findings you addressed.\n\n{}",
        evidence_path.display(),
        workspace.repo_root.display(),
        workspace.source_kind,
        latest_patch_output_path.display(),
        review_output_path.display(),
        refinement_round,
        source_hint,
        plan_hint,
        changed_paths_hint,
        subsystem_hint,
        upstream_style_hint,
        build_validation_hint,
        subagent_hint,
        patch_response_contract(),
    )
}

fn should_attempt_refinement_timeout_recovery(stage: &CodexStageOutcome) -> bool {
    !stage.success && classify_codex_failure(&stage.log) == "timeout"
}

fn build_refinement_timeout_recovery_prompt(
    evidence_path: &Path,
    workspace: &PreparedWorkspace,
    source_workspace_root: Option<&Path>,
    latest_patch_output_path: &Path,
    review_output_path: &Path,
    timed_out_output_path: &Path,
    timeout_error: &str,
    refinement_round: u32,
    current_changed_paths: &[String],
) -> String {
    let source_hint = source_workspace_root
        .map(|path| {
            format!(
                " The original pre-edit snapshot is available at `{}` if you need to compare the current patch against it.",
                path.display()
            )
        })
        .unwrap_or_default();
    let changed_paths_hint = if current_changed_paths.is_empty() {
        " The workspace currently has no tracked source changes; if that is correct, answer with `Git Add Paths: None` and explain why no patch should ship.".to_string()
    } else {
        format!(
            " The workspace currently changes these repo-relative paths: {}. Keep `## Git Add Paths` synchronized with this exact set unless you deliberately revert or add a file.",
            current_changed_paths.join(", ")
        )
    };
    let upstream_style_hint = upstream_style_prompt_hint(workspace);
    let build_validation_hint = workspace_build_validation_hint(workspace);
    let subagent_hint = codex_subagent_prompt_hint();
    format!(
        "A Fixer refinement stage timed out after it may already have edited the workspace.\n\nRead the evidence bundle at `{}`. The prepared workspace is `{}` and it was acquired via `{}`. Read the previous author response at `{}` and the review report at `{}`. The timed-out refinement output path is `{}` and the timeout was: `{}`. This was refinement round {}.{}{}{}{}{}\n\nInspect the current workspace state before answering. If the prior timed-out pass already addressed the review finding, do not redo the patch from scratch; write the complete final author response for the current diff and run only the smallest validation needed to make that response truthful. If the workspace is only partially fixed, finish the smallest safe correction first. If the timeout left the workspace inconsistent or unreviewable, revert the partial edits and explain the blocker.\n\n{}",
        evidence_path.display(),
        workspace.repo_root.display(),
        workspace.source_kind,
        latest_patch_output_path.display(),
        review_output_path.display(),
        timed_out_output_path.display(),
        timeout_error,
        refinement_round,
        source_hint,
        changed_paths_hint,
        upstream_style_hint,
        build_validation_hint,
        subagent_hint,
        patch_response_contract(),
    )
}

fn patch_response_contract() -> &'static str {
    "In every authoring pass, your final response must start with `Subject: <single-line git commit subject>` and then include these markdown sections exactly:\n\n## Commit Message\nA short upstream-friendly explanation of what changed and why. Write it in plain language that a maintainer can follow without local complaint context. If you use subsystem jargon, define it immediately.\n\n## Evidence Confidence\nExactly one word: `reproduced`, `observed`, or `inferred`. Use `reproduced` only when you reproduced the failure locally with a command or test, and include that command/test in `## Validation`. Use `observed` when Fixer has direct crash/log/trace evidence but you did not independently reproduce it. If `## Git Add Paths` lists source files for an `observed` patch, `## Issue Connection` must explicitly say the failure was observed by Fixer and not independently reproduced. Security-sensitive source changes touching authentication, authorization, credentials, cryptography, sandboxing, permissions, or timing/throttling behavior require reproduced evidence and explicit security-impact analysis. PostgreSQL database-core source changes touching dynamic library resolution, extension loading, transaction semantics, locking, planner/executor behavior, catalog changes, or storage changes require reproduced evidence plus explicit semantic-impact analysis. Otherwise list `None` under `## Git Add Paths` and write a no-patch diagnosis/report. Use `inferred` for profiler/strace/indirect evidence; inferred responses may be no-patch diagnoses or reports, but inferred source patches are not pull-request-ready until stronger evidence is gathered.\n\n## Issue Connection\nWrite this as maintainer-facing patch mail, not as local Fixer notes. Cover four things explicitly in readable sentences: the user-visible symptom or the exact collected signal, the code-level cause or the cautious inference from evidence, the specific change you made, and the expected effect. Do not invent a reproducer, command line, crash, or user-visible failure that is not present in the evidence bundle. If the evidence is direct-but-not-reproduced, say it was observed by Fixer and not independently reproduced. If the evidence is indirect and you did not gather stronger evidence, do not leave a source diff; write a no-patch diagnosis/report instead. Include an explicit effect sentence such as `The expected effect is ...`, `This should reduce ...`, or `This prevents ...` for source patches. If the logic is non-obvious in code, mention that you added a short explanatory comment.\n\n## Git Add Paths\nList the repo-relative paths that belong in the final patch, one per line. Use `None` only when you intentionally made no source changes. Include intentionally new files, and do not list generated build artifacts.\n\n## Validation\nList the checks you ran, or say clearly that you could not run them. Include the independent reproduction command/test and result when `## Evidence Confidence` is `reproduced`; if reproduction was attempted but blocked, name the exact blocker and keep confidence at `observed` or `inferred`."
}

fn render_external_bug_report(
    opportunity: &OpportunityRecord,
    package: &InstalledPackageMetadata,
    system: &Value,
    evidence_path: &std::path::Path,
) -> String {
    if opportunity.kind != "crash" {
        return render_external_issue_report(opportunity, package, system, evidence_path);
    }
    let mut details = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let artifact_path = opportunity
        .evidence
        .get("artifact_path")
        .and_then(Value::as_str);
    enrich_runaway_native_executable_provenance(&mut details, artifact_path, false);
    let signal_name = details
        .get("signal_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let signal_number = details
        .get("signal_number")
        .and_then(Value::as_i64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "?".to_string());
    let top_frames = details
        .get("primary_stack")
        .and_then(Value::as_array)
        .map(|frames| {
            frames
                .iter()
                .take(6)
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let improved_frames = details
        .get("symbolization")
        .and_then(|value| value.get("improved_frames"))
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let unresolved_frames = details
        .get("symbolization")
        .and_then(|value| value.get("unresolved_frames"))
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let sanitized_command_line = details
        .get("command_line")
        .and_then(Value::as_str)
        .map(sanitize_command_line_for_report)
        .unwrap_or_else(|| "unknown".to_string());
    let suggested_title = format!(
        "{} {} crashes with signal {} ({}) on {}",
        package.package_name,
        package
            .installed_version
            .as_deref()
            .unwrap_or("unknown-version"),
        signal_number,
        signal_name,
        system
            .get("os_pretty_name")
            .and_then(Value::as_str)
            .unwrap_or("unknown OS")
    );
    let mut body = String::new();
    body.push_str("# External Bug Report Draft\n\n");
    if package.upgrade_available {
        body.push_str("## Recommended Action\n\n");
        body.push_str("A newer package version is available from configured APT sources. Update first, retest, and only file the bug if the crash still reproduces.\n\n");
        if let Some(command) = &package.update_command {
            body.push_str("Update command:\n\n```bash\n");
            body.push_str(command);
            body.push_str("\n```\n\n");
        }
    } else {
        body.push_str("## Recommended Action\n\n");
        body.push_str("No newer package version is available from configured APT sources. File a vendor bug report with the details below.\n\n");
    }

    body.push_str("## Package And Environment\n\n");
    body.push_str(&format!(
        "- Package: `{}`\n- Source package: `{}`\n- Installed version: `{}`\n- Candidate version: `{}`\n- Architecture: `{}`\n- Vendor: `{}`\n- Maintainer: `{}`\n- Homepage: `{}`\n- OS: `{}`\n- Kernel: `{}`\n",
        package.package_name,
        package.source_package,
        package.installed_version.as_deref().unwrap_or("unknown"),
        package.candidate_version.as_deref().unwrap_or("unknown"),
        package.architecture.as_deref().unwrap_or("unknown"),
        package.vendor.as_deref().unwrap_or("unknown"),
        package.maintainer.as_deref().unwrap_or("unknown"),
        package.homepage.as_deref().unwrap_or("unknown"),
        system.get("os_pretty_name").and_then(Value::as_str).unwrap_or("unknown"),
        system.get("kernel").and_then(Value::as_str).unwrap_or("unknown"),
    ));
    if let Some((report_url, source)) = suggested_report_destination(package, system) {
        body.push_str(&format!(
            "- Suggested report URL: `{report_url}`\n- Report URL source: `{source}`\n"
        ));
    }
    if !package.apt_origins.is_empty() {
        body.push_str("- APT origins:\n");
        for origin in &package.apt_origins {
            body.push_str(&format!("  - `{origin}`\n"));
        }
    }
    if let Some(update_command) = &package.update_command {
        body.push_str(&format!("- Update command: `{update_command}`\n"));
    }
    if package.apt_origins.is_empty() {
        if let Some(policy_raw) = &package.apt_policy_raw {
            body.push_str("\nAPT policy snapshot:\n\n```text\n");
            body.push_str(policy_raw);
            body.push_str("\n```\n");
        }
    }
    let debug_packages = details
        .get("symbolization")
        .and_then(|value| value.get("suggested_debug_packages"))
        .and_then(Value::as_array)
        .map(|packages| {
            packages
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if !debug_packages.is_empty() {
        body.push_str(&format!("- Suggested debug packages: `{debug_packages}`\n"));
    }
    let debuginfod_urls = details
        .get("symbolization")
        .and_then(|value| value.get("suggested_debuginfod_urls"))
        .and_then(Value::as_array)
        .map(|urls| {
            urls.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if !debuginfod_urls.is_empty() {
        body.push_str(&format!(
            "- Suggested debuginfod URLs: `{debuginfod_urls}`\n"
        ));
    }

    body.push_str("\n## Crash Details\n\n");
    body.push_str(&format!(
        "- Timestamp: `{}`\n- Executable: `{}`\n- Signal: `{}` (`{}`)\n- Command line: `{}`\n- Improved frames: `{}`\n- Unresolved frames: `{}`\n",
        details.get("timestamp").and_then(Value::as_str).unwrap_or("unknown"),
        details.get("executable").and_then(Value::as_str).unwrap_or("unknown"),
        signal_number,
        signal_name,
        sanitized_command_line,
        improved_frames,
        unresolved_frames,
    ));

    if !top_frames.is_empty() {
        body.push_str("\n## Top Stack Frames\n\n");
        for frame in top_frames {
            body.push_str(&format!("- `{frame}`\n"));
        }
    }

    body.push_str("\n## Suggested Report Title\n\n");
    body.push_str(&format!("{suggested_title}\n\n"));
    body.push_str("## Suggested Report Body\n\n");
    body.push_str("The application crashed on the system described above. The crash was observed by Fixer from a local coredump and symbolized locally where possible.\n\n");
    body.push_str(&format!(
        "Observed signal: {} ({}). Top stack summary: {}.\n\n",
        signal_number, signal_name, opportunity.summary
    ));
    body.push_str("Please advise whether this matches a known issue, whether a newer build is expected to fix it, and whether additional diagnostic data should be collected.\n\n");
    body.push_str("## Evidence Bundle\n\n");
    body.push_str(&format!(
        "Full local evidence: `{}`\n",
        evidence_path.display()
    ));
    body
}

fn render_external_issue_report(
    opportunity: &OpportunityRecord,
    package: &InstalledPackageMetadata,
    system: &Value,
    evidence_path: &std::path::Path,
) -> String {
    let mut details = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let artifact_path = opportunity
        .evidence
        .get("artifact_path")
        .and_then(Value::as_str);
    enrich_runaway_native_executable_provenance(&mut details, artifact_path, false);
    let subsystem = details
        .get("subsystem")
        .and_then(Value::as_str)
        .unwrap_or("warning");
    let log_line = details
        .get("line")
        .and_then(Value::as_str)
        .unwrap_or(&opportunity.summary);
    let kernel_module = details.get("kernel_module").and_then(Value::as_str);
    let issue_subject = if subsystem == "apparmor" {
        package.package_name.clone()
    } else if let Some(kernel_module) = kernel_module {
        format!("{kernel_module} kernel warning")
    } else {
        opportunity.title.to_ascii_lowercase()
    };
    let suggested_title = if subsystem == "apparmor" {
        format!(
            "{} AppArmor denial on {}",
            package.package_name,
            system
                .get("os_pretty_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown OS")
        )
    } else {
        format!(
            "{} on {}",
            issue_subject,
            system
                .get("os_pretty_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown OS")
        )
    };

    let mut body = String::new();
    body.push_str("# External Issue Report Draft\n\n");
    if package.upgrade_available {
        body.push_str("## Recommended Action\n\n");
        body.push_str("A newer package version is available from configured APT sources. Update first, retest, and only file the bug if the issue still reproduces.\n\n");
        if let Some(command) = &package.update_command {
            body.push_str("Update command:\n\n```bash\n");
            body.push_str(command);
            body.push_str("\n```\n\n");
        }
    } else {
        body.push_str("## Recommended Action\n\n");
        body.push_str("No newer package version is available from configured APT sources. File a vendor or distro bug report with the details below.\n\n");
    }

    body.push_str("## Package And Environment\n\n");
    body.push_str(&format!(
        "- Package: `{}`\n- Source package: `{}`\n- Installed version: `{}`\n- Candidate version: `{}`\n- Architecture: `{}`\n- Vendor: `{}`\n- Maintainer: `{}`\n- Homepage: `{}`\n- OS: `{}`\n- Kernel: `{}`\n",
        package.package_name,
        package.source_package,
        package.installed_version.as_deref().unwrap_or("unknown"),
        package.candidate_version.as_deref().unwrap_or("unknown"),
        package.architecture.as_deref().unwrap_or("unknown"),
        package.vendor.as_deref().unwrap_or("unknown"),
        package.maintainer.as_deref().unwrap_or("unknown"),
        package.homepage.as_deref().unwrap_or("unknown"),
        system.get("os_pretty_name").and_then(Value::as_str).unwrap_or("unknown"),
        system.get("kernel").and_then(Value::as_str).unwrap_or("unknown"),
    ));
    if let Some((report_url, source)) = suggested_report_destination(package, system) {
        body.push_str(&format!(
            "- Suggested report URL: `{report_url}`\n- Report URL source: `{source}`\n"
        ));
    }
    if !package.apt_origins.is_empty() {
        body.push_str("- APT origins:\n");
        for origin in &package.apt_origins {
            body.push_str(&format!("  - `{origin}`\n"));
        }
    }
    if let Some(update_command) = &package.update_command {
        body.push_str(&format!("- Update command: `{update_command}`\n"));
    }
    if package.apt_origins.is_empty() {
        if let Some(policy_raw) = &package.apt_policy_raw {
            body.push_str("\nAPT policy snapshot:\n\n```text\n");
            body.push_str(policy_raw);
            body.push_str("\n```\n");
        }
    }

    body.push_str("\n## Issue Details\n\n");
    body.push_str(&format!(
        "- Kind: `{}`\n- Subsystem: `{}`\n- Summary: `{}`\n",
        opportunity.kind, subsystem, opportunity.summary
    ));
    if let Some(profile) = details.get("profile").and_then(Value::as_str) {
        body.push_str(&format!("- Profile: `{profile}`\n"));
    }
    if let Some(kernel_module) = kernel_module {
        body.push_str(&format!("- Kernel module: `{kernel_module}`\n"));
    }
    if let Some(kernel_module_path) = details.get("kernel_module_path").and_then(Value::as_str) {
        body.push_str(&format!("- Kernel module path: `{kernel_module_path}`\n"));
    }
    if let Some(comm) = details.get("comm").and_then(Value::as_str) {
        body.push_str(&format!("- Command: `{comm}`\n"));
    }
    if let Some(operation) = details.get("operation").and_then(Value::as_str) {
        body.push_str(&format!("- Operation: `{operation}`\n"));
    }
    if let Some(class) = details.get("class").and_then(Value::as_str) {
        body.push_str(&format!("- Class: `{class}`\n"));
    }
    if let Some(name) = details.get("name").and_then(Value::as_str) {
        body.push_str(&format!("- Target: `{name}`\n"));
    }
    if let Some(family) = details.get("family").and_then(Value::as_str) {
        body.push_str(&format!("- Family: `{family}`\n"));
    }
    if let Some(sock_type) = details.get("sock_type").and_then(Value::as_str) {
        body.push_str(&format!("- Socket type: `{sock_type}`\n"));
    }
    if let Some(requested) = details.get("requested").and_then(Value::as_str) {
        body.push_str(&format!("- Requested: `{requested}`\n"));
    }
    if let Some(denied) = details.get("denied").and_then(Value::as_str) {
        body.push_str(&format!("- Denied: `{denied}`\n"));
    }
    body.push_str(&format!("- Raw log line: `{log_line}`\n"));

    body.push_str("\n## Suggested Report Title\n\n");
    body.push_str(&format!("{suggested_title}\n\n"));
    body.push_str("## Suggested Report Body\n\n");
    body.push_str(
        "The issue described above was observed locally by Fixer from the system journal.\n\n",
    );
    body.push_str(&format!(
        "Observed summary: {}. Raw log: {}.\n\n",
        opportunity.summary, log_line
    ));
    body.push_str("Please advise whether this matches a known issue, whether a newer package build is expected to fix it, and whether additional diagnostic data should be collected.\n\n");
    body.push_str("## Evidence Bundle\n\n");
    body.push_str(&format!(
        "Full local evidence: `{}`\n",
        evidence_path.display()
    ));
    body
}

fn render_process_investigation_report(
    opportunity: &OpportunityRecord,
    package: Option<&InstalledPackageMetadata>,
    system: &Value,
    evidence_path: &std::path::Path,
    acquisition_error: Option<&str>,
) -> String {
    let mut details = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let artifact_path = opportunity
        .evidence
        .get("artifact_path")
        .and_then(Value::as_str);
    enrich_runaway_native_executable_provenance(&mut details, artifact_path, false);
    let subsystem = details
        .get("subsystem")
        .and_then(Value::as_str)
        .unwrap_or("runaway-process");
    let is_stuck_process = subsystem == "stuck-process";
    let is_oom_kill = subsystem == "oom-kill";
    let is_desktop_resume = subsystem == "desktop-resume";
    let is_desktop_graphics_session = subsystem == "desktop-graphics-session";
    let is_desktop_input_config = subsystem == "desktop-input-config";
    let is_network_driver_hang = subsystem == "network-driver-hang";
    let desktop_issue_variant = details
        .get("issue_variant")
        .and_then(Value::as_str)
        .unwrap_or("resume-display-failure");
    let suspected_root_cause = details.get("suspected_root_cause").and_then(Value::as_str);
    let classification = details
        .get("loop_classification")
        .and_then(Value::as_str)
        .unwrap_or(if is_stuck_process {
            "unknown-uninterruptible-wait"
        } else if is_desktop_resume {
            "resume-display-failure"
        } else if is_desktop_input_config {
            "desktop-input-config-mismatch"
        } else if is_desktop_graphics_session {
            "desktop-graphics-session-failure"
        } else if is_oom_kill {
            "kernel-oom-kill"
        } else if is_network_driver_hang {
            "network-driver-hang"
        } else {
            "unknown-userspace-loop"
        });
    let confidence = details
        .get("loop_confidence")
        .and_then(Value::as_f64)
        .unwrap_or(if is_desktop_input_config { 0.97 } else { 0.0 });
    let explanation = details
        .get("loop_explanation")
        .and_then(Value::as_str)
        .unwrap_or(if is_stuck_process {
            "Fixer collected `/proc` evidence for a process wedged in `D` state but could not derive a stronger kernel-side hypothesis yet."
        } else if is_desktop_resume {
            if desktop_issue_variant == "sddm-greeter-nss-compat-crash" {
                "Fixer correlated the SDDM greeter crash with NVIDIA-linked fault markers and NSS account-resolution frames, which points at a login-stack configuration mismatch rather than a pure GPU rendering bug."
            } else {
                "Fixer correlated suspend/resume timing with graphics stack errors, desktop-process crashes, and display-manager restart attempts."
            }
        } else if is_desktop_graphics_session {
            "Fixer correlated repeated EGL/Mesa/Qt warnings across multiple desktop apps with compositor or session instability, which points at a shared graphics/session failure rather than one broken app."
        } else if is_desktop_input_config {
            "Fixer collected live keyboard-layout config from Plasma, including loop-count, XKB options, and shortcut state, and found a mismatch between the KDE config path, legacy XKB options, and the active Wayland session."
        } else if is_oom_kill {
            "Fixer collected kernel log evidence showing that the OOM killer selected and terminated this process."
        } else if is_network_driver_hang {
            "Fixer detected kernel-reported network adapter hardware failures and collected driver, firmware, and module parameter context."
        } else {
            "Fixer collected a CPU-hot process sample but could not derive a stronger hypothesis yet."
        });
    let thread_backtrace_summary = details
        .get("thread_backtrace_summary")
        .and_then(Value::as_str);
    let target_name = details
        .get("profile_target")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("process");
    let hot_symbols = details
        .get("top_hot_symbols")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .take(5)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let top_syscalls = details
        .get("top_syscalls")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(format!(
                        "{} x{}",
                        item.get("name")?.as_str()?,
                        item.get("count")?.as_u64()?
                    ))
                })
                .take(5)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let dominant_sequence = details
        .get("dominant_sequence")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" -> ")
        })
        .unwrap_or_default();
    let command_line = details
        .get("command_line")
        .and_then(Value::as_str)
        .map(sanitize_command_line_for_report);
    let process_state = details.get("process_state").and_then(Value::as_str);
    let wchan = details.get("wchan").and_then(Value::as_str);
    let strace_duration = details
        .get("strace_duration_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sampled_pid = details
        .get("sampled_pid")
        .and_then(Value::as_i64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let package_name = package
        .map(|pkg| pkg.package_name.clone())
        .or_else(|| {
            opportunity
                .evidence
                .get("package_name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .or_else(|| {
            details
                .get("package_metadata")
                .and_then(|value| value.get("package_name"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    let source_package = package
        .map(|pkg| pkg.source_package.clone())
        .or_else(|| {
            details
                .get("package_metadata")
                .and_then(|value| value.get("source_package"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());

    let mut body = String::new();
    if is_stuck_process {
        body.push_str("# Stuck Process Investigation Report\n\n");
    } else if is_desktop_resume {
        body.push_str("# Desktop Resume Failure Investigation Report\n\n");
    } else if is_desktop_input_config {
        body.push_str("# Desktop Input Configuration Investigation Report\n\n");
    } else if is_desktop_graphics_session {
        body.push_str("# Desktop Graphics/Session Failure Investigation Report\n\n");
    } else if is_oom_kill {
        body.push_str("# OOM Kill Investigation Report\n\n");
    } else if is_network_driver_hang {
        body.push_str("# Network Driver Hang Investigation Report\n\n");
    } else {
        body.push_str("# Runaway CPU Investigation Report\n\n");
    }
    body.push_str("## Recommended Action\n\n");
    match acquisition_error {
        Some(error) => {
            let blocker_kind = process_investigation_blocker_kind(error);
            if blocker_kind == "codex-auth" {
                body.push_str("Fixer gathered enough evidence to describe the issue, and a patch might still be possible, but this host could not start the automated Codex pass.\n\n");
                body.push_str(&format!("Automatic patch attempt blocker: `{error}`\n\n"));
                body.push_str("Fix the local Codex auth lease or login state, then retry the patch pass if this issue still looks worth pursuing.\n\n");
            } else if blocker_kind == "workspace" && is_stuck_process {
                body.push_str("Fixer diagnosed a likely stuck-process wait, but it could not automatically acquire a patchable source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "workspace" && is_desktop_resume {
                if desktop_issue_variant == "sddm-greeter-nss-compat-crash" {
                    body.push_str("Fixer diagnosed an SDDM greeter startup failure, but it could not automatically acquire a patchable display-manager or system-configuration workspace on this host.\n\n");
                } else {
                    body.push_str("Fixer diagnosed a suspend/resume display-stack failure, but it could not automatically acquire a patchable graphics or desktop source workspace on this host.\n\n");
                }
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "workspace" && is_desktop_graphics_session {
                body.push_str("Fixer diagnosed a shared desktop graphics/session failure, but it could not automatically acquire a patchable compositor, Mesa, Qt, or desktop source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "workspace" && is_desktop_input_config {
                body.push_str("Fixer diagnosed a desktop keyboard-layout configuration/runtime mismatch, but it could not automatically acquire a patchable desktop-settings or input-management source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "workspace" && is_network_driver_hang {
                body.push_str("Fixer diagnosed a network driver hardware hang, but it could not automatically acquire a patchable kernel source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro kernel bug, or apply a known module-parameter workaround if one is listed.\n\n");
            } else if blocker_kind == "workspace" && is_oom_kill {
                body.push_str("Fixer diagnosed a kernel OOM kill, but it could not automatically acquire a patchable source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "workspace" {
                body.push_str("Fixer diagnosed a likely runaway CPU loop, but it could not automatically acquire a patchable source workspace on this host.\n\n");
                body.push_str(&format!("Workspace acquisition blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to file an upstream or distro bug, or to fetch a source tree manually before retrying `fixer propose-fix <id> --engine codex`.\n\n");
            } else if blocker_kind == "evidence" {
                body.push_str("Fixer diagnosed a likely runaway CPU loop, but the collected evidence is not specific enough for a safe automatic source patch.\n\n");
                body.push_str(&format!("Automatic patch evidence blocker: `{error}`\n\n"));
                body.push_str("Treat this report as the diagnosis half: collect fresh multi-thread backtraces, a longer perf sample, and strace/journal context before retrying an automated patch attempt.\n\n");
            } else {
                body.push_str("Fixer gathered enough evidence to describe the issue, but the automatic patch attempt did not get far enough to produce a real patch on this host.\n\n");
                body.push_str(&format!("Automatic patch attempt blocker: `{error}`\n\n"));
                body.push_str("Use the diagnosis below to understand the issue first, then retry the patch pass once the blocker above is resolved.\n\n");
            }
        }
        None => {
            if is_stuck_process {
                body.push_str("Fixer gathered enough evidence to describe the wait. Review the diagnosis below, then decide whether this looks like a package bug or a lower-level filesystem or kernel stall.\n\n");
            } else if is_desktop_resume {
                if desktop_issue_variant == "sddm-greeter-nss-compat-crash" {
                    body.push_str("Fixer gathered enough evidence to describe the greeter startup failure. Review the diagnosis below, then decide whether this looks like an SDDM/NSS configuration mismatch, an NVIDIA userspace mismatch, or a broader display-manager regression.\n\n");
                } else {
                    body.push_str("Fixer gathered enough evidence to describe the suspend/resume failure. Review the diagnosis below, then decide whether this looks like a graphics-driver, X11, compositor, or display-manager regression.\n\n");
                }
            } else if is_desktop_graphics_session {
                body.push_str("Fixer gathered enough evidence to describe the shared desktop failure. Review the diagnosis below, then decide whether this looks like a Wayland/compositor regression, a Mesa or driver issue, or a Qt desktop-stack mismatch.\n\n");
            } else if is_desktop_input_config {
                body.push_str("Fixer gathered enough evidence to describe the keyboard-layout mismatch. Review the diagnosis below, then decide whether this looks like a Plasma keyboard KCM/runtime split, stale legacy XKB options, or a distro migration/configuration regression.\n\n");
            } else if is_oom_kill {
                body.push_str("Fixer gathered enough evidence to describe the OOM kill. Review the diagnosis below, then decide whether this points at application memory growth, an unusually heavy workload, or broader system memory pressure.\n\n");
            } else if is_network_driver_hang {
                body.push_str("Fixer gathered enough evidence to describe the network driver hang. Review the driver and hardware details below, then decide whether to apply a module-parameter workaround, file an upstream or Debian kernel bug, or attempt a kernel source patch.\n\n");
            } else {
                body.push_str("Fixer gathered enough evidence to describe the loop. Review the diagnosis below, then run `fixer propose-fix <id> --engine codex` against a prepared source tree if you want an automated patch attempt.\n\n");
            }
        }
    }

    body.push_str("## Package And Environment\n\n");
    body.push_str(&format!(
        "- Package: `{}`\n- Source package: `{}`\n- OS: `{}`\n- Kernel: `{}`\n",
        package_name,
        source_package,
        system
            .get("os_pretty_name")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
        system
            .get("kernel")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
    ));
    if let Some(package) = package {
        body.push_str(&format!(
            "- Installed version: `{}`\n- Candidate version: `{}`\n- Homepage: `{}`\n",
            package.installed_version.as_deref().unwrap_or("unknown"),
            package.candidate_version.as_deref().unwrap_or("unknown"),
            package.homepage.as_deref().unwrap_or("unknown"),
        ));
        if let Some((report_url, source)) = suggested_report_destination(package, system) {
            body.push_str(&format!(
                "- Suggested report URL: `{report_url}`\n- Report URL source: `{source}`\n"
            ));
        }
    }
    if let Some(provenance) = details
        .get("native_executable_provenance")
        .filter(|value| !value.is_null())
    {
        body.push_str("\n## Native Executable Source\n\n");
        if let Some(name) = provenance.get("executable_name").and_then(Value::as_str) {
            body.push_str(&format!("- Executable: `{name}`\n"));
        }
        if let Some(source_name) = provenance.get("source_name").and_then(Value::as_str) {
            body.push_str(&format!("- Source identity: `{source_name}`\n"));
        }
        if let Some(repo_url) = provenance.get("source_repo_url").and_then(Value::as_str) {
            body.push_str(&format!("- Source repository: `{repo_url}`\n"));
        }
        body.push_str(&format!(
            "- Evidence gap: {}\n",
            native_executable_public_evidence_gap(provenance)
        ));
        if let Some(steps) = provenance
            .get("recommended_next_steps")
            .and_then(Value::as_array)
        {
            for step in steps.iter().filter_map(Value::as_str) {
                body.push_str(&format!("- Next: {step}\n"));
            }
        }
    }

    if is_oom_kill {
        body.push_str("\n## Why Fixer Believes This Was an OOM Kill\n\n");
        body.push_str(&format!(
            "- Victim process: `{}`\n- Killed PID: `{}`\n- Classification: `{}`\n- Confidence: `{:.2}`\n- Explanation: {}\n",
            target_name,
            details
                .get("pid")
                .and_then(Value::as_i64)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            classification,
            confidence,
            explanation
        ));
        if let Some(invoker) = details.get("invoker").and_then(Value::as_str) {
            body.push_str(&format!("- OOM killer invoker: `{invoker}`\n"));
        }
        if let Some(task_memcg) = details.get("task_memcg").and_then(Value::as_str) {
            body.push_str(&format!("- Memory cgroup: `{task_memcg}`\n"));
        }
        if let Some(total_vm_kb) = details.get("total_vm_kb").and_then(Value::as_u64) {
            body.push_str(&format!(
                "- Virtual memory at kill time: `{:.1}` GiB\n",
                total_vm_kb as f64 / (1024.0 * 1024.0)
            ));
        }
        if let Some(anon_rss_kb) = details.get("anon_rss_kb").and_then(Value::as_u64) {
            body.push_str(&format!(
                "- Anonymous RSS at kill time: `{:.0}` MiB\n",
                anon_rss_kb as f64 / 1024.0
            ));
        }
        if let Some(file_rss_kb) = details.get("file_rss_kb").and_then(Value::as_u64) {
            body.push_str(&format!(
                "- File-backed RSS at kill time: `{:.0}` MiB\n",
                file_rss_kb as f64 / 1024.0
            ));
        }
        if let Some(shmem_rss_kb) = details.get("shmem_rss_kb").and_then(Value::as_u64) {
            body.push_str(&format!(
                "- Shared-memory RSS at kill time: `{:.0}` MiB\n",
                shmem_rss_kb as f64 / 1024.0
            ));
        }
        if let Some(oom_score_adj) = details.get("oom_score_adj").and_then(Value::as_i64) {
            body.push_str(&format!("- oom_score_adj: `{oom_score_adj}`\n"));
        }
    } else {
        if is_desktop_resume {
            body.push_str("\n## Why Fixer Believes Resume Broke The Desktop\n\n");
        } else if is_desktop_input_config {
            body.push_str(
                "\n## Why Fixer Believes The Keyboard Layout Configuration Is Mismatched\n\n",
            );
        } else if is_desktop_graphics_session {
            body.push_str("\n## Why Fixer Believes The Desktop Graphics Session Is Breaking\n\n");
        } else if is_network_driver_hang {
            body.push_str("\n## Why Fixer Believes This Is A Hardware Hang\n\n");
        } else {
            body.push_str("\n## Why Fixer Believes It Is Stuck\n\n");
        }
        if is_network_driver_hang {
            if let Some(driver) = details.get("driver").and_then(Value::as_str) {
                body.push_str(&format!("- Network driver: `{driver}`\n"));
            }
            if let Some(iface) = details.get("interface").and_then(Value::as_str) {
                body.push_str(&format!("- Interface: `{iface}`\n"));
            }
            if let Some(pci) = details.get("pci_address").and_then(Value::as_str) {
                body.push_str(&format!("- PCI address: `{pci}`\n"));
            }
            body.push_str(&format!(
                "- Hang type: `{}`\n- Classification: `{}`\n- Confidence: `{:.2}`\n- Explanation: {}\n",
                details.get("hang_type").and_then(Value::as_str).unwrap_or("unknown"),
                classification,
                confidence,
                explanation
            ));
        } else if is_desktop_resume || is_desktop_graphics_session || is_desktop_input_config {
            body.push_str(&format!(
                "- Affected desktop target: `{}`\n- Failure classification: `{}`\n- Confidence: `{:.2}`\n- Explanation: {}\n",
                target_name, classification, confidence, explanation
            ));
            if let Some(profile_summary) =
                details.get("live_profile_summary").and_then(Value::as_str)
            {
                body.push_str(&format!("- Live profile: {profile_summary}\n"));
            }
            if let Some(captured_at) = details
                .get("live_profile_captured_at")
                .and_then(Value::as_str)
            {
                body.push_str(&format!("- Live profile captured at: `{captured_at}`\n"));
            }
            if let Some(root_cause) = suspected_root_cause {
                body.push_str(&format!("- Suspected root cause: `{root_cause}`\n"));
            }
        } else {
            body.push_str(&format!(
                "- Target process: `{}`\n- Sampled PID: `{}`\n- Loop classification: `{}`\n- Confidence: `{:.2}`\n- Explanation: {}\n",
                target_name, sampled_pid, classification, confidence, explanation
            ));
            if let Some(summary) = thread_backtrace_summary {
                body.push_str(&format!("- Thread backtrace summary: `{summary}`\n"));
            }
        }
        if let Some(process_state) = process_state {
            body.push_str(&format!("- Process state: `{process_state}`\n"));
        }
        if let Some(wchan) = wchan {
            body.push_str(&format!("- Wait channel: `{wchan}`\n"));
        }
        if let Some(command_line) = command_line {
            body.push_str(&format!("- Command line: `{command_line}`\n"));
        }
        if strace_duration > 0 {
            body.push_str(&format!(
                "- Strace capture duration: `{strace_duration}` seconds\n"
            ));
        }
        if is_desktop_resume || is_desktop_graphics_session || is_desktop_input_config {
            if let Some(driver) = details.get("driver").and_then(Value::as_str) {
                body.push_str(&format!("- Graphics driver: `{driver}`\n"));
            }
            if let Some(session_type) = details.get("session_type").and_then(Value::as_str) {
                body.push_str(&format!(
                    "- Session type: `{}`\n",
                    session_type.to_uppercase()
                ));
            }
            if let Some(current_desktop) = details.get("current_desktop").and_then(Value::as_str) {
                body.push_str(&format!("- Desktop shell: `{current_desktop}`\n"));
            }
            if let Some(compositor) = details.get("compositor").and_then(Value::as_str) {
                body.push_str(&format!("- Compositor: `{compositor}`\n"));
            }
            if let Some(display_manager) = details.get("display_manager").and_then(Value::as_str) {
                body.push_str(&format!("- Display manager: `{display_manager}`\n"));
            }
            if let Some(apps) = details.get("affected_apps").and_then(Value::as_array) {
                let apps = apps.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                if !apps.is_empty() {
                    body.push_str(&format!("- Affected apps: `{}`\n", apps.join(", ")));
                }
            }
            if let Some(crashes) = details.get("crashed_processes").and_then(Value::as_array) {
                let crashes = crashes.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                if !crashes.is_empty() {
                    body.push_str(&format!(
                        "- Crashed desktop processes: `{}`\n",
                        crashes.join(", ")
                    ));
                }
            }
            if let Some(suspend_line) = details.get("suspend_line").and_then(Value::as_str) {
                body.push_str(&format!("- Suspend marker: `{suspend_line}`\n"));
            }
            if let Some(resume_line) = details.get("resume_line").and_then(Value::as_str) {
                body.push_str(&format!("- Resume marker: `{resume_line}`\n"));
            }
            if let Some(layout_count) = details.get("layout_count").and_then(Value::as_u64) {
                body.push_str(&format!("- Configured layout count: `{layout_count}`\n"));
            }
            if let Some(loop_count) = details.get("layout_loop_count").and_then(Value::as_u64) {
                body.push_str(&format!("- Spare-layout loop count: `{loop_count}`\n"));
            }
            if let Some(layouts) = details.get("layout_list").and_then(Value::as_array) {
                let layouts = layouts.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                if !layouts.is_empty() {
                    body.push_str(&format!("- Layout list: `{}`\n", layouts.join(", ")));
                }
            }
            if details.get("caps_switch_enabled").and_then(Value::as_bool) == Some(true) {
                body.push_str("- Caps-based XKB switching: `enabled`\n");
            }
            if let Some(shortcut) = details
                .get("switch_to_next_shortcut")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                body.push_str(&format!("- Switch-to-next shortcut: `{shortcut}`\n"));
            }
            if let Some(shortcut) = details
                .get("switch_to_last_used_shortcut")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                body.push_str(&format!("- Switch-to-last-used shortcut: `{shortcut}`\n"));
            }
            if details
                .get("system_layout_mismatch")
                .and_then(Value::as_bool)
                == Some(true)
            {
                body.push_str("- System keyboard defaults differ from the KDE layout list.\n");
            }
        }
    }
    if is_stuck_process {
        if let Some(runtime_seconds) = details.get("runtime_seconds").and_then(Value::as_u64) {
            body.push_str(&format!(
                "- Age of sampled process at capture: `{runtime_seconds}` seconds\n"
            ));
        }
        if let Some(fd_targets) = details.get("fd_targets").and_then(Value::as_array) {
            let targets = fd_targets
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !targets.is_empty() {
                body.push_str("- Open targets:\n");
                for target in targets {
                    body.push_str(&format!("  - `{target}`\n"));
                }
            }
        }
    }
    if is_desktop_resume || is_desktop_graphics_session {
        if let Some(marker_kinds) = details.get("marker_kinds").and_then(Value::as_array) {
            let markers = marker_kinds
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !markers.is_empty() {
                body.push_str("\n## Diagnostic Markers\n\n");
                for marker in markers {
                    body.push_str(&format!("- `{marker}`\n"));
                }
            }
        }
        if let Some(gpu_error_lines) = details.get("gpu_error_lines").and_then(Value::as_array) {
            let lines = gpu_error_lines
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Graphics Stack Errors\n\n");
                for line in lines {
                    body.push_str(&format!("- `{line}`\n"));
                }
            }
        }
        if let Some(session_error_lines) =
            details.get("session_error_lines").and_then(Value::as_array)
        {
            let lines = session_error_lines
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Session And Display-Manager Errors\n\n");
                for line in lines {
                    body.push_str(&format!("- `{line}`\n"));
                }
            }
        }
        if let Some(root_cause_lines) = details.get("root_cause_lines").and_then(Value::as_array) {
            let lines = root_cause_lines
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Suspected Root-Cause Markers\n\n");
                for line in lines {
                    body.push_str(&format!("- `{line}`\n"));
                }
            }
        }
        if let Some(crash_lines) = details.get("crash_lines").and_then(Value::as_array) {
            let lines = crash_lines
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Crash Correlation\n\n");
                for line in lines {
                    body.push_str(&format!("- `{line}`\n"));
                }
            }
        }
        if let Some(warning_lines) = details.get("warning_lines").and_then(Value::as_array) {
            let lines = warning_lines
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !lines.is_empty() && is_desktop_graphics_session {
                body.push_str("\n## Desktop Graphics Warnings\n\n");
                for line in lines {
                    body.push_str(&format!("- `{line}`\n"));
                }
            }
        }
    }
    if is_network_driver_hang {
        if let Some(hang_lines) = details.get("hang_lines").and_then(Value::as_array) {
            let lines = hang_lines
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Kernel Hardware Hang Log Lines\n\n");
                body.push_str("```text\n");
                for line in lines {
                    body.push_str(line);
                    body.push('\n');
                }
                body.push_str("```\n");
            }
        }
        if let Some(reg_dump) = details.get("register_dump").and_then(Value::as_array) {
            let lines = reg_dump
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Hardware Register State At Hang\n\n");
                body.push_str("```text\n");
                for line in lines {
                    body.push_str(line);
                    body.push('\n');
                }
                body.push_str("```\n");
            }
        }
        if let Some(link_events) = details.get("link_events").and_then(Value::as_array) {
            let lines = link_events
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                body.push_str("\n## Link State Events\n\n");
                body.push_str("```text\n");
                for line in lines {
                    body.push_str(line);
                    body.push('\n');
                }
                body.push_str("```\n");
            }
        }
        if let Some(pci_info) = details.get("pci_device_info").and_then(Value::as_str) {
            body.push_str("\n## PCI Device Identity\n\n");
            body.push_str("```text\n");
            body.push_str(pci_info);
            body.push_str("\n```\n");
        }
        if let Some(ethtool_info) = details.get("ethtool_driver_info").and_then(Value::as_str) {
            body.push_str("\n## Driver And Firmware Version\n\n");
            body.push_str("```text\n");
            body.push_str(ethtool_info);
            body.push_str("\n```\n");
        }
        if let Some(stats) = details.get("ethtool_stats").and_then(Value::as_str) {
            body.push_str("\n## Interface Statistics\n\n");
            body.push_str("```text\n");
            body.push_str(stats);
            body.push_str("\n```\n");
        }
        let module_params = details.get("module_params");
        if let Some(params) = module_params.and_then(Value::as_object) {
            if !params.is_empty() {
                body.push_str("\n## Active Module Parameters\n\n");
                for (k, v) in params {
                    body.push_str(&format!("- `{k}` = `{}`\n", v.as_str().unwrap_or_default()));
                }
            }
        }
        if let Some(eee_enabled) = details.get("eee_enabled").and_then(Value::as_bool) {
            body.push_str("\n## Known Workarounds\n\n");
            if eee_enabled {
                let iface = details
                    .get("interface")
                    .and_then(Value::as_str)
                    .unwrap_or("<iface>");
                let driver = details
                    .get("driver")
                    .and_then(Value::as_str)
                    .unwrap_or("<driver>");
                body.push_str("Energy-Efficient Ethernet (EEE) is **enabled** on this interface. Disabling EEE is a known workaround for hardware unit hangs in some Intel adapters:\n\n");
                body.push_str(&format!("```bash\n# Disable EEE temporarily\nethtool --set-eee {iface} eee off\n\n# To persist across reboots, add to /etc/modprobe.d/{driver}.conf:\n# options {driver} EEE=0\n```\n"));
            } else {
                body.push_str("EEE is already disabled on this interface — this common workaround is already applied.\n");
            }
        }
    }

    if !hot_symbols.is_empty() {
        body.push_str("\n## Dominant Call Path\n\n");
        for symbol in hot_symbols {
            body.push_str(&format!("- `{symbol}`\n"));
        }
    }

    if let Some(signals) = details
        .get("lock_contention_signals")
        .and_then(Value::as_array)
    {
        let signals = signals
            .iter()
            .filter_map(Value::as_str)
            .take(8)
            .collect::<Vec<_>>();
        if !signals.is_empty() {
            body.push_str("\n## Contention Signals\n\n");
            for signal in signals {
                body.push_str(&format!("- `{signal}`\n"));
            }
        }
    }

    if let Some(clusters) = details
        .get("common_frame_clusters")
        .and_then(Value::as_array)
    {
        let clusters = clusters
            .iter()
            .filter_map(Value::as_object)
            .take(4)
            .collect::<Vec<_>>();
        if !clusters.is_empty() {
            body.push_str("\n## Common Thread Clusters\n\n");
            for cluster in clusters {
                let count = cluster
                    .get("thread_count")
                    .and_then(Value::as_u64)
                    .unwrap_or_default();
                let frames = cluster
                    .get("frames")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .take(4)
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    })
                    .unwrap_or_default();
                if !frames.is_empty() {
                    body.push_str(&format!("- `{count}` thread(s): `{frames}`\n"));
                }
            }
        }
    }

    if let Some(backtraces) = details
        .get("representative_backtraces")
        .and_then(Value::as_array)
    {
        let backtraces = backtraces
            .iter()
            .filter_map(Value::as_object)
            .take(3)
            .collect::<Vec<_>>();
        if !backtraces.is_empty() {
            body.push_str("\n## Representative Thread Backtraces\n\n");
            for trace in backtraces {
                let label = trace
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("thread");
                let count = trace
                    .get("thread_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let frames = trace
                    .get("frames")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .take(8)
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                if !frames.is_empty() {
                    body.push_str(&format!(
                        "### `{label}` ({count} thread(s))\n\n```text\n{frames}\n```\n\n"
                    ));
                }
            }
        }
    }

    if let Some(backtrace_excerpt) = details
        .get("raw_backtrace_excerpt")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        body.push_str("\n## Raw Thread Backtrace Snapshot\n\n```text\n");
        body.push_str(backtrace_excerpt);
        body.push_str("\n```\n");
    }

    if !top_syscalls.is_empty() {
        body.push_str("\n## Dominant Syscalls\n\n");
        for syscall in top_syscalls {
            body.push_str(&format!("- `{syscall}`\n"));
        }
    }
    if !dominant_sequence.is_empty() {
        body.push_str("\n## Repeated Loop Shape\n\n");
        body.push_str(&format!("`{dominant_sequence}`\n"));
    }
    if let Some(interpreter_process) = details
        .get("interpreter_process")
        .and_then(Value::as_object)
    {
        body.push_str("\n## Interpreter Process Context\n\n");
        if let Some(interpreter) = interpreter_process
            .get("interpreter")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Interpreter: `{interpreter}`\n"));
        }
        if let Some(executable) = interpreter_process
            .get("interpreter_executable")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Runtime executable: `{executable}`\n"));
        }
        if let Some(entrypoint_kind) = interpreter_process
            .get("entrypoint_kind")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Entrypoint kind: `{entrypoint_kind}`\n"));
        }
        if let Some(entrypoint) = interpreter_process
            .get("suspected_entrypoint")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Suspected entrypoint: `{entrypoint}`\n"));
        }
        if let Some(package) = interpreter_process
            .get("entrypoint_package_name")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Entrypoint package: `{package}`\n"));
        }
        if let Some(package) = interpreter_process
            .get("runtime_package_name")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("- Runtime package: `{package}`\n"));
        }
        if let Some(signals) = interpreter_process
            .get("detection_signals")
            .and_then(Value::as_array)
        {
            let signals = signals
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !signals.is_empty() {
                body.push_str("\nDetection signals:\n");
                for signal in signals {
                    body.push_str(&format!("- `{signal}`\n"));
                }
            }
        }
        if let Some(gap) = interpreter_process
            .get("evidence_gap")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("\nEvidence gap: {gap}\n"));
        }
        body.push_str("\nInvestigation priority: inspect the script/application entrypoint and the runtime; prefer an entrypoint/application fix unless the evidence proves the interpreter runtime itself is at fault.\n");
        if let Some(commands) = interpreter_process
            .get("recommended_next_steps")
            .and_then(Value::as_array)
        {
            let commands = commands
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !commands.is_empty() {
                body.push_str("\nInterpreter-aware follow-up:\n");
                for command in commands {
                    body.push_str(&format!("- `{command}`\n"));
                }
            }
        }
    }
    if let Some(perl_process) = details.get("perl_process").and_then(Value::as_object) {
        body.push_str("\n## Perl Process Context\n\n");
        if let Some(signals) = perl_process
            .get("detection_signals")
            .and_then(Value::as_array)
        {
            let signals = signals
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !signals.is_empty() {
                body.push_str("Detection signals:\n");
                for signal in signals {
                    body.push_str(&format!("- `{signal}`\n"));
                }
            }
        }
        if let Some(script) = perl_process
            .get("suspected_script")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("\nSuspected script: `{script}`\n"));
        }
        if let Some(modules) = perl_process.get("module_options").and_then(Value::as_array) {
            let modules = modules
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .collect::<Vec<_>>();
            if !modules.is_empty() {
                body.push_str("\nPerl module options:\n");
                for module in modules {
                    body.push_str(&format!("- `{module}`\n"));
                }
            }
        }
        if let Some(gap) = perl_process
            .get("evidence_gap")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            body.push_str(&format!("\nEvidence gap: {gap}\n"));
        }
        if let Some(commands) = perl_process
            .get("follow_up_commands")
            .and_then(Value::as_array)
        {
            let commands = commands
                .iter()
                .filter_map(Value::as_str)
                .take(6)
                .collect::<Vec<_>>();
            if !commands.is_empty() {
                body.push_str("\nPerl-specific follow-up:\n");
                for command in commands {
                    body.push_str(&format!("- `{command}`\n"));
                }
            }
        }
    }
    if is_stuck_process {
        if let Some(io_excerpt) = details.get("io_excerpt").and_then(Value::as_str) {
            body.push_str("\n## I/O Snapshot\n\n```text\n");
            body.push_str(io_excerpt);
            body.push_str("\n```\n");
        }
        if let Some(stack_excerpt) = details.get("stack_excerpt").and_then(Value::as_str) {
            body.push_str("\n## Kernel Stack Excerpt\n\n```text\n");
            body.push_str(stack_excerpt);
            body.push_str("\n```\n");
        }
        if let Some(storage_wait) = details.get("storage_wait").and_then(Value::as_object) {
            body.push_str("\n## Storage Wait Correlation\n\n");
            if let Some(owner_hint) = storage_wait.get("owner_hint").and_then(Value::as_str) {
                body.push_str(&format!("Likely owner: {owner_hint}\n"));
            }
            if let Some(signals) = storage_wait.get("signals").and_then(Value::as_array) {
                let signals = signals
                    .iter()
                    .filter_map(Value::as_str)
                    .take(8)
                    .collect::<Vec<_>>();
                if !signals.is_empty() {
                    body.push_str("\nSignals:\n");
                    for signal in signals {
                        body.push_str(&format!("- `{signal}`\n"));
                    }
                }
            }
            if let Some(steps) = storage_wait
                .get("recommended_next_steps")
                .and_then(Value::as_array)
            {
                let steps = steps
                    .iter()
                    .filter_map(Value::as_str)
                    .take(5)
                    .collect::<Vec<_>>();
                if !steps.is_empty() {
                    body.push_str("\nStorage-specific follow-up:\n");
                    for step in steps {
                        body.push_str(&format!("- {step}\n"));
                    }
                }
            }
        }
    }

    body.push_str("\n## Validation Steps\n\n");
    if is_stuck_process {
        body.push_str("1. Confirm the process is still in `D` state with `ps -p <pid> -o pid,stat,wchan:40,comm`.\n");
        body.push_str("2. Re-read `/proc/<pid>/stack`, `/proc/<pid>/wchan`, and `/proc/<pid>/fd` to confirm the blocking path still points at the same wait site.\n");
        body.push_str("3. If you intervene on the suspected filesystem or mount backend, verify the process leaves `D` state instead of simply moving to a different wait site.\n");
    } else if is_desktop_resume {
        if desktop_issue_variant == "sddm-greeter-nss-compat-crash" {
            body.push_str("1. Re-read the latest greeter coredump with `coredumpctl debug <pid> --debugger-arguments='-batch -ex \"thread apply all bt\"'` and confirm the stack still includes `libnvidia-tls`, `getpwnam`, or `nss_compat` frames.\n");
            body.push_str("2. Inspect `/etc/nsswitch.conf` and verify whether `passwd`, `group`, or `shadow` still use `compat`; if they do, check whether `/etc/passwd`, `/etc/group`, and `/etc/shadow` actually contain any `+` or `-` compat entries.\n");
            body.push_str("3. After switching to `files systemd` or otherwise correcting the NSS configuration, restart `sddm` and verify the greeter stays up, connects to the daemon, and no longer logs `HelperExitStatus(11)`.\n");
        } else {
            body.push_str("1. Reproduce one suspend/resume cycle and confirm the journal still shows the same graphics-driver errors right before or right after resume.\n");
            body.push_str("2. Check whether `Xorg`, `kwin_x11`, or the display manager are crashing with the same signals and backtraces.\n");
            body.push_str("3. If you change the kernel, Mesa, Xorg driver, or session type, verify the desktop comes back cleanly after resume and the journal no longer shows the same display-stack failure markers.\n");
        }
    } else if is_desktop_graphics_session {
        body.push_str("1. Reproduce the launch failure and confirm the journal still shows the same `libEGL`, `MESA-LOADER`, `qt.qpa.wayland`, or compositor-hang markers.\n");
        body.push_str("2. Check whether DBus/systemd-launched desktop apps and portal helpers inherit the expected session environment (`WAYLAND_DISPLAY`, `XDG_CURRENT_DESKTOP`, `XDG_SESSION_TYPE`) and whether screenshot requests fail with `org.kde.KWin.ScreenShot2.Error.Cancelled` or a render-node mismatch.\n");
        body.push_str("3. Compare `kwin_wayland`, `xdg-desktop-portal`, `xdg-desktop-portal-kde`, Mesa, Qt, GPU-driver package versions, and the active GLX alternative (`update-alternatives --display glx`), then verify whether a coherent desktop stack or corrected default-GPU routing removes the shared warnings and crashes.\n");
    } else if is_desktop_input_config {
        body.push_str("1. Inspect `~/.config/kxkbrc`, `~/.config/kglobalshortcutsrc`, and `/etc/default/keyboard` together and confirm the layout list, `LayoutLoopCount`, and XKB options still match the diagnosis above.\n");
        body.push_str("2. Re-test the main shortcut path and the legacy XKB options path separately, and confirm whether only one of them preserves normal Caps Lock behavior under Wayland.\n");
        body.push_str("3. If you disable stale legacy options or `Configure Layouts`, verify whether the runtime behavior now matches the visible KCM state and whether the spare layout stops entering the normal cycle unexpectedly.\n");
    } else if is_oom_kill {
        body.push_str("1. Confirm the kernel is still logging OOM activity with `journalctl -k -g 'Out of memory|Killed process|oom-kill'`.\n");
        body.push_str("2. Check whether the same package or cgroup repeatedly gets selected as the OOM victim under the same workload.\n");
        body.push_str("3. Compare the victim's memory footprint and cgroup context before and after any package, workload, or memory-limit change.\n");
    } else {
        body.push_str("1. Confirm the process still shows sustained CPU time with `systemd-cgtop`, `top`, or `ps -p <pid> -o %cpu,stat,comm`.\n");
        body.push_str("2. Re-run a short syscall sample and confirm the dominant syscalls still match the sequence above.\n");
        body.push_str("3. Collect a fresh multi-thread userspace backtrace with `gdb --batch -p <pid> -ex 'thread apply all bt full' -ex detach -ex quit` and confirm the same thread clusters still dominate.\n");
        body.push_str("4. If you change the package, compare a fresh perf sample, backtrace, and strace excerpt to make sure the loop disappears rather than simply moving elsewhere.\n");
    }

    body.push_str("\n## Next Step\n\n");
    if acquisition_error.is_some() {
        body.push_str("Treat this as an upstream-report-ready diagnosis. Include the summary above, plus the evidence bundle path below, when filing the bug.\n");
    } else {
        if is_stuck_process
            && details
                .get("likely_external_root_cause")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            if details
                .get("storage_wait")
                .and_then(|value| value.get("family"))
                .and_then(Value::as_str)
                == Some("bcachefs")
            {
                body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points at bcachefs or its backing block device, so the next action is to verify filesystem progress, moving/copygc/reconcile state, and sibling D-state waits before filing a package bug or proposing a source patch.\n");
            } else {
                body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points below user space, so the next action is usually a kernel, mount, or storage investigation rather than a package patch.\n");
            }
        } else if is_desktop_resume {
            if desktop_issue_variant == "sddm-greeter-nss-compat-crash" {
                body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points at display-manager startup and NSS configuration, so the next action is usually a system-configuration fix or distro integration bug report rather than a narrow application patch.\n");
            } else {
                body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points at the graphics stack around suspend/resume, so the next action is usually a kernel, Mesa, Xorg-driver, or compositor investigation rather than a narrow package patch.\n");
            }
        } else if is_desktop_graphics_session {
            body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points at the shared Wayland/compositor/graphics stack, so the next action is usually a KWin, portal, Mesa, Qt, GLX/default-GPU routing, or GPU-driver investigation rather than a narrow application patch.\n");
        } else if is_desktop_input_config {
            body.push_str("Treat this as the diagnosis half of the pipeline. The evidence currently points at Plasma keyboard layout configuration and legacy XKB behavior on Wayland, so the next action is usually a `plasma-desktop` KCM/runtime investigation or an upstream/distro bug report rather than a generic graphics-stack patch.\n");
        } else if is_oom_kill {
            body.push_str("Treat this as the diagnosis half of the pipeline. The next action is to decide whether the application is growing unreasonably, the workload needs limits, or the host is simply under-provisioned for the current memory demand.\n");
        } else {
            body.push_str("Treat this as the diagnosis half of the pipeline. A patch attempt should focus on the subsystem implicated by the dominant evidence above.\n");
        }
    }

    body.push_str("\n## Evidence Bundle\n\n");
    body.push_str(&format!(
        "Full local evidence: `{}`\n",
        evidence_path.display()
    ));
    body
}

fn native_executable_public_evidence_gap(provenance: &Value) -> String {
    let executable_name = provenance
        .get("executable_name")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("the executable");
    format!(
        "Fixer captured native userspace executable {executable_name}, but no Debian package or source package owns that executable."
    )
}

pub fn annotate_process_investigation_report_blocker(
    bundle_dir: &Path,
    blocker: &str,
) -> Result<()> {
    let evidence_path = bundle_dir.join("evidence.json");
    let summary_path = bundle_dir.join("proposal.md");
    let raw = fs::read(&evidence_path)
        .with_context(|| format!("failed to read {}", evidence_path.display()))?;
    let mut evidence: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", evidence_path.display()))?;
    evidence["automatic_patch_blocker"] = json!(blocker);
    evidence["automatic_patch_blocker_kind"] = json!(process_investigation_blocker_kind(blocker));
    if process_investigation_blocker_kind(blocker) == "workspace" {
        evidence["workspace_error"] = json!(blocker);
    }
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;

    let opportunity: OpportunityRecord = serde_json::from_value(
        evidence
            .get("opportunity")
            .cloned()
            .ok_or_else(|| anyhow!("missing opportunity in {}", evidence_path.display()))?,
    )?;
    let package = evidence
        .get("package")
        .cloned()
        .filter(|value| !value.is_null())
        .map(serde_json::from_value::<InstalledPackageMetadata>)
        .transpose()?;
    let system = evidence.get("system").cloned().unwrap_or_else(|| json!({}));
    fs::write(
        &summary_path,
        render_process_investigation_report(
            &opportunity,
            package.as_ref(),
            &system,
            &evidence_path,
            Some(blocker),
        ),
    )?;
    Ok(())
}

fn render_local_remediation_sql(opportunity: &OpportunityRecord) -> Result<String> {
    let details = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let subsystem = details
        .get("subsystem")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if subsystem != "postgres-collation" {
        return Err(anyhow!(
            "deterministic local remediation is not implemented for subsystem `{subsystem}`"
        ));
    }
    let database_name = details
        .get("database_name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("postgres collation remediation is missing `database_name`"))?;
    let affected_indexes = affected_index_candidates(&details);
    let mut sql = String::new();
    if affected_indexes.is_empty() {
        sql.push_str(
            "-- No collation-dependent btree indexes were identified by the dependency query.\n",
        );
        sql.push_str(
            "-- Review range-partitioned text keys manually before refreshing the recorded version.\n",
        );
    } else {
        for index in &affected_indexes {
            sql.push_str(&format!(
                "REINDEX INDEX {};\n",
                sql_qualified_ident(&index.index_name)
            ));
        }
    }
    sql.push_str(&format!(
        "ALTER DATABASE {} REFRESH COLLATION VERSION;\n",
        sql_ident(database_name)
    ));
    Ok(sql)
}

fn render_local_remediation_report(
    opportunity: &OpportunityRecord,
    package: Option<&InstalledPackageMetadata>,
    system: &Value,
    evidence_path: &std::path::Path,
    remediation_sql_path: &std::path::Path,
) -> Result<String> {
    let details = opportunity
        .evidence
        .get("details")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let database_name = details
        .get("database_name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("postgres collation remediation is missing `database_name`"))?;
    let cluster_name = details
        .get("cluster_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let cluster_version = details
        .get("cluster_version")
        .and_then(Value::as_i64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let port = details
        .get("port")
        .and_then(Value::as_str)
        .unwrap_or("5432");
    let stored_version = details
        .get("stored_collation_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let actual_version = details
        .get("actual_collation_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let verification_query = format!(
        "SELECT datname, datcollversion, pg_database_collation_actual_version(oid) FROM pg_database WHERE datname = {}",
        sql_literal(database_name)
    );
    let connect_command = format!("psql -p {port} -U postgres -d {database_name}");
    let affected_indexes = affected_index_candidates(&details);
    let pg_amcheck_command = pg_amcheck_command(&details, database_name, port, &affected_indexes);

    let mut body = String::new();
    body.push_str("# Deterministic Remediation Plan\n\n");
    body.push_str("## Summary\n\n");
    body.push_str(&format!(
        "- Issue: PostgreSQL collation version mismatch\n- Database: `{}`\n- Cluster: `{}/{}`\n- Stored collation version: `{}`\n- Actual system collation version: `{}`\n- OS: `{}`\n",
        database_name,
        cluster_version,
        cluster_name,
        stored_version,
        actual_version,
        system
            .get("os_pretty_name")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
    ));
    if let Some(package) = package {
        body.push_str(&format!(
            "- Package: `{}` {}\n",
            package.package_name,
            package
                .installed_version
                .as_deref()
                .map(|version| format!("({version})"))
                .unwrap_or_default()
        ));
    }

    body.push_str("\n## Why This Needs Action\n\n");
    body.push_str("PostgreSQL records the collation version that a database was built against. When the operating system's locale data changes, the stored version can drift from the current system version. That can leave locale-sensitive indexes and sort order assumptions stale until they are rebuilt.\n\n");
    body.push_str("A quick `pg_amcheck` pass is useful triage when it is available, but it should not be treated as proof that rebuilding can be skipped after a libc collation change.\n\n");

    body.push_str("## Candidate Indexes\n\n");
    if affected_indexes.is_empty() {
        body.push_str("Fixer did not find any collation-dependent btree indexes with the dependency query for this database.\n\n");
    } else {
        body.push_str(&format!(
            "Fixer found `{}` candidate btree indexes that use non-`C`/`POSIX` libc collations:\n\n",
            affected_indexes.len()
        ));
        for index in affected_indexes.iter().take(20) {
            body.push_str(&format!(
                "- `{}` on `{}` using collation `{}`\n",
                index.index_name, index.table_name, index.collation_name
            ));
        }
        if affected_indexes.len() > 20 {
            body.push_str(&format!(
                "- ... and {} more listed in the evidence bundle\n",
                affected_indexes.len() - 20
            ));
        }
        body.push('\n');
    }

    body.push_str("## Proposed Fix\n\n");
    body.push_str("Run the verification and SQL below in a maintenance window, because targeted `REINDEX INDEX` still takes strong locks and should not race with normal writes.\n\n");
    if let Some(pg_amcheck_command) = &pg_amcheck_command {
        body.push_str("Suggested `pg_amcheck` smoke test:\n\n```bash\n");
        body.push_str(pg_amcheck_command);
        body.push_str("\n```\n\n");
    } else {
        body.push_str("`pg_amcheck` was not found on this host. If it is installed in a versioned PostgreSQL bin directory, call it explicitly before reindexing.\n\n");
    }
    body.push_str("Remediation SQL:\n\n```sql\n");
    body.push_str(&fs::read_to_string(remediation_sql_path).unwrap_or_default());
    body.push_str("```\n\n");

    body.push_str("## Suggested Execution\n\n");
    body.push_str(&format!(
        "1. Stop or quiesce application writes to `{database_name}`.\n2. Run `pg_amcheck` first if available and review any failures.\n3. Run `{connect_command}` and execute the SQL from `{}`.\n4. Re-run the verification query below.\n5. Retest application code paths that depend on locale-sensitive ordering or indexing.\n\n",
        remediation_sql_path.display()
    ));

    body.push_str("Verification query:\n\n```sql\n");
    body.push_str(&verification_query);
    body.push_str(";\n```\n\n");

    if let Some(warning_excerpt) = details
        .get("detection_warning_excerpt")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        body.push_str("## Detection Warning\n\n```text\n");
        body.push_str(warning_excerpt);
        body.push_str("\n```\n\n");
    }

    body.push_str("## Evidence Bundle\n\n");
    body.push_str(&format!(
        "- Full local evidence: `{}`\n- Remediation SQL: `{}`\n",
        evidence_path.display(),
        remediation_sql_path.display(),
    ));
    Ok(body)
}

fn render_complaint_plan(
    opportunity: &OpportunityRecord,
    complaint_text: &str,
    collection_report: Option<&ComplaintCollectionReport>,
    related: &[SharedOpportunity],
    system: &Value,
    desktop_diagnosis: &Value,
    candidate_packages: &Value,
    runtime_constraints: &Value,
    related_desktop_summary: &Value,
    evidence_path: &std::path::Path,
) -> String {
    let mut body = String::new();
    let (visibility, sharing) = complaint_visibility_summary(&opportunity.state);
    body.push_str("# Complaint Triage Plan\n\n");
    body.push_str("## Complaint\n\n");
    body.push_str(complaint_text.trim());
    body.push_str("\n\n");

    body.push_str("## What Fixer Did\n\n");
    body.push_str(&format!(
        "- Complaint opportunity: `#{}`\n- Score: `{}`\n- Visibility: {}\n- Sharing: {}\n",
        opportunity.id, opportunity.score, visibility, sharing
    ));
    if let Some(report) = collection_report {
        body.push_str(&format!(
            "- Immediate collection: `{}` capabilities, `{}` artifacts, `{}` findings\n",
            report.capabilities_seen, report.artifacts_seen, report.findings_seen
        ));
    } else {
        body.push_str("- Immediate collection: skipped\n");
    }
    if let Some(session_type) = system.get("session_type").and_then(Value::as_str) {
        body.push_str(&format!(
            "- Session type: `{}`\n",
            session_type.to_uppercase()
        ));
    }
    if let Some(desktop) = system.get("current_desktop").and_then(Value::as_str) {
        body.push_str(&format!("- Desktop session: `{desktop}`\n"));
    }

    if let Some(candidates) = candidate_packages
        .as_array()
        .filter(|items| !items.is_empty())
    {
        body.push_str("\n## Candidate Fix Targets\n\n");
        for candidate in candidates.iter().take(4) {
            let package_name = candidate
                .get("package_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            body.push_str(&format!("- Package: `{package_name}`"));
            if let Some(source_package) = candidate.get("source_package").and_then(Value::as_str) {
                body.push_str(&format!(" (source `{source_package}`)"));
            }
            if let Some(score) = candidate.get("match_score").and_then(Value::as_u64) {
                body.push_str(&format!(", match score `{score}`"));
            }
            if let Some(corroboration) =
                candidate.get("corroboration_count").and_then(Value::as_u64)
            {
                body.push_str(&format!(", corroborated by `{corroboration}` finding(s)"));
            }
            body.push('\n');
            if let Some(installed_version) =
                candidate.get("installed_version").and_then(Value::as_str)
            {
                body.push_str(&format!("  Installed: `{installed_version}`\n"));
            }
            if let Some(candidate_version) =
                candidate.get("candidate_version").and_then(Value::as_str)
            {
                body.push_str(&format!("  Candidate: `{candidate_version}`\n"));
            }
            if let Some(reasons) = candidate.get("reasons").and_then(Value::as_array) {
                let reasons = reasons.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                if !reasons.is_empty() {
                    body.push_str(&format!("  Why: `{}`\n", reasons.join(", ")));
                }
            }
            if let Some(ids) = candidate
                .get("related_opportunity_ids")
                .and_then(Value::as_array)
            {
                let ids = ids
                    .iter()
                    .filter_map(Value::as_i64)
                    .map(|id| format!("#{id}"))
                    .collect::<Vec<_>>();
                if !ids.is_empty() {
                    body.push_str(&format!("  Related opportunities: `{}`\n", ids.join(", ")));
                }
            }
        }
    }

    if let Some(summary) = desktop_diagnosis.get("summary").and_then(Value::as_str) {
        body.push_str("\n## Initial Diagnosis\n\n");
        body.push_str(summary);
        body.push_str("\n\n");
        if let Some(app_name) = desktop_diagnosis.get("app_name").and_then(Value::as_str) {
            body.push_str(&format!("- Likely affected app: `{app_name}`\n"));
        }
        if let Some(package_name) = desktop_diagnosis
            .get("package_name")
            .and_then(Value::as_str)
        {
            body.push_str(&format!("- Likely package: `{package_name}`\n"));
        }
        if let Some(session_hint) = desktop_diagnosis
            .get("session_hint")
            .and_then(Value::as_str)
        {
            body.push_str(&format!("- Session hint: `{session_hint}`\n"));
        }
        if let Some(subsystems) = desktop_diagnosis
            .get("suspected_subsystems")
            .and_then(Value::as_array)
        {
            let subsystems = subsystems
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            if !subsystems.is_empty() {
                body.push_str(&format!(
                    "- Suspected subsystem: `{}`\n",
                    subsystems.join(", ")
                ));
            }
        }
        if let Some(markers) = desktop_diagnosis.get("markers").and_then(Value::as_array) {
            let markers = markers.iter().filter_map(Value::as_str).collect::<Vec<_>>();
            if !markers.is_empty() {
                body.push_str(&format!(
                    "- Markers seen in complaint: `{}`\n",
                    markers.join(", ")
                ));
            }
        }
        if let Some(package_metadata) = desktop_diagnosis.get("package_metadata") {
            if let Some(installed_version) = package_metadata
                .get("installed_version")
                .and_then(Value::as_str)
            {
                body.push_str(&format!("- Installed version: `{installed_version}`\n"));
            }
            if let Some(candidate_version) = package_metadata
                .get("candidate_version")
                .and_then(Value::as_str)
            {
                body.push_str(&format!("- Candidate version: `{candidate_version}`\n"));
            }
            if let Some(report_url) = package_metadata.get("report_url").and_then(Value::as_str) {
                body.push_str(&format!("- Suggested report URL: `{report_url}`\n"));
            }
        }
    }
    if let Some(summary) = runtime_constraints.get("summary").and_then(Value::as_str) {
        body.push_str("\n## Runtime Constraints\n\n");
        body.push_str(summary);
        body.push_str("\n\n");
        if let Some(package_name) = runtime_constraints
            .get("package_name")
            .and_then(Value::as_str)
        {
            body.push_str(&format!(
                "- Package in collected config evidence: `{package_name}`\n"
            ));
        }
        if let Some(session_type) = runtime_constraints
            .get("session_type")
            .and_then(Value::as_str)
        {
            body.push_str(&format!(
                "- Session type in collected evidence: `{session_type}`\n"
            ));
        }
        if let Some(loop_count) = runtime_constraints
            .get("layout_loop_count")
            .and_then(Value::as_u64)
        {
            body.push_str(&format!("- Spare-layout loop count: `{loop_count}`\n"));
        }
        if let Some(layout_count) = runtime_constraints
            .get("layout_count")
            .and_then(Value::as_u64)
        {
            body.push_str(&format!("- Configured layout count: `{layout_count}`\n"));
        }
        if runtime_constraints
            .get("caps_switch_enabled")
            .and_then(Value::as_bool)
            == Some(true)
        {
            body.push_str("- Caps-based XKB switching is enabled in the collected config.\n");
        }
        if runtime_constraints
            .get("system_layout_mismatch")
            .and_then(Value::as_bool)
            == Some(true)
        {
            body.push_str(
                "- The collected KDE layout list differs from `/etc/default/keyboard`.\n",
            );
        }
        if let Some(shortcut) = runtime_constraints
            .get("switch_to_next_shortcut")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            body.push_str(&format!(
                "- Global `Switch to Next Keyboard Layout` shortcut: `{shortcut}`\n"
            ));
        }
        if let Some(shortcut) = runtime_constraints
            .get("switch_to_last_used_shortcut")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            body.push_str(&format!(
                "- Global `Switch to Last-Used Keyboard Layout` shortcut: `{shortcut}`\n"
            ));
        }
    }
    if let Some(summary) = related_desktop_summary
        .get("summary")
        .and_then(Value::as_str)
    {
        body.push_str("\n## Correlated Desktop Signals\n\n");
        body.push_str(summary);
        body.push_str("\n\n");
        if let Some(apps) = related_desktop_summary
            .get("affected_apps")
            .and_then(Value::as_array)
        {
            let apps = apps.iter().filter_map(Value::as_str).collect::<Vec<_>>();
            if !apps.is_empty() {
                body.push_str(&format!("- Affected apps: `{}`\n", apps.join(", ")));
            }
        }
        if let Some(marker_count) = related_desktop_summary
            .get("marker_match_count")
            .and_then(Value::as_u64)
        {
            body.push_str(&format!(
                "- Matching desktop warning records: `{marker_count}`\n"
            ));
        }
        if let Some(crash_count) = related_desktop_summary
            .get("crash_count")
            .and_then(Value::as_u64)
            .filter(|count| *count > 0)
        {
            body.push_str(&format!("- Matched crash records: `{crash_count}`\n"));
        }
    }

    if related.is_empty() {
        body.push_str("\n## Related Local Evidence\n\n");
        body.push_str("Fixer did not find any strong local matches for this complaint yet.\n\n");
        body.push_str("## Suggested Next Steps\n\n");
        if desktop_diagnosis.get("summary").is_some() {
            body.push_str("1. Reproduce the launch failure while `fixerd` is running so Fixer can catch a matching crash or warning.\n");
            body.push_str("2. Run `fixer collect` immediately after the failure, then check `fixer crashes` and `fixer warnings` for fresh Qt, Mesa, Wayland, or compositor evidence.\n");
            body.push_str("3. If this looks Wayland-specific, retest once under X11 if available, or note explicitly that it only fails on Wayland.\n");
            body.push_str("4. Re-run `fixer complain` and paste the exact command, package version, and any new stderr or journal excerpts.\n");
        } else {
            body.push_str("1. Reproduce the issue while `fixerd` is running.\n");
            body.push_str("2. Run `fixer collect` again right after reproduction.\n");
            body.push_str(
                "3. Check `fixer crashes`, `fixer warnings`, and `fixer hotspots` for new evidence.\n",
            );
            body.push_str("4. Re-run `fixer complain` with more concrete wording such as package names, commands, or symptoms.\n");
        }
    } else {
        body.push_str("\n## Related Local Evidence\n\n");
        for item in related.iter().take(8) {
            body.push_str(&format!(
                "- Opportunity `#{}` [{}] score `{}`: {}",
                item.opportunity.id,
                item.opportunity.kind,
                item.opportunity.score,
                item.opportunity.title
            ));
            if let Some(package_name) = item.finding.package_name.as_deref() {
                body.push_str(&format!(" (package `{package_name}`)"));
            }
            body.push_str(&format!("\n  Summary: {}\n", item.opportunity.summary));
        }

        let crash_count = related
            .iter()
            .filter(|item| item.opportunity.kind == "crash")
            .count();
        let warning_count = related
            .iter()
            .filter(|item| item.opportunity.kind == "warning")
            .count();
        let hotspot_count = related
            .iter()
            .filter(|item| item.opportunity.kind == "hotspot")
            .count();
        let candidate_count = candidate_packages
            .as_array()
            .map(|items| items.len())
            .unwrap_or(0);

        body.push_str("\n## Suggested Next Steps\n\n");
        let mut step = 1;
        if candidate_count > 0 {
            body.push_str(&format!(
                "{step}. Start with the top candidate fix target above and inspect its strongest corroborating opportunity with `fixer inspect <id>`.\n"
            ));
            step += 1;
        }
        if runtime_constraints.get("summary").is_some() {
            body.push_str(&format!(
                "{step}. Treat this as a config/runtime mismatch first: compare the KCM’s global shortcut path with the legacy XKB options path, and prefer disabling stale layout-management or legacy XKB settings before chasing a generic compositor or Mesa regression.\n"
            ));
            step += 1;
            body.push_str(&format!(
                "{step}. If the collected evidence points at `plasma-desktop` on Wayland, run `fixer propose-fix <id> --engine deterministic` or `--engine codex` against that package before investigating unrelated desktop-stack warnings.\n"
            ));
            step += 1;
        }
        if crash_count > 0 {
            body.push_str(&format!(
                "{step}. Inspect the matched crash opportunities first with `fixer inspect <id>` because they are the strongest evidence for this complaint.\n"
            ));
            step += 1;
        }
        if warning_count > 0 {
            body.push_str(&format!(
                "{step}. Review the matched warnings to see whether they explain the symptom or point at the owning package/service.\n"
            ));
            step += 1;
        }
        if related_desktop_summary.get("summary").is_some() {
            body.push_str(&format!(
                "{step}. Treat repeated EGL or Qt startup warnings across multiple apps as a shared graphics-session problem first, and compare KWin, portal, GLX/default-GPU routing, and GPU-driver state before blaming a single application.\n"
            ));
            step += 1;
        }
        if hotspot_count > 0 {
            body.push_str(&format!(
                "{step}. Review the matched hotspots for hot functions and owning packages, then decide whether this is a performance regression or expected workload.\n"
            ));
            step += 1;
        }
        body.push_str(&format!(
            "{step}. If one of the matched opportunities is the real issue, run `fixer propose-fix <id> --engine deterministic` first, then escalate to `--engine codex` only when there is a patchable repo.\n"
        ));
    }

    body.push_str("\n## Evidence Bundle\n\n");
    body.push_str(&format!(
        "Full local evidence: `{}`\n",
        evidence_path.display()
    ));
    body
}

fn complaint_visibility_summary(state: &str) -> (&'static str, &'static str) {
    if state == "local-only" {
        (
            "private to this machine",
            "not eligible for sync until you opt in",
        )
    } else {
        ("local triage first", "eligible for sync on next upload")
    }
}

fn diagnose_desktop_app_failure(complaint_text: &str, system: &Value) -> Value {
    let lower = complaint_text.to_ascii_lowercase();
    let marker_specs = [
        ("libegl", "libEGL"),
        ("mesa-loader", "MESA-LOADER"),
        ("qthreadstorage", "QThreadStorage"),
        ("error.cancelled", "Error.Cancelled"),
        ("screenshot got cancelled", "Screenshot got cancelled"),
        ("qt.qpa", "qt.qpa"),
        ("wayland_display", "WAYLAND_DISPLAY"),
        ("drm", "DRM"),
        ("gbm", "GBM"),
        ("glx", "GLX"),
        ("egl", "EGL"),
    ];
    let markers = marker_specs
        .into_iter()
        .filter_map(|(needle, label)| lower.contains(needle).then_some(label.to_string()))
        .collect::<BTreeSet<_>>();
    let app_specs = [
        ("spectacle", "spectacle", "spectacle"),
        ("plasmashell", "plasmashell", "plasma-workspace"),
        ("kwin_wayland", "kwin_wayland", "kwin-wayland"),
        ("kwin-wayland", "kwin_wayland", "kwin-wayland"),
        ("kwin_x11", "kwin_x11", "kwin-x11"),
        ("kwin-x11", "kwin_x11", "kwin-x11"),
        ("pipewire", "pipewire", "pipewire"),
        (
            "xdg-desktop-portal",
            "xdg-desktop-portal",
            "xdg-desktop-portal",
        ),
        ("qt6", "qt6", "qt6-base"),
        ("mesa", "mesa", "mesa-utils"),
    ];
    let app_match = app_specs
        .into_iter()
        .find(|(needle, _, _)| lower.contains(needle));
    let app_name = app_match.map(|(_, app_name, _)| app_name.to_string());
    let package_name = app_match.map(|(_, _, package_name)| package_name.to_string());

    let mut suspected_subsystems = BTreeSet::new();
    if lower.contains("libegl")
        || lower.contains("mesa-loader")
        || lower.contains("egl")
        || lower.contains("drm")
        || lower.contains("gbm")
    {
        suspected_subsystems.insert("graphics stack".to_string());
    }
    let has_explicit_wayland_marker = lower.contains("qt.qpa.wayland")
        || lower.contains("wayland_display")
        || lower.contains("wayland compositor doesn't seem to be processing events fast enough")
        || lower.contains("kwin_wayland")
        || lower.contains("kwin_wayland_drm");
    if has_explicit_wayland_marker {
        suspected_subsystems.insert("wayland session".to_string());
    }
    if lower.contains("qthreadstorage")
        || lower.contains("qt.qpa")
        || lower.contains("qt")
        || app_name.as_deref() == Some("spectacle")
    {
        suspected_subsystems.insert("qt desktop app".to_string());
    }
    if lower.contains("portal")
        || lower.contains("screen")
        || lower.contains("screenshot")
        || lower.contains("error.cancelled")
        || lower.contains("screenshot got cancelled")
    {
        suspected_subsystems.insert("desktop portal or capture path".to_string());
    }

    if app_name.is_none() && markers.is_empty() && suspected_subsystems.is_empty() {
        return Value::Null;
    }

    let session_hint = if lower.contains("wayland")
        || system
            .get("session_type")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("wayland"))
    {
        Some("Wayland".to_string())
    } else if lower.contains("x11")
        || system
            .get("session_type")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("x11"))
    {
        Some("X11".to_string())
    } else {
        None
    };
    let package_metadata = package_name
        .as_deref()
        .and_then(|name| resolve_installed_package_metadata(name).ok())
        .map(|metadata| json!(metadata))
        .unwrap_or(Value::Null);
    let target = app_name
        .clone()
        .unwrap_or_else(|| "the affected app".to_string());
    let summary = if suspected_subsystems.contains("graphics stack")
        && suspected_subsystems.contains("wayland session")
    {
        format!(
            "The complaint text looks like a desktop-app launch failure in `{target}` with Wayland and graphics-stack markers. This could be a Wayland, Mesa, compositor, or Qt integration issue rather than a Fixer-local problem."
        )
    } else if suspected_subsystems.contains("graphics stack") {
        format!(
            "The complaint text looks like `{target}` is failing in the local graphics stack. The pasted stderr mentions EGL or Mesa loader problems, which often point at Mesa, the compositor, or a driver mismatch."
        )
    } else {
        format!(
            "The complaint text looks like `{target}` is failing during desktop-app startup. The pasted markers suggest a Qt or session-integration issue worth checking in local crashes, warnings, and package metadata."
        )
    };

    json!({
        "app_name": app_name,
        "package_name": package_name,
        "summary": summary,
        "session_hint": session_hint,
        "markers": markers.into_iter().collect::<Vec<_>>(),
        "suspected_subsystems": suspected_subsystems.into_iter().collect::<Vec<_>>(),
        "package_metadata": package_metadata,
    })
}

#[derive(Debug, Clone, Serialize)]
struct ComplaintPackageCandidate {
    package_name: String,
    source_package: String,
    installed_version: Option<String>,
    candidate_version: Option<String>,
    upgrade_available: bool,
    match_score: usize,
    corroboration_count: usize,
    reasons: Vec<String>,
    related_opportunity_ids: Vec<i64>,
}

#[derive(Debug, Default)]
struct ComplaintPackageAccumulator {
    match_score: usize,
    corroboration_count: usize,
    reasons: BTreeSet<String>,
    related_opportunity_ids: BTreeSet<i64>,
}

fn complaint_keyword_weight(keyword: &str) -> usize {
    match keyword {
        "wayland" | "x11" | "kde" | "desktop" | "session" | "dialog" => 0,
        "settings" => 2,
        "lock" => 0,
        "keyboard" | "layout" | "switch" | "caps" | "spare" | "language" | "migration"
        | "input" => 2,
        _ => 1,
    }
}

fn complaint_keywords(input: &str) -> BTreeSet<String> {
    const STOP_WORDS: &[&str] = &[
        "the", "and", "that", "this", "with", "have", "from", "into", "when", "then", "after",
        "before", "just", "like", "does", "dont", "doesnt", "cant", "wont", "issue", "problem",
        "broken", "wrong", "please", "need", "make", "sure", "all", "also", "not", "for", "one",
        "two", "three", "via", "menu", "main", "extended", "properly", "weird", "keeps", "keep",
        "work", "disable",
    ];
    input
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| token.len() >= 3)
        .filter(|token| !STOP_WORDS.contains(&token.as_str()))
        .collect()
}

fn complaint_candidate_score(keywords: &BTreeSet<String>, candidate: &SharedOpportunity) -> usize {
    let mut haystacks = vec![
        candidate.opportunity.title.to_ascii_lowercase(),
        candidate.opportunity.summary.to_ascii_lowercase(),
        candidate.finding.title.to_ascii_lowercase(),
        candidate.finding.summary.to_ascii_lowercase(),
    ];
    if let Some(artifact_name) = candidate.finding.artifact_name.as_deref() {
        haystacks.push(artifact_name.to_ascii_lowercase());
    }
    if let Some(package_name) = candidate.finding.package_name.as_deref() {
        haystacks.push(package_name.to_ascii_lowercase());
    }
    if let Some(package_name) = candidate
        .opportunity
        .evidence
        .get("package_name")
        .and_then(Value::as_str)
    {
        haystacks.push(package_name.to_ascii_lowercase());
    }

    keywords
        .iter()
        .map(|keyword| {
            let weight = complaint_keyword_weight(keyword);
            if weight > 0 && haystacks.iter().any(|haystack| haystack.contains(keyword)) {
                weight
            } else {
                0
            }
        })
        .sum()
}

fn complaint_candidate_reasons(
    keywords: &BTreeSet<String>,
    candidate: &SharedOpportunity,
) -> Vec<String> {
    let haystack = format!(
        "{}\n{}\n{}\n{}",
        candidate.opportunity.title,
        candidate.opportunity.summary,
        candidate.finding.summary,
        candidate
            .finding
            .artifact_name
            .as_deref()
            .unwrap_or_default()
    )
    .to_ascii_lowercase();
    let mut reasons = keywords
        .iter()
        .filter(|keyword| {
            complaint_keyword_weight(keyword) > 0 && haystack.contains(keyword.as_str())
        })
        .take(3)
        .cloned()
        .collect::<Vec<_>>();
    if let Some(package_name) = candidate.finding.package_name.as_deref() {
        reasons.push(format!("package:{package_name}"));
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

fn rank_complaint_package_candidates(complaint_text: &str, related: &[SharedOpportunity]) -> Value {
    let keywords = complaint_keywords(complaint_text);
    let mut packages: BTreeMap<String, ComplaintPackageAccumulator> = BTreeMap::new();

    for item in related {
        let score = complaint_candidate_score(&keywords, item);
        let package_names = [
            item.finding.package_name.as_deref(),
            item.opportunity
                .evidence
                .get("package_name")
                .and_then(Value::as_str),
        ]
        .into_iter()
        .flatten()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
        for package_name in package_names {
            let entry = packages.entry(package_name).or_default();
            entry.match_score += score;
            entry.corroboration_count += 1;
            entry.related_opportunity_ids.insert(item.opportunity.id);
            for reason in complaint_candidate_reasons(&keywords, item) {
                entry.reasons.insert(reason);
            }
        }
    }

    let mut ranked = packages
        .into_iter()
        .map(|(package_name, data)| {
            let metadata = resolve_installed_package_metadata(&package_name).ok();
            ComplaintPackageCandidate {
                package_name: metadata
                    .as_ref()
                    .map(|item| item.package_name.clone())
                    .unwrap_or_else(|| package_name.clone()),
                source_package: metadata
                    .as_ref()
                    .map(|item| item.source_package.clone())
                    .unwrap_or(package_name),
                installed_version: metadata
                    .as_ref()
                    .and_then(|item| item.installed_version.clone()),
                candidate_version: metadata
                    .as_ref()
                    .and_then(|item| item.candidate_version.clone()),
                upgrade_available: metadata.as_ref().is_some_and(|item| item.upgrade_available),
                match_score: data.match_score,
                corroboration_count: data.corroboration_count,
                reasons: data.reasons.into_iter().collect(),
                related_opportunity_ids: data.related_opportunity_ids.into_iter().collect(),
            }
        })
        .filter(|candidate| candidate.match_score > 0)
        .collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        right
            .match_score
            .cmp(&left.match_score)
            .then_with(|| right.corroboration_count.cmp(&left.corroboration_count))
            .then_with(|| left.package_name.cmp(&right.package_name))
    });
    json!(ranked)
}

fn summarize_related_desktop_signals(related: &[SharedOpportunity]) -> Value {
    let marker_needles = [
        "libegl",
        "mesa-loader",
        "qthreadstorage",
        "qt.qpa",
        "wayland",
    ];
    let mut affected_apps = BTreeSet::new();
    let mut marker_match_count = 0u64;
    let mut crash_count = 0u64;

    for item in related {
        let haystack = format!(
            "{}\n{}\n{}",
            item.finding.title, item.finding.summary, item.finding.details
        )
        .to_ascii_lowercase();
        if marker_needles
            .iter()
            .any(|needle| haystack.contains(needle))
        {
            marker_match_count += 1;
            if item.finding.kind == "crash" {
                crash_count += 1;
            }
            if let Some(name) = item
                .finding
                .artifact_name
                .as_deref()
                .or(item.finding.package_name.as_deref())
                .or_else(|| {
                    item.opportunity
                        .evidence
                        .get("package_name")
                        .and_then(Value::as_str)
                })
            {
                affected_apps.insert(name.to_string());
            }
        }
    }

    if marker_match_count == 0 {
        return Value::Null;
    }

    let summary = if affected_apps.len() >= 2 {
        format!(
            "Fixer found the same EGL, Mesa, Qt, or Wayland startup markers in {} related opportunities across multiple apps. That pattern usually points at the current desktop session, compositor, portal, or graphics stack rather than a single app-specific bug.",
            marker_match_count
        )
    } else if crash_count > 0 {
        format!(
            "Fixer found matching desktop startup markers alongside {} related crash record(s). That combination suggests a shared Qt or graphics-session startup failure, not just a one-off warning.",
            crash_count
        )
    } else {
        format!(
            "Fixer found {} related warning record(s) with the same desktop startup markers, which is enough to suspect a shared session or graphics-stack issue.",
            marker_match_count
        )
    };

    json!({
        "summary": summary,
        "affected_apps": affected_apps.into_iter().collect::<Vec<_>>(),
        "marker_match_count": marker_match_count,
        "crash_count": crash_count,
    })
}

fn summarize_related_input_config_constraints(
    system: &Value,
    related: &[SharedOpportunity],
) -> Value {
    let session_type = system
        .get("session_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !session_type.eq_ignore_ascii_case("wayland") {
        return Value::Null;
    }

    let Some(candidate) = related.iter().find(|item| {
        item.finding.kind == "investigation"
            && item
                .finding
                .details
                .get("subsystem")
                .and_then(Value::as_str)
                == Some("desktop-input-config")
    }) else {
        return Value::Null;
    };

    let details = &candidate.finding.details;
    let package_name = details
        .get("package_name")
        .and_then(Value::as_str)
        .or(candidate.finding.package_name.as_deref())
        .unwrap_or("unknown");
    let layout_count = details.get("layout_count").and_then(Value::as_u64);
    let loop_count = details.get("layout_loop_count").and_then(Value::as_u64);
    let caps_switch_enabled = details
        .get("caps_switch_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let spare_layouts_enabled = details
        .get("spare_layouts_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let system_layout_mismatch = details
        .get("system_layout_mismatch")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !caps_switch_enabled && !spare_layouts_enabled && !system_layout_mismatch {
        return Value::Null;
    }

    let mut clauses = Vec::new();
    if spare_layouts_enabled {
        let loop_text = loop_count
            .map(|count| count.to_string())
            .unwrap_or_else(|| "a reduced".to_string());
        let layout_text = layout_count
            .map(|count| count.to_string())
            .unwrap_or_else(|| "multiple".to_string());
        clauses.push(format!(
            "the collected KDE config keeps `{layout_text}` layouts with `LayoutLoopCount={loop_text}`"
        ));
    }
    if caps_switch_enabled {
        clauses.push("the collected config also enables Caps-based XKB switching".to_string());
    }
    if system_layout_mismatch {
        clauses.push("the KDE layout list differs from `/etc/default/keyboard`".to_string());
    }

    let summary = format!(
        "Fixer found evidence that `{package_name}` is carrying keyboard-layout state from Plasma’s X11-oriented configuration path while the active session is Wayland: {}. That usually means the running session may honor the global shortcut path and legacy XKB options differently, so the immediate fix target is the KCM/runtime mismatch rather than a generic graphics-stack regression.",
        clauses.join(", ")
    );

    json!({
        "summary": summary,
        "package_name": package_name,
        "session_type": session_type,
        "layout_count": layout_count,
        "layout_loop_count": loop_count,
        "caps_switch_enabled": caps_switch_enabled,
        "spare_layouts_enabled": spare_layouts_enabled,
        "system_layout_mismatch": system_layout_mismatch,
        "switch_to_next_shortcut": details.get("switch_to_next_shortcut").cloned().unwrap_or(Value::Null),
        "switch_to_last_used_shortcut": details.get("switch_to_last_used_shortcut").cloned().unwrap_or(Value::Null),
    })
}

fn collect_system_context() -> Value {
    let os_release = read_text(std::path::Path::new("/etc/os-release")).unwrap_or_default();
    let os_pretty_name = parse_os_release_field(&os_release, "PRETTY_NAME");
    let os_bug_report_url = parse_os_release_field(&os_release, "BUG_REPORT_URL");
    let kernel = command_output_with_timeout(
        "uname",
        &["-srmo"],
        StdDuration::from_secs(PROPOSAL_HELPER_COMMAND_TIMEOUT_SECONDS),
    )
    .ok();
    json!({
        "os_pretty_name": os_pretty_name,
        "os_bug_report_url": os_bug_report_url,
        "kernel": kernel,
        "session_type": std::env::var("XDG_SESSION_TYPE").ok(),
        "wayland_display": std::env::var("WAYLAND_DISPLAY").ok(),
        "display": std::env::var("DISPLAY").ok(),
        "current_desktop": std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .or_else(|| std::env::var("DESKTOP_SESSION").ok()),
    })
}

fn parse_os_release_field(raw: &str, field_name: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        if name.trim() == field_name {
            Some(value.trim().trim_matches('"').to_string())
        } else {
            None
        }
    })
}

fn sanitize_command_line_for_report(raw: &str) -> String {
    raw.split_whitespace()
        .map(sanitize_urlish_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_urlish_token(token: &str) -> String {
    let Some((scheme_start, scheme)) = ["zoommtg://", "https://", "http://"]
        .iter()
        .find_map(|scheme| token.find(scheme).map(|index| (index, *scheme)))
    else {
        return token.to_string();
    };

    let prefix = &token[..scheme_start];
    let url_with_suffix = &token[scheme_start..];
    let suffix_len = url_with_suffix
        .chars()
        .rev()
        .take_while(|ch| matches!(ch, '\'' | '"' | ')' | ']' | '}'))
        .count();
    let split_index = url_with_suffix.len().saturating_sub(suffix_len);
    let (url, suffix) = url_with_suffix.split_at(split_index);
    let sanitized_url = sanitize_url_query(url, scheme);
    format!("{prefix}{sanitized_url}{suffix}")
}

fn sanitize_url_query(url: &str, scheme: &str) -> String {
    if !url.starts_with(scheme) {
        return url.to_string();
    }
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let sanitized_query = query
        .split('&')
        .map(|part| match part.split_once('=') {
            Some((key, value)) if is_safe_report_query_key(key) => format!("{key}={value}"),
            Some((key, _value)) => format!("{key}=<redacted>"),
            None => part.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}?{sanitized_query}")
}

fn is_safe_report_query_key(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(), "action" | "browser")
}

fn suggested_report_destination(
    package: &InstalledPackageMetadata,
    system: &Value,
) -> Option<(String, String)> {
    if let Some(report_url) = &package.report_url {
        return Some((
            report_url.clone(),
            package
                .report_url_source
                .clone()
                .unwrap_or_else(|| "package metadata".to_string()),
        ));
    }
    system
        .get("os_bug_report_url")
        .and_then(Value::as_str)
        .filter(|url| !url.trim().is_empty())
        .map(|url| (url.to_string(), "os-release BUG_REPORT_URL".to_string()))
}

fn sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn sql_qualified_ident(name: &str) -> String {
    name.split('.').map(sql_ident).collect::<Vec<_>>().join(".")
}

fn sql_literal(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

#[derive(Debug, Clone)]
struct AffectedIndexCandidate {
    table_name: String,
    index_name: String,
    collation_name: String,
}

fn affected_index_candidates(details: &Value) -> Vec<AffectedIndexCandidate> {
    details
        .get("affected_index_candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            Some(AffectedIndexCandidate {
                table_name: item.get("table_name")?.as_str()?.to_string(),
                index_name: item.get("index_name")?.as_str()?.to_string(),
                collation_name: item.get("collation_name")?.as_str()?.to_string(),
            })
        })
        .collect()
}

fn pg_amcheck_command(
    details: &Value,
    database_name: &str,
    port: &str,
    affected_indexes: &[AffectedIndexCandidate],
) -> Option<String> {
    if affected_indexes.is_empty() {
        return None;
    }
    let binary = details.get("pg_amcheck_path").and_then(Value::as_str)?;
    let mut parts = vec![
        binary.to_string(),
        "-p".to_string(),
        port.to_string(),
        "-U".to_string(),
        "postgres".to_string(),
        "-d".to_string(),
        database_name.to_string(),
        "--install-missing".to_string(),
        "--parent-check".to_string(),
        "--rootdescend".to_string(),
        "--checkunique".to_string(),
        "--verbose".to_string(),
    ];
    for index in affected_indexes {
        parts.push(format!("--index={}", index.index_name));
    }
    Some(parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::{
        build_compact_patch_retry_prompt, classify_codex_failure, diagnose_desktop_app_failure,
        extract_git_add_paths_from_response, filter_generated_public_diff_blocks,
        git_workspace_args, initialize_workspace_git_baseline, is_generated_public_diff_path,
        load_published_codex_session, parse_review_verdict, pg_amcheck_command,
        prepare_codex_job_with_prior_patch, primary_model_rate_limit_active,
        process_investigation_blocker_kind, rank_complaint_package_candidates,
        remember_primary_model_rate_limit, render_complaint_plan, render_external_bug_report,
        render_local_remediation_report, render_local_remediation_sql,
        render_process_investigation_report, render_public_session_git_diff,
        sanitize_command_line_for_report, should_retry_after_compaction_failure,
        should_use_spark_for_weak_weekly_budget, suggested_report_destination,
        summarize_related_desktop_signals, summarize_related_input_config_constraints,
        timeout_error_summary,
    };
    use super::{
        PROPOSAL_STATE_DEFERRED, PROPOSAL_STATE_DIAGNOSIS, codex_bundle_has_source_diff,
        codex_provider_deferred_until, create_proposal, load_codex_job_status, run_codex_process,
        transient_provider_failure,
    };
    use crate::config::FixerConfig;
    use crate::models::{
        CodexJobStatus, FindingInput, FindingRecord, InstalledPackageMetadata, ObservedArtifact,
        OpportunityRecord, PatchAttempt, PreparedWorkspace, SharedOpportunity,
    };
    use crate::storage::Store;
    use serde_json::{Value, json};
    use std::ffi::OsString;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    #[test]
    fn redacts_url_query_values_in_report_command_lines() {
        let raw =
            "/opt/zoom/zoom $'zoommtg:///join?action=join&confno=123456&pwd=secret&browser=chrome'";
        let sanitized = sanitize_command_line_for_report(raw);
        assert!(sanitized.contains(
            "zoommtg:///join?action=join&confno=<redacted>&pwd=<redacted>&browser=chrome'"
        ));
        assert!(!sanitized.contains("123456"));
        assert!(!sanitized.contains("secret"));
    }

    #[test]
    fn renders_warning_reports_for_non_crash_opportunities() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "warning".to_string(),
            title: "AppArmor denial in rsyslogd".to_string(),
            score: 64,
            state: "open".to_string(),
            summary: "AppArmor denied rsyslogd: create net unix/dgram".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "apparmor",
                    "line": "audit: apparmor DENIED",
                    "profile": "rsyslogd",
                    "comm": "rsyslogd",
                    "operation": "create",
                    "class": "net",
                    "family": "unix",
                    "sock_type": "dgram"
                },
                "package_name": "rsyslog"
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-28T00:00:00Z".to_string(),
            updated_at: "2026-03-28T00:00:00Z".to_string(),
        };
        let package = InstalledPackageMetadata {
            package_name: "rsyslog".to_string(),
            source_package: "rsyslog".to_string(),
            installed_version: Some("1.0".to_string()),
            candidate_version: Some("1.0".to_string()),
            architecture: Some("amd64".to_string()),
            maintainer: Some("Darafei Praliaskouski <me@komzpa.net>".to_string()),
            vendor: Some("Debian".to_string()),
            homepage: Some("https://www.rsyslog.com".to_string()),
            report_url: Some("https://bugs.debian.org/rsyslog".to_string()),
            report_url_source: Some("test".to_string()),
            status: Some("installed".to_string()),
            apt_policy_raw: None,
            apt_origins: vec!["https://deb.debian.org/debian sid/main amd64 Packages".to_string()],
            upgrade_available: false,
            update_command: None,
            cloneable_homepage: false,
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux test",
        });
        let rendered = render_external_bug_report(
            &opportunity,
            &package,
            &system,
            Path::new("/tmp/evidence.json"),
        );
        assert!(rendered.contains("# External Issue Report Draft"));
        assert!(rendered.contains("Suggested report URL: `https://bugs.debian.org/rsyslog`"));
        assert!(rendered.contains("Profile: `rsyslogd`"));
        assert!(rendered.contains("Socket type: `dgram`"));
    }

    #[test]
    fn falls_back_to_os_bug_report_url_when_package_metadata_has_none() {
        let package = InstalledPackageMetadata {
            package_name: "rsyslog".to_string(),
            source_package: "rsyslog".to_string(),
            installed_version: Some("1.0".to_string()),
            candidate_version: Some("1.0".to_string()),
            architecture: Some("amd64".to_string()),
            maintainer: Some("Darafei Praliaskouski <me@komzpa.net>".to_string()),
            vendor: Some("Debian".to_string()),
            homepage: Some("https://www.rsyslog.com".to_string()),
            report_url: None,
            report_url_source: None,
            status: Some("installed".to_string()),
            apt_policy_raw: None,
            apt_origins: Vec::new(),
            upgrade_available: false,
            update_command: None,
            cloneable_homepage: false,
        };
        let system = json!({
            "os_bug_report_url": "https://bugs.debian.org/",
        });
        assert_eq!(
            suggested_report_destination(&package, &system),
            Some((
                "https://bugs.debian.org/".to_string(),
                "os-release BUG_REPORT_URL".to_string()
            ))
        );
    }

    #[test]
    fn kernel_warning_reports_surface_kernel_module_context() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "warning".to_string(),
            title: "Kernel warning".to_string(),
            score: 64,
            state: "open".to_string(),
            summary: "iwlwifi missed_beacons warning".to_string(),
            evidence: json!({
                "details": {
                    "line": "kernel: iwlwifi 0000:04:00.0: missed_beacons:21",
                    "kernel_module": "iwlwifi",
                    "kernel_module_path": "/lib/modules/6.19.8+deb14-amd64/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.xz"
                },
                "package_name": "linux-image-6.19.8+deb14-amd64"
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-28T00:00:00Z".to_string(),
            updated_at: "2026-03-28T00:00:00Z".to_string(),
        };
        let package = InstalledPackageMetadata {
            package_name: "linux-image-6.19.8+deb14-amd64".to_string(),
            source_package: "linux-signed-amd64".to_string(),
            installed_version: Some("6.19.8-1".to_string()),
            candidate_version: Some("6.19.8-1".to_string()),
            architecture: Some("amd64".to_string()),
            maintainer: Some("Debian Kernel Team <debian-kernel@lists.debian.org>".to_string()),
            vendor: Some("Debian".to_string()),
            homepage: Some("https://www.kernel.org/".to_string()),
            report_url: Some("https://bugs.debian.org/".to_string()),
            report_url_source: Some("test".to_string()),
            status: Some("installed".to_string()),
            apt_policy_raw: None,
            apt_origins: vec!["https://deb.debian.org/debian sid/main amd64 Packages".to_string()],
            upgrade_available: false,
            update_command: None,
            cloneable_homepage: false,
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.8+deb14-amd64",
        });
        let rendered = render_external_bug_report(
            &opportunity,
            &package,
            &system,
            Path::new("/tmp/evidence.json"),
        );
        assert!(rendered.contains("iwlwifi kernel warning on Debian GNU/Linux forky/sid"));
        assert!(rendered.contains("Kernel module: `iwlwifi`"));
        assert!(rendered.contains("Kernel module path: `/lib/modules/6.19.8+deb14-amd64/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.xz`"));
    }

    #[test]
    fn renders_postgres_collation_remediation() {
        let opportunity = OpportunityRecord {
            id: 1,
            finding_id: 1,
            kind: "warning".to_string(),
            title: "PostgreSQL collation mismatch in postgres on 18/main".to_string(),
            score: 92,
            state: "open".to_string(),
            summary:
                "Database `postgres` stores collation version `2.42` but the system reports `2.43`."
                    .to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "postgres-collation",
                    "cluster_name": "main",
                    "cluster_version": 18,
                    "port": "5432",
                    "database_name": "postgres",
                    "stored_collation_version": "2.42",
                    "actual_collation_version": "2.43",
                    "pg_amcheck_path": "/usr/lib/postgresql/18/bin/pg_amcheck",
                    "affected_index_candidates": [
                        {
                            "table_name": "public.users",
                            "index_name": "public.users_name_idx",
                            "collation_name": "default",
                            "index_definition": "CREATE INDEX users_name_idx ON public.users USING btree (name)"
                        },
                        {
                            "table_name": "public.users",
                            "index_name": "public.users_email_idx",
                            "collation_name": "default",
                            "index_definition": "CREATE INDEX users_email_idx ON public.users USING btree (email)"
                        }
                    ],
                    "detection_warning_excerpt": "WARNING: database \"postgres\" has a collation version mismatch"
                },
                "package_name": "postgresql-18"
            }),
            repo_root: None,
            ecosystem: Some("postgres".to_string()),
            created_at: "2026-03-28T00:00:00Z".to_string(),
            updated_at: "2026-03-28T00:00:00Z".to_string(),
        };
        let sql = render_local_remediation_sql(&opportunity).unwrap();
        assert!(sql.contains("REINDEX INDEX \"public\".\"users_name_idx\";"));
        assert!(sql.contains("REINDEX INDEX \"public\".\"users_email_idx\";"));
        assert!(sql.contains("ALTER DATABASE \"postgres\" REFRESH COLLATION VERSION;"));

        let dir = tempfile::tempdir().unwrap();
        let sql_path = dir.path().join("remediation.sql");
        std::fs::write(&sql_path, sql.as_bytes()).unwrap();
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
        });
        let rendered = render_local_remediation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            &sql_path,
        )
        .unwrap();
        assert!(rendered.contains("PostgreSQL collation version mismatch"));
        assert!(rendered.contains("public.users_name_idx"));
        assert!(rendered.contains("public.users_email_idx"));
        assert!(rendered.contains("Suggested `pg_amcheck` smoke test"));
        assert!(rendered.contains("--index=public.users_name_idx"));
        assert!(rendered.contains("ALTER DATABASE \"postgres\" REFRESH COLLATION VERSION;"));
        assert!(
            rendered.contains("WARNING: database \"postgres\" has a collation version mismatch")
        );
    }

    #[test]
    fn pg_amcheck_command_is_omitted_when_binary_is_missing() {
        let details = json!({});
        assert!(pg_amcheck_command(&details, "postgres", "5432", &[]).is_none());
    }

    #[test]
    fn runaway_investigation_reports_include_root_cause_and_validation_steps() {
        let opportunity = OpportunityRecord {
            id: 7,
            finding_id: 7,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for kdeconnectd".to_string(),
            score: 90,
            state: "open".to_string(),
            summary: "kdeconnectd is stuck in a likely dbus spin loop.".to_string(),
            evidence: json!({
                "package_name": "kdeconnect",
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "kdeconnectd" },
                    "sampled_pid": 4242,
                    "loop_classification": "dbus-spin",
                    "loop_confidence": 0.91,
                    "loop_explanation": "Repeated recvmsg/sendmsg activity against the DBus socket suggests a message-loop spin.",
                    "top_hot_symbols": [
                        "QDBusConnection::send (82.10% in libQt6DBus.so.6)",
                        "KdeConnect::LanLinkProvider::onMessage (11.40% in kdeconnectd)"
                    ],
                    "top_syscalls": [
                        { "name": "recvmsg", "count": 122 },
                        { "name": "sendmsg", "count": 121 },
                        { "name": "ppoll", "count": 120 }
                    ],
                    "dominant_sequence": ["recvmsg", "sendmsg", "ppoll"],
                    "process_state": "R (running)",
                    "wchan": "do_epoll_wait",
                    "command_line": "/usr/libexec/kdeconnectd --replace"
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some("could not acquire source package automatically"),
        );
        assert!(rendered.contains("Runaway CPU Investigation Report"));
        assert!(rendered.contains("dbus-spin"));
        assert!(rendered.contains("QDBusConnection::send"));
        assert!(rendered.contains("recvmsg x122"));
        assert!(rendered.contains("Validation Steps"));
        assert!(rendered.contains("workspace"));
    }

    #[test]
    fn runaway_investigation_reports_backfill_local_executable_source_context() {
        let opportunity = OpportunityRecord {
            id: 79,
            finding_id: 79,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for synthetic-runner".to_string(),
            score: 95,
            state: "open".to_string(),
            summary: "synthetic-runner is stuck in a likely unknown userspace loop.".to_string(),
            evidence: json!({
                "artifact_path": "/usr/local/bin/synthetic-runner",
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": {
                        "name": "synthetic-runner",
                        "path": "/usr/local/bin/synthetic-runner",
                        "package_name": null
                    },
                    "sampled_pid": 4243,
                    "loop_classification": "unknown-userspace-loop",
                    "loop_confidence": 0.42
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 7.1-amd64"
        });

        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some("could not acquire source package automatically"),
        );

        assert!(rendered.contains("Native Executable Source"));
        assert!(rendered.contains("Executable: `synthetic-runner`"));
        assert!(rendered.contains("Fixer captured native userspace executable synthetic-runner"));
        assert!(rendered.contains("Find the upstream project or local checkout"));
    }

    #[test]
    fn runaway_investigation_reports_redact_native_executable_gap_paths() {
        let opportunity = OpportunityRecord {
            id: 80,
            finding_id: 80,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for aurora-agent".to_string(),
            score: 95,
            state: "open".to_string(),
            summary: "aurora-agent is stuck in a likely unknown userspace loop.".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": {
                        "name": "aurora-agent",
                        "path": "/home/user/private/bin/aurora-agent",
                        "package_name": null
                    },
                    "native_executable_provenance": {
                        "executable_name": "aurora-agent",
                        "executable_path": "/home/user/private/bin/aurora-agent",
                        "evidence_gap": "Fixer captured a native userspace process at /home/user/private/bin/aurora-agent, but no Debian package or source package owns that executable.",
                        "recommended_next_steps": [
                            "Find the upstream project or local checkout that installed aurora-agent before asking Fixer for a source patch."
                        ]
                    }
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-05-27T00:00:00Z".to_string(),
            updated_at: "2026-05-27T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 7.1-amd64"
        });

        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some("could not acquire source package automatically"),
        );

        assert!(rendered.contains("Native Executable Source"));
        assert!(rendered.contains("Executable: `aurora-agent`"));
        assert!(rendered.contains("Fixer captured native userspace executable aurora-agent"));
        assert!(!rendered.contains("/home/user/private"));
    }

    #[test]
    fn runaway_investigation_reports_include_perl_process_context() {
        let opportunity = OpportunityRecord {
            id: 78,
            finding_id: 78,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for perl".to_string(),
            score: 106,
            state: "open".to_string(),
            summary: "perl is stuck in a likely busy poll loop.".to_string(),
            evidence: json!({
                "package_name": "perl-base",
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "perl" },
                    "sampled_pid": 4017,
                    "loop_classification": "busy-poll",
                    "loop_confidence": 0.78,
                    "loop_explanation": "The trace repeatedly returns to pselect6 without meaningful blocking.",
                    "top_hot_symbols": ["Perl_runops_standard (100.00% in perl)"],
                    "top_syscalls": [{ "name": "pselect6", "count": 4 }],
                    "dominant_sequence": ["pselect6", "pselect6", "pselect6"],
                    "interpreter_process": {
                        "detection_signals": [
                            "process command resolves to perl interpreter"
                        ],
                        "interpreter": "perl",
                        "interpreter_executable": "/usr/bin/perl",
                        "entrypoint_kind": "script",
                        "suspected_entrypoint": "./daemon.pl",
                        "entrypoint_package_name": "example-daemon",
                        "runtime_package_name": "perl-base",
                        "evidence_gap": "Fixer saw a perl interpreter loop and a script entrypoint, but it did not prove whether the tight loop comes from script/application logic or from the runtime itself.",
                        "recommended_next_steps": [
                            "Inspect the perl script or module entrypoint first; only patch the interpreter/runtime after proving it mishandles the workload."
                        ]
                    },
                    "perl_process": {
                        "detection_signals": [
                            "hot DSO belongs to a Perl package",
                            "perf sample contains Perl interpreter frames"
                        ],
                        "suspected_script": "./daemon.pl",
                        "module_options": ["AnyEvent"],
                        "evidence_gap": "Fixer saw a Perl interpreter loop and script-level launch hints, but it did not retain a Perl-level stack tying the poll loop to a script line or module call.",
                        "follow_up_commands": [
                            "strace -ttT -f -e trace=pselect6,select,poll,ppoll,epoll_wait,nanosleep,clock_nanosleep -p <pid>"
                        ]
                    }
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-05-01T00:00:00Z".to_string(),
            updated_at: "2026-05-01T00:00:00Z".to_string(),
        };
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &json!({}),
            Path::new("/tmp/evidence.json"),
            None,
        );

        assert!(rendered.contains("Perl Process Context"));
        assert!(rendered.contains("Interpreter Process Context"));
        assert!(rendered.contains("Suspected entrypoint: `./daemon.pl`"));
        assert!(rendered.contains("Entrypoint package: `example-daemon`"));
        assert!(rendered.contains("prefer an entrypoint/application fix"));
        assert!(rendered.contains("Suspected script: `./daemon.pl`"));
        assert!(rendered.contains("Evidence gap: Fixer saw a Perl interpreter loop"));
        assert!(rendered.contains("Perl-specific follow-up"));
        assert!(rendered.contains("pselect6"));
    }

    #[test]
    fn runaway_process_report_explains_weak_evidence_blocker() {
        let opportunity = OpportunityRecord {
            id: 77,
            finding_id: 77,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 88,
            state: "open".to_string(),
            summary: "postgres likely remains stuck in an unclassified userspace loop.".to_string(),
            evidence: json!({
                "package_name": "postgresql-18",
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "postgres" },
                    "sampled_pid": 86846,
                    "loop_classification": "unknown-userspace-loop",
                    "loop_confidence": 0.42,
                    "loop_explanation": "Fixer collected a CPU-hot process sample but could not derive a stronger hypothesis yet.",
                    "process_state": "S (sleeping)",
                    "wchan": "do_epoll_wait"
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-04-30T00:00:00Z".to_string(),
            updated_at: "2026-04-30T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let blocker = "the collected evidence is too weak to tie the loop to a specific source code path, so Fixer skipped an automatic package patch attempt";
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some(blocker),
        );

        assert_eq!(process_investigation_blocker_kind(blocker), "evidence");
        assert!(rendered.contains("not specific enough for a safe automatic source patch"));
        assert!(rendered.contains("Automatic patch evidence blocker"));
        assert!(!rendered.contains("Workspace acquisition blocker"));
    }

    #[test]
    fn stuck_process_investigation_reports_explain_d_state_waits() {
        let opportunity = OpportunityRecord {
            id: 8,
            finding_id: 8,
            kind: "investigation".to_string(),
            title: "Stuck D-state investigation for rg".to_string(),
            score: 88,
            state: "open".to_string(),
            summary: "rg has 3 processes stuck in `D` state.".to_string(),
            evidence: json!({
                "package_name": "ripgrep",
                "details": {
                    "subsystem": "stuck-process",
                    "profile_target": { "name": "rg" },
                    "sampled_pid": 7331,
                    "runtime_seconds": 981,
                    "loop_classification": "fuse-wait",
                    "loop_confidence": 0.91,
                    "loop_explanation": "The kernel stack and wait channel point to FUSE request handling.",
                    "process_state": "D (disk sleep)",
                    "wchan": "fuse_wait_answer",
                    "fd_targets": [
                        "/mnt/problematic-tree",
                        "/mnt/problematic-tree/src"
                    ],
                    "io_excerpt": "read_bytes: 0\nwrite_bytes: 0",
                    "stack_excerpt": "fuse_wait_answer\nrequest_wait_answer\n",
                    "storage_wait": {
                        "family": "block-writeback",
                        "owner_hint": "backing filesystem or block device",
                        "signals": ["submit_bio"],
                        "recommended_next_steps": [
                            "Map the sampled process fd/cwd/root paths to a mount and backing block device before filing a package bug."
                        ]
                    },
                    "likely_external_root_cause": true
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            None,
        );
        assert!(rendered.contains("Stuck Process Investigation Report"));
        assert!(rendered.contains("Age of sampled process at capture: `981` seconds"));
        assert!(rendered.contains("fuse-wait"));
        assert!(rendered.contains("fuse_wait_answer"));
        assert!(rendered.contains("/mnt/problematic-tree"));
        assert!(rendered.contains("Storage Wait Correlation"));
        assert!(rendered.contains("backing filesystem or block device"));
        assert!(rendered.contains("submit_bio"));
        assert!(rendered.contains("kernel, mount, or storage investigation"));
    }

    #[test]
    fn oom_kill_investigation_reports_explain_kernel_victim_selection() {
        let opportunity = OpportunityRecord {
            id: 9,
            finding_id: 9,
            kind: "investigation".to_string(),
            title: "OOM kill investigation for element-desktop".to_string(),
            score: 108,
            state: "open".to_string(),
            summary: "element-desktop was killed by the kernel OOM killer.".to_string(),
            evidence: json!({
                "package_name": "element-desktop",
                "details": {
                    "subsystem": "oom-kill",
                    "profile_target": { "name": "element-desktop" },
                    "pid": 2415866,
                    "loop_classification": "kernel-oom-kill",
                    "loop_confidence": 1.0,
                    "loop_explanation": "The kernel OOM killer explicitly selected and terminated the process.",
                    "invoker": "MainThread",
                    "task_memcg": "/user.slice/user-1000.slice/user@1000.service/app.slice/app-element\\x2ddesktop@1cf7c2c7954847c9a04e1e68b4e8e95b.service",
                    "total_vm_kb": 1464797676u64,
                    "anon_rss_kb": 204948u64,
                    "file_rss_kb": 164u64,
                    "shmem_rss_kb": 15408u64,
                    "oom_score_adj": 300
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux trixie/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some("could not acquire source package automatically"),
        );
        assert!(rendered.contains("OOM Kill Investigation Report"));
        assert!(rendered.contains("Why Fixer Believes This Was an OOM Kill"));
        assert!(rendered.contains("Anonymous RSS at kill time"));
        assert!(rendered.contains("MainThread"));
        assert!(rendered.contains("journalctl -k -g 'Out of memory|Killed process|oom-kill'"));
    }

    #[test]
    fn desktop_resume_investigation_reports_explain_disappearing_desktop() {
        let opportunity = OpportunityRecord {
            id: 10,
            finding_id: 10,
            kind: "investigation".to_string(),
            title: "Desktop resume failure investigation for radeon X11 desktop".to_string(),
            score: 109,
            state: "open".to_string(),
            summary: "After suspend/resume, radeon X11 desktop failed: Xorg, kwin_x11 crashed after GPU/display errors, and sddm restarted the display stack.".to_string(),
            evidence: json!({
                "package_name": "linux-image-6.19.8+deb14-amd64",
                "details": {
                    "subsystem": "desktop-resume",
                    "profile_target": { "name": "radeon X11 desktop" },
                    "loop_classification": "resume-display-failure",
                    "loop_confidence": 0.99,
                    "loop_explanation": "Fixer correlated suspend/resume timing with graphics stack errors, desktop-process crashes, and display-manager restart attempts.",
                    "driver": "radeon",
                    "session_type": "x11",
                    "display_manager": "sddm",
                    "crashed_processes": ["Xorg", "kwin_x11"],
                    "gpu_error_lines": [
                        "Mar 30 01:38:57 tinycat kernel: radeon 0000:01:05.0: ring 0 stalled for more than 10240msec"
                    ],
                    "session_error_lines": [
                        "Mar 30 01:39:00 tinycat sddm[829]: Failed to read display number from pipe"
                    ],
                    "suspend_line": "Mar 30 00:41:40 tinycat kernel: PM: suspend entry (deep)",
                    "resume_line": "Mar 30 01:38:58 tinycat kernel: PM: suspend exit",
                    "likely_external_root_cause": true
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-30T01:38:58Z".to_string(),
            updated_at: "2026-03-30T01:38:58Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux trixie/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            None,
        );
        assert!(rendered.contains("Desktop Resume Failure Investigation Report"));
        assert!(rendered.contains("Why Fixer Believes Resume Broke The Desktop"));
        assert!(rendered.contains("Xorg, kwin_x11"));
        assert!(rendered.contains("Graphics Stack Errors"));
        assert!(rendered.contains("display-manager"));
        assert!(rendered.contains("kernel, Mesa, Xorg-driver, or compositor investigation"));
    }

    #[test]
    fn sddm_greeter_reports_explain_nss_compat_mismatch() {
        let opportunity = OpportunityRecord {
            id: 12,
            finding_id: 12,
            kind: "investigation".to_string(),
            title: "Desktop resume failure investigation for nvidia sddm greeter".to_string(),
            score: 120,
            state: "open".to_string(),
            summary: "sddm-greeter-qt6 crashed while resolving account data through NSS, and sddm kept restarting before the login prompt appeared.".to_string(),
            evidence: json!({
                "package_name": "nvidia-driver",
                "details": {
                    "subsystem": "desktop-resume",
                    "profile_target": { "name": "nvidia sddm greeter" },
                    "loop_classification": "sddm-greeter-nss-compat-crash",
                    "loop_confidence": 0.99,
                    "loop_explanation": "sddm-greeter-qt6 crashed while resolving account data through NSS, and sddm kept restarting before the login prompt appeared.",
                    "driver": "nvidia",
                    "session_type": "x11",
                    "display_manager": "sddm",
                    "issue_variant": "sddm-greeter-nss-compat-crash",
                    "suspected_root_cause": "NSS compat lookup mismatch",
                    "crashed_processes": ["sddm-greeter-qt6"],
                    "gpu_error_lines": [
                        "Apr 02 22:16:03 blackcat kernel: sddm-greeter-qt6[16832]: segfault at 0 ip 00007f5d3d113abc sp 00007ffd4e4b1cb0 error 4 in libnvidia-tls.so.555.58.02[7f5d3d112000+4000]"
                    ],
                    "session_error_lines": [
                        "Apr 02 22:16:03 blackcat sddm[15118]: Greeter stopped. SDDM::Auth::HelperExitStatus(11)"
                    ],
                    "root_cause_lines": [
                        "Apr 02 22:16:04 blackcat coredumpctl[17000]: #4  0x00007f5d3cb1c111 in _nss_compat_getpwnam_r () from /lib/x86_64-linux-gnu/libnss_compat.so.2",
                        "Apr 02 22:16:04 blackcat coredumpctl[17000]: passwd: compat systemd"
                    ],
                    "resume_line": "No suspend marker captured; greeter failed during display-manager startup.",
                    "likely_external_root_cause": true
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-04-02T00:00:00Z".to_string(),
            updated_at: "2026-04-02T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux trixie/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            None,
        );
        assert!(rendered.contains("greeter startup failure"));
        assert!(rendered.contains("NSS compat lookup mismatch"));
        assert!(rendered.contains("coredumpctl debug"));
        assert!(rendered.contains("/etc/nsswitch.conf"));
        assert!(rendered.contains("HelperExitStatus(11)"));
    }

    #[test]
    fn desktop_graphics_session_reports_explain_shared_wayland_failure() {
        let opportunity = OpportunityRecord {
            id: 13,
            finding_id: 13,
            kind: "investigation".to_string(),
            title: "Desktop graphics/session failure investigation for KDE Wayland desktop".to_string(),
            score: 118,
            state: "open".to_string(),
            summary: "Repeated EGL/Mesa/Qt desktop warnings affected spectacle, dolphin, kate on KDE WAYLAND, with crashes in spectacle.".to_string(),
            evidence: json!({
                "package_name": "kwin-wayland",
                "details": {
                    "subsystem": "desktop-graphics-session",
                    "profile_target": { "name": "KDE Wayland desktop" },
                    "loop_classification": "desktop-graphics-session-failure",
                    "loop_confidence": 0.96,
                    "loop_explanation": "Fixer correlated repeated EGL/Mesa/Qt warnings across multiple desktop apps with compositor or session instability, which points at a shared graphics/session failure rather than one broken app.",
                    "driver": "nvidia",
                    "session_type": "wayland",
                    "current_desktop": "KDE",
                    "compositor": "kwin_wayland",
                    "affected_apps": ["spectacle", "dolphin", "kate"],
                    "crashed_processes": ["spectacle"],
                    "warning_lines": [
                        "Apr 03 14:00:01 nucat spectacle[1144]: libEGL warning: failed to get driver name for fd -1",
                        "Apr 03 14:00:01 nucat spectacle[1144]: libEGL warning: MESA-LOADER: failed to retrieve device information"
                    ],
                    "session_error_lines": [
                        "Apr 03 14:00:03 nucat kwin_wayland_wrapper[1500]: kwin_wayland_drm: The main thread was hanging temporarily!"
                    ],
                    "crash_lines": [
                        "Apr 03 14:00:04 nucat systemd-coredump[1600]: Process 1144 (spectacle) of user 1000 terminated abnormally with signal 6/ABRT, processing..."
                    ],
                    "marker_kinds": ["egl-mesa", "wayland-session", "kwin-compositor", "coredump"],
                    "live_profile_summary": "Fixer attached a bounded live profile to kwin_wayland after compositor-stall markers and classified the live behavior as `busy-poll`.",
                    "live_profile_captured_at": "2026-04-03T10:00:03Z",
                    "suspected_root_cause": "busy-poll",
                    "top_hot_symbols": ["QEventDispatcherGlib::processEvents (73.10% in libQt6Core.so.6)"],
                    "dominant_sequence": ["ppoll", "recvmsg", "ppoll"],
                    "likely_external_root_cause": true
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-04-03T10:00:00Z".to_string(),
            updated_at: "2026-04-03T10:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux trixie/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            None,
        );
        assert!(rendered.contains("Desktop Graphics/Session Failure Investigation Report"));
        assert!(rendered.contains("Why Fixer Believes The Desktop Graphics Session Is Breaking"));
        assert!(rendered.contains("Affected apps: `spectacle, dolphin, kate`"));
        assert!(rendered.contains("Live profile captured at: `2026-04-03T10:00:03Z`"));
        assert!(rendered.contains("Suspected root cause: `busy-poll`"));
        assert!(rendered.contains("Diagnostic Markers"));
        assert!(rendered.contains("Desktop Graphics Warnings"));
        assert!(rendered.contains("Dominant Call Path"));
        assert!(rendered.contains("Repeated Loop Shape"));
        assert!(rendered.contains(
            "KWin, portal, Mesa, Qt, GLX/default-GPU routing, or GPU-driver investigation"
        ));
        assert!(rendered.contains("update-alternatives --display glx"));
    }

    #[test]
    fn desktop_input_config_reports_explain_wayland_kde_layout_mismatch() {
        let opportunity = OpportunityRecord {
            id: 13149,
            finding_id: 13149,
            kind: "investigation".to_string(),
            title: "KDE keyboard layout config investigation for KDE Wayland keyboard layout stack".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "KDE keyboard layout config enables 3 layouts with spare-layout loop count 2 and Caps Lock switching.".to_string(),
            evidence: json!({
                "package_name": "plasma-desktop",
                "details": {
                    "subsystem": "desktop-input-config",
                    "profile_target": { "name": "KDE Wayland keyboard layout stack" },
                    "loop_classification": "desktop-input-config-mismatch",
                    "loop_confidence": 0.97,
                    "loop_explanation": "Fixer collected live keyboard-layout config from Plasma, including loop-count, XKB options, and shortcut state, and found a mismatch between the KDE config path, legacy XKB options, and the active Wayland session.",
                    "session_type": "wayland",
                    "current_desktop": "KDE",
                    "layout_count": 3,
                    "layout_list": ["us", "ru", "by"],
                    "layout_loop_count": 2,
                    "caps_switch_enabled": true,
                    "switch_to_next_shortcut": "Meta+Alt+K",
                    "switch_to_last_used_shortcut": "Meta+Alt+L",
                    "system_layout_mismatch": true
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "now".to_string(),
            updated_at: "now".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.10+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            None,
        );
        assert!(rendered.contains("Desktop Input Configuration Investigation Report"));
        assert!(rendered.contains("Keyboard Layout Configuration Is Mismatched"));
        assert!(rendered.contains("Spare-layout loop count: `2`"));
        assert!(rendered.contains("Caps-based XKB switching: `enabled`"));
        assert!(rendered.contains("plasma-desktop"));
        assert!(rendered.contains("KCM/runtime investigation"));
    }

    #[test]
    fn process_investigation_report_mentions_codex_auth_blockers_explicitly() {
        let opportunity = OpportunityRecord {
            id: 11,
            finding_id: 11,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 106,
            state: "open".to_string(),
            summary: "postgres is stuck in a likely file not found retry loop.".to_string(),
            evidence: json!({
                "package_name": "postgresql-18",
                "details": {
                    "subsystem": "runaway-process",
                    "profile_target": { "name": "postgres" },
                    "loop_classification": "file-not-found-retry",
                    "loop_confidence": 0.84,
                    "loop_explanation": "The trace keeps retrying file lookups that fail with ENOENT.",
                    "top_hot_symbols": ["verify_compact_attribute (3.15% in postgres)"],
                    "top_syscalls": [{ "name": "openat", "count": 1428 }],
                    "process_state": "S (sleeping)",
                    "wchan": "ep_poll"
                }
            }),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-03-30T00:00:00Z".to_string(),
            updated_at: "2026-03-30T00:00:00Z".to_string(),
        };
        let system = json!({
            "os_pretty_name": "Debian GNU/Linux forky/sid",
            "kernel": "Linux 6.19.8+deb14-amd64"
        });
        let rendered = render_process_investigation_report(
            &opportunity,
            None,
            &system,
            Path::new("/tmp/evidence.json"),
            Some(
                "the current Codex auth lease is paused: auto-paused after 3 recent Codex failures",
            ),
        );
        assert!(rendered.contains("could not start the automated Codex pass"));
        assert!(rendered.contains("Automatic patch attempt blocker"));
        assert!(rendered.contains("Codex auth lease is paused"));
    }

    #[test]
    fn desktop_app_complaint_diagnosis_detects_spectacle_wayland_markers() {
        let system = json!({
            "session_type": "wayland",
            "current_desktop": "KDE",
        });
        let diagnosis = diagnose_desktop_app_failure(
            "spectacle dies on wayland with libEGL warning and MESA-LOADER noise\nQThreadStorage: entry 2 destroyed before end of thread",
            &system,
        );
        assert_eq!(
            diagnosis.get("app_name").and_then(Value::as_str),
            Some("spectacle")
        );
        assert_eq!(
            diagnosis.get("session_hint").and_then(Value::as_str),
            Some("Wayland")
        );
        let items = diagnosis
            .get("suspected_subsystems")
            .and_then(Value::as_array)
            .unwrap();
        assert!(
            items
                .iter()
                .any(|item| item.as_str() == Some("graphics stack"))
        );
    }

    #[test]
    fn complaint_package_candidates_prefer_symptom_specific_package() {
        let related = vec![
            SharedOpportunity {
                local_opportunity_id: 1,
                opportunity: OpportunityRecord {
                    id: 126,
                    finding_id: 126,
                    kind: "warning".to_string(),
                    title: "Generic Wayland warning".to_string(),
                    score: 100,
                    state: "open".to_string(),
                    summary: "kde session warning in kwin".to_string(),
                    evidence: json!({"package_name": "kwin-wayland"}),
                    repo_root: None,
                    ecosystem: None,
                    created_at: "now".to_string(),
                    updated_at: "now".to_string(),
                },
                finding: FindingRecord {
                    id: 126,
                    kind: "warning".to_string(),
                    title: "Generic Wayland warning".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: "kwin".to_string(),
                    summary: "wayland compositor warning".to_string(),
                    details: json!({}),
                    artifact_name: Some("kwin_wayland".to_string()),
                    artifact_path: None,
                    package_name: Some("kwin-wayland".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    first_seen: "now".to_string(),
                    last_seen: "now".to_string(),
                },
            },
            SharedOpportunity {
                local_opportunity_id: 2,
                opportunity: OpportunityRecord {
                    id: 127,
                    finding_id: 127,
                    kind: "warning".to_string(),
                    title: "Keyboard layout setting mismatch".to_string(),
                    score: 70,
                    state: "open".to_string(),
                    summary: "caps lock switches keyboard layout incorrectly".to_string(),
                    evidence: json!({"package_name": "systemsettings"}),
                    repo_root: None,
                    ecosystem: None,
                    created_at: "now".to_string(),
                    updated_at: "now".to_string(),
                },
                finding: FindingRecord {
                    id: 127,
                    kind: "warning".to_string(),
                    title: "Keyboard layout setting mismatch".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: "syssettings".to_string(),
                    summary: "keyboard layout switch uses caps lock".to_string(),
                    details: json!({}),
                    artifact_name: Some("systemsettings".to_string()),
                    artifact_path: None,
                    package_name: Some("systemsettings".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    first_seen: "now".to_string(),
                    last_seen: "now".to_string(),
                },
            },
        ];
        let candidates = rank_complaint_package_candidates(
            "kde keyboard switcher on wayland with caps lock layout issue",
            &related,
        );
        let candidates = candidates.as_array().unwrap();
        assert_eq!(
            candidates[0].get("package_name").and_then(Value::as_str),
            Some("systemsettings")
        );
    }

    #[test]
    fn keyboard_layout_complaint_does_not_trigger_desktop_startup_diagnosis() {
        let system = json!({
            "session_type": "wayland",
            "current_desktop": "KDE",
        });
        let diagnosis = diagnose_desktop_app_failure(
            "kde keyboard switcher on wayland does not properly work with Spare Layouts and Caps Lock language switch",
            &system,
        );
        assert!(diagnosis.is_null());
    }

    #[test]
    fn complaint_plan_reports_visibility_and_desktop_diagnosis() {
        let opportunity = OpportunityRecord {
            id: 12553,
            finding_id: 12553,
            kind: "complaint".to_string(),
            title: "User complaint: spectacle dies on Wayland".to_string(),
            score: 54,
            state: "open".to_string(),
            summary: "spectacle prints libEGL warnings and quits".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: None,
            created_at: "2026-04-03T00:00:00Z".to_string(),
            updated_at: "2026-04-03T00:00:00Z".to_string(),
        };
        let system = json!({
            "session_type": "wayland",
            "current_desktop": "KDE",
        });
        let diagnosis = diagnose_desktop_app_failure(
            "spectacle dies on wayland with libEGL warning and MESA-LOADER noise\nQThreadStorage: entry 2 destroyed before end of thread",
            &system,
        );
        let related = vec![SharedOpportunity {
            local_opportunity_id: 1,
            opportunity: OpportunityRecord {
                id: 9,
                finding_id: 9,
                kind: "crash".to_string(),
                title: "Crash with stack trace in spectacle".to_string(),
                score: 90,
                state: "open".to_string(),
                summary: "spectacle aborts during Qt startup".to_string(),
                evidence: json!({"package_name": "spectacle"}),
                repo_root: None,
                ecosystem: None,
                created_at: "now".to_string(),
                updated_at: "now".to_string(),
            },
            finding: FindingRecord {
                id: 9,
                kind: "crash".to_string(),
                title: "Crash with stack trace in spectacle".to_string(),
                severity: "high".to_string(),
                fingerprint: "spectacle".to_string(),
                summary: "QThreadStorage fatal after libEGL warnings".to_string(),
                details: json!({"line": "QThreadStorage: entry 2 destroyed before end of thread"}),
                artifact_name: Some("spectacle".to_string()),
                artifact_path: None,
                package_name: Some("spectacle".to_string()),
                repo_root: None,
                ecosystem: None,
                first_seen: "now".to_string(),
                last_seen: "now".to_string(),
            },
        }];
        let candidate_packages = rank_complaint_package_candidates(
            "spectacle dies on wayland with libEGL warning and MESA-LOADER noise",
            &related,
        );
        let runtime_constraints = summarize_related_input_config_constraints(&system, &related);
        let related_summary = summarize_related_desktop_signals(&[]);
        let rendered = render_complaint_plan(
            &opportunity,
            "spectacle dies on wayland with libEGL warning and MESA-LOADER noise",
            None,
            &related,
            &system,
            &diagnosis,
            &candidate_packages,
            &runtime_constraints,
            &related_summary,
            Path::new("/tmp/evidence.json"),
        );
        assert!(rendered.contains("Visibility: local triage first"));
        assert!(rendered.contains("Sharing: eligible for sync on next upload"));
        assert!(rendered.contains("Candidate Fix Targets"));
        assert!(rendered.contains("Likely affected app: `spectacle`"));
        assert!(rendered.contains("Wayland"));
    }

    #[test]
    fn keyboard_layout_complaint_plan_surfaces_wayland_runtime_constraints() {
        let opportunity = OpportunityRecord {
            id: 13150,
            finding_id: 13150,
            kind: "complaint".to_string(),
            title: "User complaint: KDE keyboard switcher mishandles spare layouts".to_string(),
            score: 61,
            state: "open".to_string(),
            summary: "Caps Lock cycles all layouts instead of keeping one spare".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: None,
            created_at: "now".to_string(),
            updated_at: "now".to_string(),
        };
        let system = json!({
            "session_type": "wayland",
            "current_desktop": "KDE",
        });
        let related = vec![SharedOpportunity {
            local_opportunity_id: 1,
            opportunity: OpportunityRecord {
                id: 13149,
                finding_id: 13149,
                kind: "investigation".to_string(),
                title:
                    "KDE keyboard layout config investigation for KDE Wayland keyboard layout stack"
                        .to_string(),
                score: 91,
                state: "open".to_string(),
                summary:
                    "Collected KDE layout config shows spare layouts plus Caps Lock switching."
                        .to_string(),
                evidence: json!({"package_name": "plasma-desktop"}),
                repo_root: None,
                ecosystem: None,
                created_at: "now".to_string(),
                updated_at: "now".to_string(),
            },
            finding: FindingRecord {
                id: 13149,
                kind: "investigation".to_string(),
                title: "KDE keyboard layout config investigation".to_string(),
                severity: "medium".to_string(),
                fingerprint: "kbd".to_string(),
                summary:
                    "Collected KDE layout config shows spare layouts plus Caps Lock switching."
                        .to_string(),
                details: json!({
                    "subsystem": "desktop-input-config",
                    "package_name": "plasma-desktop",
                    "layout_count": 3,
                    "layout_loop_count": 2,
                    "caps_switch_enabled": true,
                    "spare_layouts_enabled": true,
                    "system_layout_mismatch": true,
                    "switch_to_next_shortcut": "Meta+Alt+K",
                    "switch_to_last_used_shortcut": "Meta+Alt+L",
                }),
                artifact_name: Some("kxkbrc".to_string()),
                artifact_path: None,
                package_name: Some("plasma-desktop".to_string()),
                repo_root: None,
                ecosystem: None,
                first_seen: "now".to_string(),
                last_seen: "now".to_string(),
            },
        }];
        let runtime_constraints = summarize_related_input_config_constraints(&system, &related);
        assert_eq!(
            runtime_constraints
                .get("package_name")
                .and_then(Value::as_str),
            Some("plasma-desktop")
        );
        let rendered = render_complaint_plan(
            &opportunity,
            "kde keyboard switcher on wayland does not properly work with Spare Layouts and Caps Lock language switch",
            None,
            &related,
            &system,
            &Value::Null,
            &rank_complaint_package_candidates(
                "kde keyboard switcher on wayland does not properly work with Spare Layouts and Caps Lock language switch",
                &related,
            ),
            &runtime_constraints,
            &Value::Null,
            Path::new("/tmp/evidence.json"),
        );
        assert!(rendered.contains("## Runtime Constraints"));
        assert!(rendered.contains("X11-oriented configuration path"));
        assert!(rendered.contains("Spare-layout loop count: `2`"));
        assert!(rendered.contains("Caps-based XKB switching is enabled"));
    }

    #[test]
    fn related_desktop_signal_summary_detects_cross_app_egl_pattern() {
        let related = vec![
            SharedOpportunity {
                local_opportunity_id: 1,
                opportunity: OpportunityRecord {
                    id: 1,
                    finding_id: 1,
                    kind: "warning".to_string(),
                    title: "System warning".to_string(),
                    score: 64,
                    state: "open".to_string(),
                    summary: "dolphin prints libEGL warnings on startup".to_string(),
                    evidence: json!({"package_name": "dolphin"}),
                    repo_root: None,
                    ecosystem: None,
                    created_at: "now".to_string(),
                    updated_at: "now".to_string(),
                },
                finding: FindingRecord {
                    id: 1,
                    kind: "warning".to_string(),
                    title: "System warning".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: "w1".to_string(),
                    summary: "libEGL warning: MESA-LOADER: failed to retrieve device information"
                        .to_string(),
                    details: json!({"line": "libEGL warning: failed to get driver name for fd -1"}),
                    artifact_name: Some("dolphin".to_string()),
                    artifact_path: None,
                    package_name: Some("dolphin".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    first_seen: "now".to_string(),
                    last_seen: "now".to_string(),
                },
            },
            SharedOpportunity {
                local_opportunity_id: 2,
                opportunity: OpportunityRecord {
                    id: 2,
                    finding_id: 2,
                    kind: "crash".to_string(),
                    title: "Crash with stack trace in spectacle".to_string(),
                    score: 90,
                    state: "open".to_string(),
                    summary: "spectacle aborts during Qt startup".to_string(),
                    evidence: json!({"package_name": "spectacle"}),
                    repo_root: None,
                    ecosystem: None,
                    created_at: "now".to_string(),
                    updated_at: "now".to_string(),
                },
                finding: FindingRecord {
                    id: 2,
                    kind: "crash".to_string(),
                    title: "Crash with stack trace in spectacle".to_string(),
                    severity: "high".to_string(),
                    fingerprint: "c1".to_string(),
                    summary: "QThreadStorage fatal after libEGL warnings".to_string(),
                    details: json!({"line": "QThreadStorage: entry 2 destroyed before end of thread"}),
                    artifact_name: Some("spectacle".to_string()),
                    artifact_path: None,
                    package_name: Some("spectacle".to_string()),
                    repo_root: None,
                    ecosystem: None,
                    first_seen: "now".to_string(),
                    last_seen: "now".to_string(),
                },
            },
        ];
        let summary = summarize_related_desktop_signals(&related);
        assert!(summary.get("summary").is_some());
        assert_eq!(
            summary.get("marker_match_count").and_then(Value::as_u64),
            Some(2)
        );
        let apps = summary
            .get("affected_apps")
            .and_then(Value::as_array)
            .unwrap();
        assert!(apps.iter().any(|item| item.as_str() == Some("dolphin")));
        assert!(apps.iter().any(|item| item.as_str() == Some("spectacle")));
    }

    #[test]
    fn published_codex_session_sanitizes_local_bundle_paths() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("proposal");
        let source_dir = dir.path().join("source");
        let workspace_dir = bundle_dir.join("workspace");
        std::fs::create_dir_all(source_dir.join("src")).unwrap();
        std::fs::create_dir_all(&workspace_dir).unwrap();
        std::fs::write(
            bundle_dir.join("prompt.md"),
            format!(
                "Read the evidence bundle at `{}` and patch `{}`.",
                bundle_dir.join("evidence.json").display(),
                workspace_dir.display()
            ),
        )
        .unwrap();
        std::fs::write(
            bundle_dir.join("codex-output.txt"),
            format!(
                "Patched [src/file.c]({}) after reading `{}`.",
                workspace_dir.join("src/file.c").display(),
                source_dir.join("src/file.c").display()
            ),
        )
        .unwrap();
        std::fs::write(source_dir.join("src/file.c"), "old\n").unwrap();
        std::fs::create_dir_all(workspace_dir.join("src")).unwrap();
        std::fs::write(workspace_dir.join("src/file.c"), "new\n").unwrap();
        std::fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "workspace": { "repo_root": workspace_dir },
                "source_workspace": { "repo_root": source_dir },
            }))
            .unwrap(),
        )
        .unwrap();

        let published = load_published_codex_session(&bundle_dir).unwrap();
        let prompt = published.get("prompt").and_then(Value::as_str).unwrap();
        let response = published.get("response").and_then(Value::as_str).unwrap();
        let diff = published.get("diff").and_then(Value::as_str).unwrap();

        assert!(prompt.contains("./evidence.json"));
        assert!(prompt.contains("./workspace"));
        assert!(!prompt.contains(bundle_dir.to_string_lossy().as_ref()));
        assert!(response.contains("./workspace/src/file.c"));
        assert!(response.contains("./source/src/file.c"));
        assert!(!response.contains(source_dir.to_string_lossy().as_ref()));
        assert!(diff.contains("--- a/src/file.c"));
        assert!(diff.contains("+++ b/src/file.c"));
        assert!(!diff.contains("diff -urN"));
        assert!(!diff.contains("./source/src/file.c"));
        assert!(!diff.contains("./workspace/src/file.c"));
    }

    #[test]
    fn explicit_no_paths_omits_worktree_changes_from_publication_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("proposal");
        let source = dir.path().join("source");
        let workspace = bundle.join("workspace");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(source.join("config.guess"), "original").unwrap();
        std::fs::write(workspace.join("config.guess"), "regenerated").unwrap();
        std::fs::write(bundle.join("prompt.md"), "investigate").unwrap();
        std::fs::write(
            bundle.join("evidence.json"),
            json!({
                "workspace": { "repo_root": workspace },
                "source_workspace": { "repo_root": source },
            })
            .to_string(),
        )
        .unwrap();
        for (declaration, expect_diff) in [("config.guess", true), ("None", false)] {
            let response = format!(
                "## Patch Pass\n## Git Add Paths\nconfig.guess\n\n## Refinement Pass 1\n## Git Add Paths\n{declaration}\n"
            );
            std::fs::write(bundle.join("codex-output.txt"), response).unwrap();
            assert_eq!(codex_bundle_has_source_diff(&bundle), expect_diff);
            assert_eq!(
                super::proposal_diff_input(&bundle, std::slice::from_ref(&source))
                    .unwrap()
                    .is_some(),
                expect_diff
            );
        }
    }

    #[test]
    fn review_verdict_parser_accepts_explicit_results() {
        assert!(matches!(
            parse_review_verdict("RESULT: ok\n\nLooks good."),
            Some(super::CodexReviewVerdict::Ok)
        ));
        assert!(matches!(
            parse_review_verdict("Some heading\nRESULT: fix-needed\n\n## Findings"),
            Some(super::CodexReviewVerdict::FixNeeded)
        ));
        assert!(parse_review_verdict("No explicit verdict here").is_none());
    }

    #[test]
    fn classify_codex_failure_detects_timeout_marker() {
        assert_eq!(
            classify_codex_failure("Codex stage timed out after 30 second(s)."),
            "timeout"
        );
    }

    #[test]
    fn timeout_error_summary_prefers_explicit_timeout_line() {
        let log =
            "## Proposed Subject\nSome prompt text\nCodex stage timed out after 30 second(s).";
        assert_eq!(
            timeout_error_summary(log).as_deref(),
            Some("Codex stage timed out after 30 second(s).")
        );
    }

    #[test]
    fn timeout_error_summary_is_reusable_for_stderr_excerpt() {
        let log = "ignored\nCodex stage timed out after 5 second(s).";
        assert_eq!(
            timeout_error_summary(log),
            Some("Codex stage timed out after 5 second(s).".to_string())
        );
    }

    #[test]
    fn desktop_input_config_jobs_keep_plan_pass_by_default() {
        let config = FixerConfig::default();
        assert!(super::should_run_plan_before_patch(
            &config,
            Some("desktop-input-config")
        ));
        assert!(super::should_run_plan_before_patch(
            &config,
            Some("runaway-process")
        ));
    }

    #[test]
    fn default_codex_policy_keeps_spark_as_prompted_leaf_not_stage_fallback() {
        let config = FixerConfig::default();

        assert_eq!(config.patch.model.as_deref(), Some("gpt-5.6-luna"));
        assert_eq!(config.patch.spark_model.as_deref(), None);
        assert!(!config.patch.spark_fallback_on_rate_limit);
        assert!(super::codex_subagent_prompt_hint().contains("gpt-5.3-codex-spark"));
        assert!(super::codex_subagent_prompt_hint().contains("leaf subagents"));
    }

    #[test]
    fn default_primary_model_reaches_codex_argv() {
        let dir = tempfile::tempdir().unwrap();
        let fake_codex = dir.path().join("fake-codex.sh");
        let args_log = dir.path().join("codex-args.log");
        let repo_root = dir.path().join("workspace");
        let prompt_path = dir.path().join("prompt.md");
        let output_path = dir.path().join("output.txt");
        std::fs::create_dir_all(&repo_root).unwrap();
        std::fs::write(
            &fake_codex,
            format!(
                r#"#!/bin/sh
args_log='{args_log}'
out=''
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  printf '%s\n' 'Usage: codex exec [OPTIONS]'
  exit 0
fi
printf '%s\n' "$*" >> "$args_log"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf '%s\n' 'stage output' > "$out"
exit 0
"#,
                args_log = args_log.display(),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_codex, perms).unwrap();
        }

        let mut config = FixerConfig::default();
        config.patch.codex_command = fake_codex.display().to_string();
        config.patch.codex_timeout_seconds = 0;
        let stage = super::run_codex_stage(
            &config,
            &repo_root,
            &prompt_path,
            &output_path,
            "Patch Pass",
            "please patch",
            None,
            None,
        )
        .unwrap();

        assert!(stage.success);
        assert_eq!(stage.selected_model.as_deref(), Some("gpt-5.6-luna"));
        let args = std::fs::read_to_string(args_log).unwrap();
        assert!(args.contains("exec"));
        assert!(args.contains("-m gpt-5.6-luna"));
        assert!(!args.contains("gpt-5.5"));
    }

    #[test]
    fn desktop_input_config_jobs_do_not_force_spark_when_primary_unset() {
        let mut config = FixerConfig::default();
        config.patch.model = None;
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());

        assert_eq!(
            super::initial_stage_model(&config, Some("desktop-input-config")).as_deref(),
            None
        );
    }

    #[test]
    fn explicit_primary_model_still_wins_for_desktop_input_config_jobs() {
        let mut config = FixerConfig::default();
        config.patch.model = Some("gpt-5.4".to_string());
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());

        assert_eq!(
            super::initial_stage_model(&config, Some("desktop-input-config")).as_deref(),
            Some("gpt-5.4")
        );
    }

    #[test]
    fn desktop_input_config_jobs_default_to_xhigh_reasoning_on_primary_codex() {
        let mut config = FixerConfig::default();
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());

        assert_eq!(
            super::effective_codex_reasoning_effort(
                &config,
                Some("desktop-input-config"),
                Some("gpt-5.4")
            )
            .as_deref(),
            Some("xhigh")
        );
        assert_eq!(
            super::effective_codex_reasoning_effort(
                &config,
                Some("desktop-input-config"),
                Some("gpt-5.3-codex-spark")
            ),
            None
        );
        assert_eq!(
            super::effective_codex_reasoning_effort(
                &config,
                Some("desktop-graphics-session"),
                Some("gpt-5.4")
            )
            .as_deref(),
            Some("xhigh")
        );
    }

    #[test]
    fn high_risk_subsystems_get_extra_review_fix_passes() {
        let mut config = FixerConfig::default();
        config.patch.review_fix_passes = 1;

        assert_eq!(
            super::effective_review_fix_passes(&config, Some("desktop-input-config")),
            3
        );
        assert_eq!(
            super::effective_review_fix_passes(&config, Some("runaway-process")),
            3
        );
        assert_eq!(
            super::effective_review_fix_passes(&config, Some("desktop-graphics-session")),
            3
        );
    }

    #[test]
    fn refinement_prompt_requires_code_changes_for_code_review_findings() {
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prompt = super::build_refinement_prompt(
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            None,
            Path::new("/tmp/patch-output.txt"),
            Path::new("/tmp/review-output.txt"),
            1,
            &["kcms/keyboard/keyboard_daemon.cpp".to_string()],
        );

        assert!(prompt.contains("must update the code itself"));
        assert!(prompt.contains("metadata-only response is not sufficient"));
    }

    #[test]
    fn local_codex_proposals_use_isolated_workspace_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();
        std::fs::write(workspace_root.join("src/file.cpp"), "before\n").unwrap();

        let fake_codex = dir.path().join("fake-codex.sh");
        std::fs::write(
            &fake_codex,
            r#"#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf 'Subject: test patch\n\n## Commit Message\nok\n\n## Issue Connection\nok\n\n## Git Add Paths\nsrc/file.cpp\n\n## Validation\nnot run\n' > "$out"
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_codex, perms).unwrap();
        }

        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Keyboard config mismatch".to_string(),
                severity: "medium".to_string(),
                fingerprint: "kbd-mismatch".to_string(),
                summary: "Keyboard layout config mismatch".to_string(),
                details: json!({
                    "subsystem": "desktop-input-config"
                }),
                artifact: Some(ObservedArtifact {
                    kind: "config".to_string(),
                    name: "kxkbrc".to_string(),
                    path: None,
                    package_name: Some("plasma-desktop".to_string()),
                    repo_root: None,
                    ecosystem: Some("debian".to_string()),
                    metadata: json!({}),
                }),
                repo_root: None,
                ecosystem: Some("debian".to_string()),
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();

        let mut config = FixerConfig::default();
        config.service.state_dir = state_dir;
        config.patch.codex_command = fake_codex.display().to_string();
        config.patch.plan_before_patch = false;
        config.patch.review_after_patch = false;
        config.patch.model = None;
        config.patch.spark_model = None;
        config.patch.codex_timeout_seconds = 0;

        let workspace = PreparedWorkspace {
            repo_root: workspace_root.clone(),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };

        let proposal =
            super::create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();

        let evidence: Value = serde_json::from_slice(
            &std::fs::read(proposal.bundle_path.join("evidence.json")).unwrap(),
        )
        .unwrap();
        let job: Value =
            serde_json::from_slice(&std::fs::read(proposal.bundle_path.join("job.json")).unwrap())
                .unwrap();

        assert!(
            proposal.bundle_path.join("workspace").exists(),
            "expected isolated workspace snapshot"
        );
        assert_eq!(
            evidence["source_workspace"]["repo_root"].as_str(),
            Some(workspace_root.to_string_lossy().as_ref())
        );
        assert_eq!(
            evidence["workspace"]["repo_root"].as_str(),
            Some(
                proposal
                    .bundle_path
                    .join("workspace")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            job["workspace"]["repo_root"].as_str(),
            Some(
                proposal
                    .bundle_path
                    .join("workspace")
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }

    #[test]
    fn codex_proposal_runtime_errors_finish_failed_row() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();
        std::fs::write(workspace_root.join("src/file.cpp"), "before\n").unwrap();

        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Runtime failure repro".to_string(),
                severity: "medium".to_string(),
                fingerprint: "codex-runtime-error-row".to_string(),
                summary: "Codex command cannot be launched".to_string(),
                details: json!({
                    "subsystem": "desktop-input-config"
                }),
                artifact: None,
                repo_root: None,
                ecosystem: Some("debian".to_string()),
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();

        let mut config = FixerConfig::default();
        config.service.state_dir = state_dir;
        config.patch.codex_command = dir
            .path()
            .join("definitely-missing-codex")
            .display()
            .to_string();
        config.patch.plan_before_patch = false;
        config.patch.review_after_patch = false;
        config.patch.model = None;
        config.patch.spark_model = None;
        config.patch.codex_timeout_seconds = 0;

        let workspace = PreparedWorkspace {
            repo_root: workspace_root,
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("example".to_string()),
            source_package: Some("example".to_string()),
            homepage: None,
            acquisition_note: "prepared from test source".to_string(),
        };

        let proposal =
            super::create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();

        assert_eq!(proposal.state, "failed");
        assert!(!proposal.bundle_path.join("runner.json").exists());
        let status = super::load_codex_job_status(&proposal.bundle_path).unwrap();
        assert_eq!(status.state, "failed");
        assert_eq!(status.failure_stage.as_deref(), Some("runtime"));
        assert!(
            std::fs::read_to_string(proposal.output_path.unwrap())
                .unwrap()
                .contains("could not complete")
        );
    }

    #[test]
    fn reconciles_interrupted_running_codex_proposals() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Interrupted proposal".to_string(),
                severity: "medium".to_string(),
                fingerprint: "interrupted-codex-row".to_string(),
                summary: "Codex runner disappeared".to_string(),
                details: json!({}),
                artifact: None,
                repo_root: None,
                ecosystem: Some("debian".to_string()),
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let bundle_dir = dir.path().join("proposal");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(
            bundle_dir.join("runner.json"),
            serde_json::to_vec_pretty(&json!({
                "pid": 999_999_999_u64,
                "job_id": "lost-job",
                "started_at": "2026-05-28T00:00:00Z",
            }))
            .unwrap(),
        )
        .unwrap();
        let proposal = store
            .create_proposal(
                opportunity.id,
                "codex",
                "running",
                &bundle_dir,
                Some(&bundle_dir.join("codex-output.txt")),
            )
            .unwrap();

        let config = FixerConfig::default();
        let reconciled = super::reconcile_running_codex_proposals_for_opportunity(
            &store,
            &config,
            opportunity.id,
        )
        .unwrap();

        assert_eq!(reconciled, 1);
        let updated = store.get_proposal(proposal.id).unwrap();
        assert_eq!(updated.state, "failed");
        assert!(!bundle_dir.join("runner.json").exists());
        let status = super::load_codex_job_status(&bundle_dir).unwrap();
        assert_eq!(status.failure_kind.as_deref(), Some("interrupted"));
    }

    #[test]
    fn git_backed_codex_snapshots_omit_preexisting_dirty_workspace_state() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("proposal");
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();
        std::fs::write(workspace_root.join("src/file.py"), "committed\n").unwrap();

        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "Fixer Test"],
            vec!["config", "user.email", "fixer-test@localhost"],
            vec!["add", "src/file.py"],
            vec!["commit", "-q", "-m", "initial"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(args)
                    .current_dir(&workspace_root)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        std::fs::write(workspace_root.join("src/file.py"), "dirty\n").unwrap();
        std::fs::write(workspace_root.join("src/untracked.py"), "untracked\n").unwrap();

        let workspace = PreparedWorkspace {
            repo_root: workspace_root.clone(),
            ecosystem: Some("pip".to_string()),
            source_kind: "local-artifact-repo".to_string(),
            package_name: None,
            source_package: Some("audio-worker".to_string()),
            homepage: None,
            acquisition_note: "prepared from local artifact".to_string(),
        };

        let snapshot = super::snapshot_workspace_for_job(&workspace, &bundle_dir).unwrap();

        assert_eq!(
            std::fs::read_to_string(snapshot.repo_root.join("src/file.py")).unwrap(),
            "committed\n"
        );
        assert!(!snapshot.repo_root.join("src/untracked.py").exists());
        assert!(snapshot.acquisition_note.contains("omitting pre-existing"));
        assert!(
            super::workspace_changed_paths(&snapshot.repo_root).is_empty(),
            "job snapshot should start from a clean git baseline"
        );
    }

    #[test]
    fn published_codex_session_prefers_combined_prompt_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("proposal");
        let source_dir = dir.path().join("source");
        let workspace_dir = bundle_dir.join("workspace");
        std::fs::create_dir_all(source_dir.join("src")).unwrap();
        std::fs::create_dir_all(workspace_dir.join("src")).unwrap();
        std::fs::write(bundle_dir.join("prompt.md"), "initial prompt").unwrap();
        std::fs::write(
            bundle_dir.join("published-prompt.md"),
            "## Patch Pass\n\ninitial prompt\n\n## Review Pass 1\n\nreview prompt",
        )
        .unwrap();
        std::fs::write(bundle_dir.join("codex-output.txt"), "combined response").unwrap();
        std::fs::write(source_dir.join("src/file.c"), "old\n").unwrap();
        std::fs::write(workspace_dir.join("src/file.c"), "new\n").unwrap();
        std::fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "workspace": { "repo_root": workspace_dir },
                "source_workspace": { "repo_root": source_dir },
            }))
            .unwrap(),
        )
        .unwrap();

        let published = load_published_codex_session(&bundle_dir).unwrap();
        let prompt = published.get("prompt").and_then(Value::as_str).unwrap();

        assert!(prompt.contains("## Review Pass 1"));
        assert!(!prompt.contains("initial prompt\ninitial prompt"));
    }

    #[test]
    fn published_codex_session_includes_model_metadata_from_status() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("proposal");
        let source_dir = dir.path().join("source");
        let workspace_dir = bundle_dir.join("workspace");
        std::fs::create_dir_all(source_dir.join("src")).unwrap();
        std::fs::create_dir_all(workspace_dir.join("src")).unwrap();
        std::fs::write(bundle_dir.join("prompt.md"), "initial prompt").unwrap();
        std::fs::write(bundle_dir.join("codex-output.txt"), "combined response").unwrap();
        std::fs::write(source_dir.join("src/file.c"), "old\n").unwrap();
        std::fs::write(workspace_dir.join("src/file.c"), "new\n").unwrap();
        std::fs::write(
            bundle_dir.join("status.json"),
            serde_json::to_vec_pretty(&CodexJobStatus {
                job_id: "job-1".to_string(),
                state: "ready".to_string(),
                started_at: "2026-03-30T00:00:00Z".to_string(),
                finished_at: "2026-03-30T00:01:00Z".to_string(),
                output_path: Some(bundle_dir.join("codex-output.txt")),
                selected_model: Some("gpt-5.3-codex-spark".to_string()),
                models_used: vec!["gpt-5.4".to_string(), "gpt-5.3-codex-spark".to_string()],
                rate_limit_fallback_used: true,
                failure_stage: None,
                error: None,
                failure_kind: None,
                exit_status: None,
                last_stderr_excerpt: None,
                review_failure_category: None,
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            bundle_dir.join("evidence.json"),
            serde_json::to_vec_pretty(&json!({
                "workspace": { "repo_root": workspace_dir },
                "source_workspace": { "repo_root": source_dir },
            }))
            .unwrap(),
        )
        .unwrap();

        let published = load_published_codex_session(&bundle_dir).unwrap();
        assert_eq!(
            published.get("model").and_then(Value::as_str),
            Some("gpt-5.3-codex-spark")
        );
        assert_eq!(
            published
                .get("models_used")
                .and_then(Value::as_array)
                .map(|items| items.len()),
            Some(2)
        );
        assert_eq!(
            published
                .get("rate_limit_fallback_used")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn generated_public_diff_paths_are_filtered() {
        assert!(is_generated_public_diff_path(".deps/Action.Po"));
        assert!(is_generated_public_diff_path("linux/.deps/ProcessTable.Po"));
        assert!(is_generated_public_diff_path("Makefile"));
        assert!(is_generated_public_diff_path("GNUmakefile"));
        assert!(is_generated_public_diff_path(".pytest_cache/CACHEDIR.TAG"));
        assert!(is_generated_public_diff_path("autom4te.cache/output.0"));
        assert!(is_generated_public_diff_path(
            "src/backend/access/brin/objfiles.txt"
        ));
        assert!(is_generated_public_diff_path(
            "src/backend/bootstrap/bootparse.c"
        ));
        assert!(!is_generated_public_diff_path("linux/LinuxProcessTable.c"));
    }

    #[test]
    fn public_diff_filter_keeps_source_changes_and_drops_build_artifacts() {
        let diff = "\
--- a/.deps/Action.Po\n\
+++ b/.deps/Action.Po\n\
@@ -0,0 +1 @@\n\
+generated\n\
--- a/linux/LinuxProcess.h\n\
+++ b/linux/LinuxProcess.h\n\
@@ -1,2 +1,3 @@\n\
 struct LinuxProcess {\n\
+   uint64_t last_deleted_lib_calctime;\n\
 };\n";

        let filtered = filter_generated_public_diff_blocks(diff);

        assert!(!filtered.contains(".deps/Action.Po"));
        assert!(filtered.contains("linux/LinuxProcess.h"));
        assert!(filtered.contains("last_deleted_lib_calctime"));
    }

    #[test]
    fn extracts_git_add_paths_from_latest_patch_pass() {
        let response = "\
## Patch Pass

Subject: htop: improve maps scan scheduling

## Commit Message
Example.

## Issue Connection
Example.

## Git Add Paths
- linux/LinuxProcess.h
- linux/LinuxProcessTable.c

## Validation
- not run

## Review Pass 1

RESULT: ok
";

        let paths = extract_git_add_paths_from_response(response);

        assert_eq!(
            paths,
            vec![
                "- linux/LinuxProcess.h".to_string(),
                "- linux/LinuxProcessTable.c".to_string()
            ]
        );
    }

    #[test]
    fn git_backed_public_diff_ignores_untracked_build_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("linux")).unwrap();
        std::fs::create_dir_all(workspace.join(".deps")).unwrap();
        std::fs::write(
            workspace.join("linux/LinuxProcessTable.c"),
            "static int maps = 1;\n",
        )
        .unwrap();
        initialize_workspace_git_baseline(&workspace).unwrap();
        std::fs::write(
            workspace.join("linux/LinuxProcessTable.c"),
            "static int maps = 2;\n",
        )
        .unwrap();
        std::fs::write(workspace.join(".deps/Action.Po"), "generated\n").unwrap();

        let diff = render_public_session_git_diff(&workspace, &[])
            .unwrap()
            .unwrap();

        assert!(diff.contains("linux/LinuxProcessTable.c"));
        assert!(!diff.contains(".deps/Action.Po"));
    }

    #[test]
    fn git_backed_public_diff_includes_intended_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/existing.c"), "old\n").unwrap();
        initialize_workspace_git_baseline(&workspace).unwrap();
        std::fs::write(workspace.join("src/new.c"), "new file\n").unwrap();
        std::fs::write(workspace.join(".deps-temp"), "generated\n").unwrap();

        let diff = render_public_session_git_diff(&workspace, &["src/new.c".to_string()])
            .unwrap()
            .unwrap();

        assert!(diff.contains("src/new.c"));
        assert!(!diff.contains(".deps-temp"));
    }

    #[test]
    fn git_workspace_args_marks_proposal_workspace_safe() {
        let workspace = Path::new("/var/lib/fixer/proposals/example/workspace");

        let args = git_workspace_args(workspace, &["diff", "--relative"]);

        assert_eq!(args[0], OsString::from("-c"));
        assert_eq!(
            args[1],
            OsString::from("safe.directory=/var/lib/fixer/proposals/example/workspace")
        );
        // The workspace config is lease-user controlled: no fsmonitor command.
        assert_eq!(args[2], OsString::from("-c"));
        assert_eq!(args[3], OsString::from("core.fsmonitor=false"));
        assert_eq!(args[4], OsString::from("diff"));
        assert_eq!(args[5], OsString::from("--relative"));
    }

    #[test]
    fn codex_rate_limit_fallback_resumes_existing_session() {
        let dir = tempfile::tempdir().unwrap();
        let fake_codex = dir.path().join("fake-codex.sh");
        let args_log = dir.path().join("codex-args.log");
        let count_file = dir.path().join("codex-count");
        let repo_root = dir.path().join("workspace");
        let prompt_path = dir.path().join("prompt.md");
        let output_path = dir.path().join("output.txt");
        std::fs::create_dir_all(&repo_root).unwrap();
        {
            let mut script = std::fs::File::create(&fake_codex).unwrap();
            write!(
                script,
                r#"#!/bin/sh
args_log='{args_log}'
count_file='{count_file}'
out=''
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  printf '%s\n' 'Usage: codex exec [OPTIONS]'
  printf '%s\n' '      --json'
  exit 0
fi
printf '%s\n' "$*" >> "$args_log"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
count=0
if [ -f "$count_file" ]; then
  count=$(cat "$count_file")
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
printf '%s\n' '{{"session_id":"11111111-1111-4111-8111-111111111111"}}'
if [ "$count" -eq 1 ]; then
  printf '%s\n' 'HTTP 429 Too Many Requests: rate limit exceeded' >&2
  exit 1
fi
printf '%s\n' 'resumed output' > "$out"
exit 0
"#,
                args_log = args_log.display(),
                count_file = count_file.display(),
            )
            .unwrap();
            script.sync_all().unwrap();
        }
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_codex, perms).unwrap();
        }

        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().join("state");
        config.patch.codex_command = fake_codex.display().to_string();
        config.patch.codex_timeout_seconds = 0;
        config.patch.model = Some("gpt-5.4".to_string());
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());
        config.patch.spark_fallback_on_rate_limit = true;

        let mut resume_state =
            super::CodexResumeState::new(dir.path().join("codex-session-id.txt"));
        let stage = super::run_codex_stage(
            &config,
            &repo_root,
            &prompt_path,
            &output_path,
            "Patch Pass",
            "please patch",
            None,
            Some(&mut resume_state),
        )
        .unwrap();

        assert!(stage.success);
        assert!(stage.rate_limit_fallback_used);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("codex-session-id.txt"))
                .unwrap()
                .trim(),
            "11111111-1111-4111-8111-111111111111"
        );
        let args = std::fs::read_to_string(args_log).unwrap();
        let lines = args.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("exec"));
        assert!(lines[0].contains("--json"));
        assert!(!lines[0].contains(" resume "));
        assert!(lines[1].contains(" resume 11111111-1111-4111-8111-111111111111 -c approval_policy=\"never\" -"));
        assert_eq!(
            stage.models_used,
            vec!["gpt-5.4".to_string(), "gpt-5.3-codex-spark".to_string()]
        );
    }

    #[test]
    fn extracts_codex_session_id_from_json_events() {
        let log = r#"{"type":"session.started","session_id":"session-abc"}
plain stderr line
{"msg":{"thread_id":"thread-def"}}"#;

        assert_eq!(
            super::extract_codex_session_id_from_log(log).as_deref(),
            Some("session-abc")
        );
    }

    #[test]
    fn codex_resume_keeps_session_when_cli_lacks_json_events() {
        let dir = tempfile::tempdir().unwrap();
        let fake_codex = dir.path().join("fake-codex.sh");
        let args_log = dir.path().join("codex-args.log");
        let repo_root = dir.path().join("workspace");
        let output_path = dir.path().join("output.txt");
        std::fs::create_dir_all(&repo_root).unwrap();
        std::fs::write(
            &fake_codex,
            format!(
                r#"#!/bin/sh
args_log='{args_log}'
out=''
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  printf '%s\n' 'Usage: codex exec [OPTIONS]'
  exit 0
fi
printf '%s\n' "$*" >> "$args_log"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf '%s\n' 'plain output' > "$out"
exit 0
"#,
                args_log = args_log.display(),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_codex, perms).unwrap();
        }

        let mut config = FixerConfig::default();
        config.patch.codex_command = fake_codex.display().to_string();
        config.patch.codex_timeout_seconds = 0;
        std::fs::write(dir.path().join("codex-session-id.txt"), "session-old\n").unwrap();
        let resume_state = super::CodexResumeState::new(dir.path().join("codex-session-id.txt"));

        let outcome = super::run_codex_process(
            &config,
            &repo_root,
            &output_path,
            "please patch",
            None,
            None,
            Some(&resume_state),
        )
        .unwrap();

        assert!(outcome.success);
        let args = std::fs::read_to_string(args_log).unwrap();
        assert!(!args.contains("--json"));
        assert!(args.contains(" resume session-old -"));
    }

    #[test]
    fn codex_resume_uses_explicit_json_arg_when_help_lacks_json_events() {
        let dir = tempfile::tempdir().unwrap();
        let fake_codex = dir.path().join("fake-codex.sh");
        let args_log = dir.path().join("codex-args.log");
        let repo_root = dir.path().join("workspace");
        let output_path = dir.path().join("output.txt");
        std::fs::create_dir_all(&repo_root).unwrap();
        std::fs::write(
            &fake_codex,
            format!(
                r#"#!/bin/sh
args_log='{args_log}'
out=''
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  printf '%s\n' 'Usage: codex exec [OPTIONS]'
  exit 0
fi
printf '%s\n' "$*" >> "$args_log"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf '%s\n' '{{"session_id":"session-new"}}'
printf '%s\n' 'resumed output' > "$out"
exit 0
"#,
                args_log = args_log.display(),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_codex, perms).unwrap();
        }

        let mut config = FixerConfig::default();
        config.patch.codex_command = fake_codex.display().to_string();
        config.patch.codex_args = vec!["--json".to_string()];
        config.patch.codex_timeout_seconds = 0;
        std::fs::write(dir.path().join("codex-session-id.txt"), "session-old\n").unwrap();
        let resume_state = super::CodexResumeState::new(dir.path().join("codex-session-id.txt"));

        let outcome = super::run_codex_process(
            &config,
            &repo_root,
            &output_path,
            "please patch",
            None,
            None,
            Some(&resume_state),
        )
        .unwrap();

        assert!(outcome.success);
        let args = std::fs::read_to_string(args_log).unwrap();
        assert!(args.contains("--json"));
        assert!(args.contains(" resume session-old -"));
    }

    #[test]
    fn classify_codex_failure_detects_rate_limit_signals() {
        assert_eq!(
            classify_codex_failure("HTTP 429 Too Many Requests: rate limit exceeded"),
            "rate-limit"
        );
        assert_eq!(
            classify_codex_failure("usage limit reached for this model"),
            "rate-limit"
        );
        assert_eq!(
            classify_codex_failure("Request failed with error code rate_limit_exceeded"),
            "rate-limit"
        );
        assert_eq!(
            classify_codex_failure("OpenAI usage blocked by x-ratelimit-limit"),
            "rate-limit"
        );
    }

    #[test]
    fn detects_compaction_failures_that_should_retry_from_fresh_context() {
        assert!(should_retry_after_compaction_failure(
            "ERROR codex_core::compact_remote: remote compaction failed ... high demand"
        ));
        assert!(should_retry_after_compaction_failure(
            "remote compaction failed because context window was exceeded"
        ));
        assert!(!should_retry_after_compaction_failure(
            "HTTP 429 Too Many Requests: rate limit exceeded"
        ));
    }

    #[test]
    fn compact_patch_retry_prompt_keeps_fresh_context_note() {
        let prompt = build_compact_patch_retry_prompt("base patch prompt");
        assert!(prompt.contains("base patch prompt"));
        assert!(prompt.contains("fresh context"));
        assert!(prompt.contains("remote compaction"));
    }

    #[test]
    fn detects_weekly_rate_limit_headroom_threshold() {
        let mut config = FixerConfig::default();
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());
        config.patch.spark_fallback_on_rate_limit = true;
        assert!(should_use_spark_for_weak_weekly_budget(
            &config,
            "weekly remaining 15%",
            20.0
        ));
        assert!(!should_use_spark_for_weak_weekly_budget(
            &config,
            "weekly remaining: 35%",
            20.0
        ));
        assert!(should_use_spark_for_weak_weekly_budget(
            &config,
            "per week usage: remaining 18/100",
            20.0
        ));
        assert!(!should_use_spark_for_weak_weekly_budget(
            &config,
            "per week usage: remaining 80/100",
            20.0
        ));
    }

    #[test]
    fn detects_weekly_rate_limit_headroom_from_status_json_payload() {
        let mut config = FixerConfig::default();
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());
        config.patch.spark_fallback_on_rate_limit = true;
        let low_weekly_status = r#"{
            "status": {
                "requests": {
                    "remaining": 15,
                    "limit": 100,
                    "duration": "7d"
                }
            }
        }"#;
        assert!(should_use_spark_for_weak_weekly_budget(
            &config,
            low_weekly_status,
            20.0
        ));

        let low_weekly_percent_status = r#"{
            "models": [
                { "name": "gpt-5.4", "remaining_percent": 12, "window": "weekly" }
            ]
        }"#;
        assert!(should_use_spark_for_weak_weekly_budget(
            &config,
            low_weekly_percent_status,
            20.0
        ));

        let safe_weekly_status = r#"{
            "status": {
                "requests": {
                    "remaining": 80,
                    "limit": 100,
                    "period": "daily"
                }
            }
        }"#;
        assert!(!should_use_spark_for_weak_weekly_budget(
            &config,
            safe_weekly_status,
            20.0
        ));
    }

    #[test]
    fn remembers_primary_model_rate_limit_for_spark_preference() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().join("state");
        config.patch.model = Some("gpt-5.4".to_string());
        config.patch.spark_model = Some("gpt-5.3-codex-spark".to_string());
        config.patch.rate_limit_cooldown_seconds = 3600;

        assert!(!primary_model_rate_limit_active(&config));
        remember_primary_model_rate_limit(&config).unwrap();
        assert!(primary_model_rate_limit_active(&config));
    }

    #[test]
    fn proposal_bundle_pruning_keeps_only_recent_bundles_per_opportunity() {
        let dir = tempfile::tempdir().unwrap();
        let proposals_root = dir.path().join("proposals");
        std::fs::create_dir_all(&proposals_root).unwrap();

        for suffix in ["00", "01", "02", "03"] {
            let bundle = proposals_root.join(format!("42-2026-03-30T00-00-{suffix}Z"));
            std::fs::create_dir_all(&bundle).unwrap();
            std::fs::write(bundle.join("marker.txt"), suffix).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        super::prune_proposal_bundles(&proposals_root, 7, 2).unwrap();

        let mut remaining = std::fs::read_dir(&proposals_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        remaining.sort();
        assert_eq!(
            remaining,
            vec![
                "42-2026-03-30T00-00-02Z".to_string(),
                "42-2026-03-30T00-00-03Z".to_string()
            ]
        );
    }

    #[test]
    fn create_bundle_dir_falls_back_when_state_dir_is_not_writable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mut config = FixerConfig::default();
        let locked_state_dir = dir.path().join("locked-state");
        std::fs::create_dir_all(&locked_state_dir).unwrap();
        std::fs::set_permissions(&locked_state_dir, std::fs::Permissions::from_mode(0o555))
            .unwrap();
        config.service.state_dir = locked_state_dir;

        let bundle_dir = super::create_bundle_dir(&config, 42).unwrap();

        assert!(bundle_dir.starts_with(std::env::temp_dir().join("fixer-proposals")));
    }

    #[test]
    fn prior_best_patch_context_is_written_into_worker_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();
        std::fs::write(workspace_root.join("src/file.c"), "old\n").unwrap();

        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().join("state");

        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 110,
            state: "open".to_string(),
            summary: "postgres is stuck in a likely file not found retry loop.".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: workspace_root.clone(),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("postgresql-18".to_string()),
            source_package: Some("postgresql-18".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prior_patch = PatchAttempt {
            cluster_id: "issue-1".to_string(),
            install_id: "install-1".to_string(),
            outcome: "patch".to_string(),
            state: "ready".to_string(),
            summary: "Legacy patch proposal created locally.".to_string(),
            bundle_path: None,
            output_path: None,
            validation_status: Some("ready".to_string()),
            details: json!({
                "worker_fixer_version": "0.18.0",
                "published_session": {
                    "prompt": "old prompt",
                    "response": "old response",
                    "diff": "--- a/src/file.c\n+++ b/src/file.c\n@@\n-goto fail;\n+return false;\n",
                }
            }),
            created_at: "2026-03-29T00:00:00Z".to_string(),
        };

        let job = prepare_codex_job_with_prior_patch(
            &config,
            &opportunity,
            &workspace,
            Some(&prior_patch),
            "kom",
            false,
        )
        .unwrap();

        let prompt = std::fs::read_to_string(&job.prompt_path).unwrap();
        assert!(prompt.contains("A previous Fixer patch attempt already exists"));
        assert!(
            prompt.contains("older or legacy Fixer version") || prompt.contains("Fixer `0.18.0`")
        );
        assert!(prompt.contains("prior-best.patch"));
        assert!(prompt.contains("prior-best-session.md"));
        assert!(job.bundle_dir.join("prior-best.patch").exists());
        assert!(job.bundle_dir.join("prior-best-session.md").exists());

        let evidence: Value =
            serde_json::from_slice(&std::fs::read(job.bundle_dir.join("evidence.json")).unwrap())
                .unwrap();
        assert_eq!(
            evidence["prior_best_patch"]["fixer_version"].as_str(),
            Some("0.18.0")
        );
        assert_eq!(
            evidence["prior_best_patch"]["patch_path"]
                .as_str()
                .map(PathBuf::from)
                .map(|path| path.file_name().unwrap().to_string_lossy().to_string()),
            Some("prior-best.patch".to_string())
        );
        assert_eq!(evidence["prior_best_patch"]["needs_source_mapping"], false);
    }

    #[test]
    fn prior_best_patch_without_git_paths_tells_worker_to_find_git_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();

        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().join("state");

        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 110,
            state: "open".to_string(),
            summary: "postgres is stuck in a likely busy-poll loop.".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: workspace_root,
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("postgresql-18".to_string()),
            source_package: Some("postgresql-18".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prior_patch = PatchAttempt {
            cluster_id: "issue-1".to_string(),
            install_id: "install-1".to_string(),
            outcome: "patch".to_string(),
            state: "ready".to_string(),
            summary: "Patch proposal created locally.".to_string(),
            bundle_path: None,
            output_path: None,
            validation_status: Some("ready".to_string()),
            details: json!({
                "worker_fixer_version": "0.153.0",
                "published_session": {
                    "prompt": "old prompt",
                    "response": "Subject: keep patch\n\n## Git Add Paths\nNone\n\n## Validation\nnot run\n",
                    "diff": "--- old/src/file.c\n+++ new/src/file.c\n@@\n-old\n+new\n",
                }
            }),
            created_at: "2026-03-29T00:00:00Z".to_string(),
        };

        let job = prepare_codex_job_with_prior_patch(
            &config,
            &opportunity,
            &workspace,
            Some(&prior_patch),
            "kom",
            false,
        )
        .unwrap();

        let prompt = std::fs::read_to_string(&job.prompt_path).unwrap();
        assert!(prompt.contains("retained a diff but did not identify real git add paths"));
        assert!(prompt.contains("Do not discard that patch"));

        let evidence: Value =
            serde_json::from_slice(&std::fs::read(job.bundle_dir.join("evidence.json")).unwrap())
                .unwrap();
        assert_eq!(evidence["prior_best_patch"]["needs_source_mapping"], true);
    }

    #[test]
    fn prior_best_patch_with_generated_only_diff_tells_worker_to_repair_public_diff() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_root = dir.path().join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();

        let mut config = FixerConfig::default();
        config.service.state_dir = dir.path().join("state");

        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for postgres".to_string(),
            score: 110,
            state: "open".to_string(),
            summary: "postgres is stuck in a likely busy-poll loop.".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-03-29T00:00:00Z".to_string(),
            updated_at: "2026-03-29T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: workspace_root,
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("postgresql-18".to_string()),
            source_package: Some("postgresql-18".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prior_patch = PatchAttempt {
            cluster_id: "issue-1".to_string(),
            install_id: "install-1".to_string(),
            outcome: "patch".to_string(),
            state: "ready".to_string(),
            summary: "Patch proposal retained generated output.".to_string(),
            bundle_path: None,
            output_path: None,
            validation_status: Some("ready".to_string()),
            details: json!({
                "worker_fixer_version": "0.155.0",
                "published_session": {
                    "prompt": "old prompt",
                    "response": "Subject: cache-only\n\n## Git Add Paths\n.pytest_cache/CACHEDIR.TAG\nGNUmakefile\n\n## Validation\nnot run\n",
                    "diff": "--- a/.pytest_cache/CACHEDIR.TAG\n+++ b/.pytest_cache/CACHEDIR.TAG\n@@ -0,0 +1 @@\n+generated\n--- a/GNUmakefile\n+++ b/GNUmakefile\n@@ -0,0 +1 @@\n+generated\n",
                }
            }),
            created_at: "2026-03-29T00:00:00Z".to_string(),
        };

        let job = prepare_codex_job_with_prior_patch(
            &config,
            &opportunity,
            &workspace,
            Some(&prior_patch),
            "kom",
            false,
        )
        .unwrap();

        let prompt = std::fs::read_to_string(&job.prompt_path).unwrap();
        assert!(prompt.contains("retained only generated, cache, or build-output paths"));
        assert!(prompt.contains("do not merely go silent"));

        let evidence: Value =
            serde_json::from_slice(&std::fs::read(job.bundle_dir.join("evidence.json")).unwrap())
                .unwrap();
        assert_eq!(
            evidence["prior_best_patch"]["needs_public_diff_cleanup"],
            true
        );
    }

    #[test]
    fn desktop_input_config_prompt_points_codex_at_keyboard_code() {
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Keyboard layout investigation".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "Spare layouts cycle through all layouts on Wayland.".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "desktop-input-config"
                }
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );

        assert!(prompt.contains("kcms/keyboard"));
        assert!(prompt.contains("keyboard-layout configuration evidence"));
        assert!(!prompt.contains("perf, strace, and /proc evidence"));
    }

    #[test]
    fn desktop_input_config_plan_prompt_avoids_generic_desktop_search() {
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Keyboard layout investigation".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "Spare layouts cycle through all layouts on Wayland.".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "desktop-input-config"
                }
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prompt = super::build_plan_prompt(
            super::investigation_subsystem(&opportunity),
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
        );

        assert!(prompt.contains("kcms/keyboard"));
        assert!(prompt.contains("configuration/runtime mismatch"));
        assert!(prompt.contains("not a generic graphics or panel issue"));
        assert!(prompt.contains("hiding the switcher"));
    }

    #[test]
    fn desktop_input_config_prompt_includes_plasma_keyboard_build_validation() {
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Keyboard layout investigation".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "Spare layouts cycle through all layouts on Wayland.".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "desktop-input-config"
                }
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );

        assert!(prompt.contains("cmake -S . -B build-fix -G Ninja -DBUILD_DOC=OFF"));
        assert!(prompt.contains("cmake --build build-fix --target kded_keyboard -j2"));
        assert!(prompt.contains("cmake --build build-fix --target kcm_keyboard -j2"));
        assert!(prompt.contains("preserve an interactive layout switcher"));
        assert!(prompt.contains("If you cannot land a safe behavioral fix"));
        assert!(prompt.contains("define subsystem-specific jargon"));
        assert!(prompt.contains("add a short source comment"));
    }

    #[test]
    fn desktop_input_config_plan_prompt_includes_plasma_keyboard_validation_commands() {
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let prompt = super::build_plan_prompt(
            Some("desktop-input-config"),
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
        );

        assert!(prompt.contains("cmake -S . -B build-fix -G Ninja -DBUILD_DOC=OFF"));
        assert!(prompt.contains("cmake --build build-fix --target kded_keyboard -j2"));
        assert!(prompt.contains("cmake --build build-fix --target kcm_keyboard -j2"));
    }

    #[test]
    fn generic_patch_prompts_require_upstream_style_and_local_helpers() {
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for htop".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "htop repeats optional sysfs probes.".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/htop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: Some("https://htop.dev/".to_string()),
            acquisition_note: "prepared from apt source".to_string(),
        };

        let patch_prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );
        let plan_prompt =
            super::build_plan_prompt(None, Path::new("/tmp/evidence.json"), &workspace, None);

        for prompt in [patch_prompt, plan_prompt] {
            assert!(prompt.contains("CONTRIBUTING"));
            assert!(prompt.contains("local helper"));
            assert!(prompt.contains("compat"));
            assert!(prompt.contains("generic libc"));
            assert!(prompt.contains("upstream default integration branch"));
            assert!(prompt.contains("stable source trees for reproduction/backport validation"));
            assert!(prompt.contains("`htop` upstream patch"));
        }
    }

    #[test]
    fn interpreter_patch_prompt_prioritizes_entrypoint_before_runtime() {
        let opportunity = OpportunityRecord {
            id: 43,
            finding_id: 43,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for python".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "python worker burns CPU".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process",
                    "interpreter_process": {
                        "interpreter": "python",
                        "entrypoint_kind": "script",
                        "suspected_entrypoint": "/usr/bin/fixer-worker",
                        "entrypoint_package_name": "fixer-worker",
                        "runtime_package_name": "python3.13-minimal"
                    }
                }
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-05-09T00:00:00Z".to_string(),
            updated_at: "2026-05-09T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/fixer"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("fixer-worker".to_string()),
            source_package: Some("fixer".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };

        let patch_prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );

        assert!(patch_prompt.contains("Interpreter process expectation"));
        assert!(patch_prompt.contains("script/application entrypoint"));
        assert!(patch_prompt.contains("do not patch the interpreter runtime merely"));
    }

    #[test]
    fn generic_patch_prompts_name_detected_project_build_entrypoint() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("autogen.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(dir.path().join("configure.ac"), "AC_INIT([demo], [1])\n").unwrap();
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for htop".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "htop repeats optional sysfs probes.".to_string(),
            evidence: json!({}),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: dir.path().to_path_buf(),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: Some("https://htop.dev/".to_string()),
            acquisition_note: "prepared from apt source".to_string(),
        };

        let patch_prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );
        let plan_prompt =
            super::build_plan_prompt(None, Path::new("/tmp/evidence.json"), &workspace, None);

        for prompt in [patch_prompt, plan_prompt] {
            assert!(prompt.contains("./autogen.sh && ./configure && make"));
            assert!(prompt.contains("workspace root"));
            assert!(prompt.contains("focused leaf"));
        }
    }

    #[test]
    fn review_and_refinement_prompts_reject_generic_api_drift() {
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/htop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let dir = tempfile::tempdir().unwrap();
        let evidence_path = dir.path().join("evidence.json");
        std::fs::write(
            &evidence_path,
            serde_json::to_vec_pretty(&json!({
                "opportunity": {
                    "evidence": {
                        "details": {
                            "subsystem": "runaway-process"
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let review_prompt = super::build_review_prompt(
            &evidence_path,
            &workspace,
            None,
            Path::new("/tmp/patch-output.txt"),
            0,
            &["linux/LinuxMachine.c".to_string()],
        );
        let refinement_prompt = super::build_refinement_prompt(
            &evidence_path,
            &workspace,
            None,
            None,
            Path::new("/tmp/patch-output.txt"),
            Path::new("/tmp/review-output.txt"),
            1,
            &["linux/LinuxMachine.c".to_string()],
        );

        assert!(review_prompt.contains("Reject patches that introduce generic libc/std APIs"));
        assert!(review_prompt.contains("local compat/helper API"));
        assert!(review_prompt.contains("gpt-5.3-codex-spark"));
        assert!(review_prompt.contains("Keep subagents as leaves"));
        assert!(refinement_prompt.contains("use local project helpers and compat APIs"));
        assert!(refinement_prompt.contains("CONTRIBUTING"));
        assert!(refinement_prompt.contains("Pass model names explicitly when spawning"));
    }

    #[test]
    fn plan_and_patch_prompts_tell_codex_to_fan_out_with_spark_leaves() {
        let opportunity = OpportunityRecord {
            id: 42,
            finding_id: 42,
            kind: "investigation".to_string(),
            title: "Runaway CPU investigation for htop".to_string(),
            score: 98,
            state: "open".to_string(),
            summary: "htop repeats optional sysfs probes.".to_string(),
            evidence: json!({
                "details": {
                    "subsystem": "runaway-process"
                }
            }),
            repo_root: None,
            ecosystem: Some("debian".to_string()),
            created_at: "2026-04-04T00:00:00Z".to_string(),
            updated_at: "2026-04-04T00:00:00Z".to_string(),
        };
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/htop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "upstream-git".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: None,
            acquisition_note: "prepared from upstream git".to_string(),
        };

        let patch_prompt = super::build_prompt(
            &opportunity,
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
            &FixerConfig::default(),
        );
        let plan_prompt = super::build_plan_prompt(
            Some("runaway-process"),
            Path::new("/tmp/evidence.json"),
            &workspace,
            None,
        );

        for prompt in [&patch_prompt, &plan_prompt] {
            assert!(prompt.contains("Proactively spawn bounded leaf subagents"));
            assert!(prompt.contains("gpt-5.3-codex-spark"));
            assert!(prompt.contains("even when the lead model is `gpt-5.6-luna`"));
            assert!(prompt.contains("not to perform public/external/destructive actions"));
        }
    }

    #[test]
    fn refinement_timeout_recovery_prompt_preserves_review_gate() {
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/perl"),
            ecosystem: Some("debian".to_string()),
            source_kind: "upstream-git".to_string(),
            package_name: Some("perl".to_string()),
            source_package: Some("perl".to_string()),
            homepage: None,
            acquisition_note: "prepared from upstream git".to_string(),
        };
        let stage = super::CodexStageOutcome {
            label: "Refinement Pass 2".to_string(),
            success: false,
            output: String::new(),
            log: "Codex stage timed out after 900 second(s).".to_string(),
            error: "Codex stage timed out after 900 second(s).".to_string(),
            selected_model: None,
            models_used: Vec::new(),
            rate_limit_fallback_used: false,
            exit_status: Some(124),
            stderr_excerpt: Some("Codex stage timed out after 900 second(s).".to_string()),
        };

        assert!(super::should_attempt_refinement_timeout_recovery(&stage));

        let prompt = super::build_refinement_timeout_recovery_prompt(
            Path::new("/tmp/evidence.json"),
            &workspace,
            Some(Path::new("/tmp/perl-source")),
            Path::new("/tmp/patch-output.txt"),
            Path::new("/tmp/review-2-output.txt"),
            Path::new("/tmp/refine-2-output.txt"),
            &stage.error,
            2,
            &["pp_sys.c".to_string(), "t/op/sselect.t".to_string()],
        );

        assert!(prompt.contains("timed out after it may already have edited the workspace"));
        assert!(prompt.contains("Inspect the current workspace state"));
        assert!(prompt.contains("write the complete final author response for the current diff"));
        assert!(prompt.contains("pp_sys.c, t/op/sselect.t"));
        assert!(prompt.contains("## Validation"));
        assert!(prompt.contains("Use `reproduced` only when"));
    }

    #[test]
    fn patch_validation_guard_rejects_leaf_only_check_when_project_build_exists() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("autogen.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(dir.path().join("configure.ac"), "AC_INIT([demo], [1])\n").unwrap();
        let workspace = PreparedWorkspace {
            repo_root: dir.path().to_path_buf(),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let response = r#"Subject: linux: avoid repeated zram ENOENT probes

## Commit Message
Skip missing zram files.

## Issue Connection
The observed symptom was repeated sysfs probes. This patch avoids them.

## Git Add Paths
linux/LinuxMachine.c

## Validation
Ran `git diff --check` and `gcc -fsyntax-only linux/LinuxMachine.c`.
"#;

        let error = super::patch_validation_quality_failure(
            response,
            &workspace,
            &["linux/LinuxMachine.c".to_string()],
        )
        .unwrap();

        assert!(error.contains("project-level build/test entrypoint"));
        assert!(error.contains("./autogen.sh && ./configure && make"));
    }

    #[test]
    fn patch_validation_guard_accepts_detected_project_build() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("autogen.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(dir.path().join("configure.ac"), "AC_INIT([demo], [1])\n").unwrap();
        let workspace = PreparedWorkspace {
            repo_root: dir.path().to_path_buf(),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("htop".to_string()),
            source_package: Some("htop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let response = r#"Subject: linux: avoid repeated zram ENOENT probes

## Commit Message
Skip missing zram files.

## Issue Connection
The observed symptom was repeated sysfs probes. This patch avoids them.

## Git Add Paths
linux/LinuxMachine.c

## Validation
Ran `git diff --check` and `./autogen.sh && ./configure && make -j2`.
"#;

        assert!(
            super::patch_validation_quality_failure(
                response,
                &workspace,
                &["linux/LinuxMachine.c".to_string()],
            )
            .is_none()
        );
    }

    #[test]
    fn patch_validation_guard_requires_perl_full_test_suite() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Configure"), "#!/bin/sh\n").unwrap();
        std::fs::create_dir_all(dir.path().join("Porting")).unwrap();
        std::fs::create_dir_all(dir.path().join("t")).unwrap();
        let workspace = PreparedWorkspace {
            repo_root: dir.path().to_path_buf(),
            ecosystem: Some("debian".to_string()),
            source_kind: "upstream-git".to_string(),
            package_name: Some("perl".to_string()),
            source_package: Some("perl".to_string()),
            homepage: Some("https://github.com/Perl/perl5".to_string()),
            acquisition_note: "prepared from upstream git".to_string(),
        };
        let response = r#"Subject: pp_select: preserve tiny positive timeouts

## Commit Message
Preserve tiny positive timeouts when converting select arguments.

## Issue Connection
The observed signal was a tight select timeout path in collected samples. This change keeps tiny positive values from becoming zero, so the expected effect is fewer accidental busy waits.

## Git Add Paths
pp_sys.c

## Validation
Ran `./Configure -des -Dusedevel && make -j2`.
"#;

        let error = super::patch_validation_quality_failure(
            response,
            &workspace,
            &["pp_sys.c".to_string()],
        )
        .unwrap();

        assert!(error.contains("make test_harness"));
    }

    #[test]
    fn upstream_prompts_warn_against_invented_reproducers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Makefile"), "all:\n\ttrue\n").unwrap();
        let workspace = PreparedWorkspace {
            repo_root: dir.path().to_path_buf(),
            ecosystem: Some("debian".to_string()),
            source_kind: "upstream-git".to_string(),
            package_name: Some("melt".to_string()),
            source_package: Some("mlt".to_string()),
            homepage: Some("https://github.com/mltframework/mlt".to_string()),
            acquisition_note: "prepared from upstream git".to_string(),
        };
        let evidence_path = dir.path().join("evidence.json");
        std::fs::write(
            &evidence_path,
            serde_json::to_vec_pretty(&json!({
                "opportunity": {
                    "evidence": {
                        "details": {
                            "subsystem": "runaway-process"
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let plan_prompt = super::build_plan_prompt(None, &evidence_path, &workspace, None);
        let review_prompt = super::build_review_prompt(
            &evidence_path,
            &workspace,
            None,
            Path::new("/tmp/patch-output.txt"),
            0,
            &["src/melt.c".to_string()],
        );

        assert!(plan_prompt.contains("Do not invent a reproducer"));
        assert!(plan_prompt.contains("inferred source patches are blocked"));
        assert!(plan_prompt.contains("## Evidence Confidence"));
        assert!(review_prompt.contains("Reject patches that invent a reproducer"));
        assert!(review_prompt.contains("claim `reproduced` unless `## Validation`"));
        assert!(review_prompt.contains("sound more certain than that evidence level allows"));
        assert!(super::patch_response_contract().contains("Do not invent a reproducer"));
        assert!(
            super::patch_response_contract()
                .contains("include that command/test in `## Validation`")
        );
        assert!(
            super::patch_response_contract()
                .contains("inferred source patches are not pull-request-ready")
        );
        assert!(
            super::patch_response_contract()
                .contains("observed by Fixer and not independently reproduced")
        );
        assert!(super::patch_response_contract().contains("## Evidence Confidence"));
    }

    #[test]
    fn desktop_input_config_review_prompt_rejects_feature_removal_non_fixes() {
        let workspace = PreparedWorkspace {
            repo_root: PathBuf::from("/tmp/plasma-desktop"),
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("plasma-desktop".to_string()),
            source_package: Some("plasma-desktop".to_string()),
            homepage: None,
            acquisition_note: "prepared from apt source".to_string(),
        };
        let dir = tempfile::tempdir().unwrap();
        let evidence_path = dir.path().join("evidence.json");
        std::fs::write(
            &evidence_path,
            serde_json::to_vec_pretty(&json!({
                "opportunity": {
                    "evidence": {
                        "details": {
                            "subsystem": "desktop-input-config"
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let prompt = super::build_review_prompt(
            &evidence_path,
            &workspace,
            None,
            Path::new("/tmp/patch-output.txt"),
            0,
            &["kcms/keyboard/keyboard_daemon.cpp".to_string()],
        );

        assert!(prompt.contains("semantic correctness"));
        assert!(prompt.contains("hides, disables, unregisters, or de-interactivates"));
        assert!(prompt.contains("turns switching methods into no-ops"));
        assert!(prompt.contains("maintainer experience"));
        assert!(prompt.contains("plain language"));
    }

    #[test]
    fn desktop_input_config_semantic_guard_rejects_dead_switcher_patch() {
        let response = r#"Subject: kcms/keyboard: avoid exporting a dead layout switcher

## Commit Message
Keep the keyboard daemon's X11 availability check, but stop advertising org.kde.keyboard as an interactive layout service when there is no working X11/XKB backend behind it.

## Issue Connection
This change addresses that by no longer registering the D-Bus layout service when the X11/XKB backend is unavailable, so Plasma does not advertise an interactive keyboard-layout runtime that cannot report or change the real active layout.

## Git Add Paths
kcms/keyboard/keyboard_daemon.cpp
kcms/keyboard/keyboard_daemon.h

## Validation
Ran kded_keyboard build.
"#;

        let error = super::desktop_input_config_semantic_failure(
            response,
            &[
                "kcms/keyboard/keyboard_daemon.cpp".to_string(),
                "kcms/keyboard/keyboard_daemon.h".to_string(),
            ],
        )
        .unwrap();

        assert!(error.contains("narrower non-fix"));
        assert!(error.contains("must not be marked ready"));
    }

    #[test]
    fn desktop_input_config_semantic_guard_allows_behavioral_switching_fix() {
        let response = r#"Subject: kcms/keyboard: fix spare-layout switching order

## Commit Message
Correct the spare-layout switching path so the main loop remains stable and Caps-based switching keeps the spare layout out of the normal cycle.

## Issue Connection
This patch updates setLayout and the spare-layout loop handling, and it keeps the interactive switcher behavior intact while fixing the reported switching semantics.

## Git Add Paths
kcms/keyboard/keyboard_daemon.cpp
kcms/keyboard/keyboard_config.cpp

## Validation
Ran kded_keyboard and kcm_keyboard builds.
"#;

        assert!(
            super::desktop_input_config_semantic_failure(
                response,
                &[
                    "kcms/keyboard/keyboard_daemon.cpp".to_string(),
                    "kcms/keyboard/keyboard_config.cpp".to_string(),
                ],
            )
            .is_none()
        );
    }

    #[test]
    fn patch_explanation_quality_guard_rejects_jargon_without_plain_language() {
        let response = r#"Subject: kcms/keyboard: preserve logical layout state

## Commit Message
Preserve the logical layout order across the XKB loop mutation.

## Evidence Confidence
observed

## Issue Connection
Users reported that layout switching picked the wrong slot after a spare-layout change, and the failure was observed by Fixer and not independently reproduced. The patch updates the runtime XKB list and the logical layout path so the issue is fixed.

## Git Add Paths
kcms/keyboard/keyboard_daemon.cpp

## Validation
not run
"#;

        let error =
            super::patch_explanation_quality_failure(response, Some("desktop-input-config"))
                .unwrap();

        assert!(error.contains("jargon-heavy") || error.contains("too thin"));
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_clear_structure() {
        let response = r#"Subject: kcms/keyboard: keep spare-layout switching in configured order

## Commit Message
Keep Plasma's public layout order aligned with the order saved in its keyboard settings, and remember the previous layout before rebuilding the live layout list.

## Evidence Confidence
observed

## Issue Connection
Users reported that a spare layout could confuse direct layout selection and the last-used-layout shortcut, and Fixer observed matching keyboard layout configuration evidence; the failure was observed by Fixer and not independently reproduced. The bug was that Plasma leaked a temporary live reordering back into the public layout order seen by the applet and shortcuts. This patch keeps the public order in the configured order and stores the previous layout before rebuilding the live list, so the spare-layout path still works without changing what each slot means to the rest of the UI.

## Git Add Paths
kcms/keyboard/keyboard_daemon.cpp

## Validation
Ran kded_keyboard and kcm_keyboard builds.
"#;

        assert!(
            super::patch_explanation_quality_failure(response, Some("desktop-input-config"),)
                .is_none()
        );
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_expected_effect_wording() {
        let response = r#"Subject: subprocess: use pidfds for timed POSIX waits when available

## Commit Message
Add a Linux pidfd timed-wait path for Popen.wait(timeout=...) when os.pidfd_open() is available, while preserving the existing waitpid fallback for systems where pidfds are missing or blocked.

## Evidence Confidence
observed

## Issue Connection
The observed trace was /usr/bin/python3.13 cycling through poll -> wait4 -> poll, with CPU attributed to Python frame evaluation. The bundle does not include a Python stack, so this was observed by Fixer and not independently reproduced. The patch changes the timed wait path to try a pidfd-backed selector wait first, then reap normally under _waitpid_lock, so exit status handling stays in one place. This should reduce repeated poll/wait wakeups on Linux systems with pidfd support while preserving compatibility through the old fallback.

## Git Add Paths
Lib/subprocess.py
Lib/test/test_subprocess.py

## Validation
Ran focused subprocess timeout tests.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_first_person_observed_caveat() {
        let response = r#"Subject: zmalloc: cache Linux proc stat fd

## Commit Message
Cache the Linux procfs descriptor used for RSS sampling and reopen it after fork.

## Evidence Confidence
observed

## Issue Connection
Fixer observed, and I did not independently reproduce, a Redis trace repeatedly opening `/proc/self/stat` while cron memory sampling called `zmalloc_get_rss()`. This patch keeps a close-on-exec cached descriptor and reads it with `pread()`, so the expected effect is fewer repeated procfs open and close calls during the same sampling cadence.

## Git Add Paths
src/zmalloc.c

## Validation
Ran make.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_rejects_observed_auth_timing_patch() {
        let response = r#"Subject: auth2: avoid delay amplification after slow auth

## Commit Message
Return immediately when an authentication attempt already took longer than the requested failed-auth delay.

## Evidence Confidence
observed

## Issue Connection
Fixer observed sampled sshd-auth CPU in the failed-authentication timing path, and I did not independently reproduce the trace. This patch changes authentication delay handling so the expected effect is avoiding extra sleep after slow authentication work.

## Git Add Paths
auth2.c

## Validation
Ran `autoreconf && ./configure && make -j2 auth2.o sshd-auth`.
"#;

        let error = super::patch_explanation_quality_failure(response, None).unwrap();

        assert!(error.contains("Security-sensitive source patches"));
        assert!(error.contains("observed-only"));
    }

    #[test]
    fn patch_explanation_quality_guard_ignores_negated_security_impact_line() {
        let response = r#"Subject: linux: reduce proc maps scans for stale-library checks

## Commit Message
Limit `/proc/<pid>/maps` scans when htop is only checking for deleted mapped libraries.

## Evidence Confidence
observed

## Issue Connection
Fixer observed sampled CPU in htop's procfs map formatting path, and I did not independently reproduce the original runtime workload. This patch splits the deleted-library highlighting cadence from the displayed library-size column, so the expected effect is fewer maps reads during ordinary refreshes. Security impact: this changes UI polling cadence for a visual hint only; it is not authentication, authorization, permissions, or a security throttle.

## Git Add Paths
linux/LinuxProcessTable.c

## Validation
Ran `./autogen.sh && ./configure && make`, `make check`, and `git diff --check`.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_allows_observed_performance_patch_with_sandboxed_validation()
    {
        let response = r#"Subject: h3_postgis: prune segment pairs before polygonization math

## Commit Message
Add a conservative endpoint bounding-box check before exact polygonization math, so segment pairs whose planar boxes cannot touch are skipped early.

## Evidence Confidence
observed

## Issue Connection
Fixer observed a PostgreSQL CPU profile where `polygonize_noded_linked_polygon` in `h3_postgis.so` accounted for sampled CPU. I did not independently reproduce that runtime workload. This patch stores per-segment latitude/longitude endpoint bounds and skips exact pair checks when those boxes do not overlap. The expected effect is to reduce CPU spent in the hot polygonization path for inputs with many spatially separated boundary segments.

## Git Add Paths
h3_postgis/src/wkb_regions.c

## Validation
`cmake -S . -B build-fix -G Ninja && cmake --build build-fix && ctest --test-dir build-fix --output-on-failure` failed during configure because the sandbox could not resolve `github.com`.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_allows_observed_performance_patch_with_root_sandbox_blocker()
    {
        let response = r#"Subject: Optimize h3_postgis polygonizer vertex lookup

## Commit Message
Add a bucketed vertex index for polygonizer endpoint lookup while keeping geoAlmostEqual as the final equality rule.

## Evidence Confidence
observed

## Issue Connection
Fixer observed a perf hotspot where `postgres` spent sampled CPU in `polygonize_noded_linked_polygon` inside `h3_postgis.so`. This was observed by Fixer and not independently reproduced; the evidence is profiler-only, so this patch is a targeted mitigation rather than a claim of a reproduced user-visible failure. The change adds a local bucketed index keyed by latitude/longitude buckets, and the expected effect is to reduce CPU spent in noded polygonization by avoiding full vertex-list scans. PostgreSQL regression startup is blocked in this root sandbox because `initdb` cannot be run as root.

## Git Add Paths
h3_postgis/src/wkb_regions.c

## Validation
`cmake --build build-local` passed. `ctest --test-dir build-local --output-on-failure` failed because PostgreSQL regression tests run `initdb`, and `initdb` reported `cannot be run as root`.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_observed_auth_no_patch_report() {
        let response = r#"Subject: No patch for failed-auth delay timing

## Commit Message
No source change was made because the collected OpenSSH failed-auth timing signal touches authentication throttling behavior and needs security-sensitive review.

## Evidence Confidence
observed

## Issue Connection
Fixer observed sampled sshd-auth CPU in the failed-authentication timing path, and I did not independently reproduce the trace. This is a no-patch diagnosis/report rather than a source patch, so the expected effect is avoiding a speculative authentication timing change until the behavior is reproduced and reviewed for security impact.

## Git Add Paths
None

## Validation
Ran `autoreconf && ./configure && make -j2 auth2.o sshd-auth`; reproduction of the timing behavior was not completed.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_requires_evidence_confidence() {
        let response = r#"Subject: mlt: skip Qt preflight for XML consumers

## Commit Message
Move the Qt preflight until after the requested consumer is known.

## Issue Connection
The observed crash stack entered Qt application setup through qtcrop while serializing XML output. This patch avoids that initialization for XML-only consumers, so the expected effect is fewer aborts in XML serialization paths.

## Git Add Paths
src/melt/melt.c

## Validation
Ran cmake build and XML consumer smoke.
"#;

        let error = super::patch_explanation_quality_failure(response, None).unwrap();

        assert!(error.contains("Evidence Confidence"));
    }

    #[test]
    fn patch_explanation_quality_guard_requires_reproduced_validation_evidence() {
        let response = r#"Subject: server: throttle cron RSS sampling

## Commit Message
Reduce periodic RSS sampling during idle cron ticks.

## Evidence Confidence
reproduced

## Issue Connection
I reproduced the idle Redis `/proc/self/stat` polling locally and confirmed that the patch reduces it.

## Git Add Paths
src/server.c

## Validation
Ran make.
"#;

        let error = super::patch_explanation_quality_failure(response, None).unwrap();

        assert!(error.contains("Validation"));
        assert!(error.contains("reproduction command/test"));
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_reproduced_with_validation_evidence() {
        let response = r#"Subject: server: throttle cron RSS sampling

## Commit Message
Reduce periodic RSS sampling during idle cron ticks.

## Evidence Confidence
reproduced

## Issue Connection
I reproduced the idle Redis `/proc/self/stat` polling loop locally with a strace smoke check and confirmed that the patch changes the cron sampling cadence. The expected effect is fewer procfs reads while the server is idle.

## Git Add Paths
src/server.c

## Validation
Reproduced with `strace -f -e openat,read ./src/redis-server /tmp/redis.conf` before and after the patch: before showed repeated `/proc/self/stat` opens at the cron cadence; after the patch showed the slower cadence. Ran `make`.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn prepare_submit_says_when_it_was_handed_an_opportunity_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "crash".to_string(),
                title: "Crash in sshpass".to_string(),
                severity: "high".to_string(),
                fingerprint: "sshpass-crash".to_string(),
                summary: "sshpass segfaults on -e without the variable".to_string(),
                details: json!({}),
                artifact: None,
                repo_root: None,
                ecosystem: Some("debian".to_string()),
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();

        let error = super::prepare_submission(&store, opportunity.id)
            .expect_err("an opportunity id is not a proposal id");
        let message = format!("{error:#}");

        assert!(
            message.contains("is an opportunity, not a proposal"),
            "unhelpful error: {message}"
        );
        assert!(message.contains(&format!("propose-fix {}", opportunity.id)));
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_a_reproducer_named_only_in_validation() {
        // Verbatim shape of the gpt-5.6-luna sshpass write-up that the guard
        // failed on 2026-09-19. Its Validation names the crashing command, the
        // before and after behaviour and a negative control; its Issue Connection
        // narrates the crash without using the word "reproduced".
        let response = r#"Subject: Avoid dereferencing a missing -e password variable

## Commit Message

When `-e` names an unset environment variable, report the invalid argument and skip password copying. This prevents `strdup(NULL)` while preserving environment scrubbing for valid passwords.

## Evidence Confidence

reproduced

## Issue Connection

Fixer's collected crash showed `sshpass` terminating in `strlen` called by `strdup`; the missing-variable path in `parse_options()` passed `NULL` to `hide_password()`. The patch moves `hide_password()` and `unsetenv()` into the successful `getenv()` branch. The expected effect is an ordinary exit status 1 for an unset password variable instead of a segmentation fault, with valid credentials still copied and scrubbed.

## Git Add Paths

main.c

## Validation

- `./configure && make` - passed from the workspace root.
- `env -u SSHPASS ./sshpass -e true` - reproduced the original crash before the patch; after the patch, reported the missing variable and exited 1 without a segfault.
- `SSHPASS=secret ./sshpass -e true` - exited 0.
- `git diff --check` - passed.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_the_noun_the_prompt_asks_for() {
        // The authoring prompt says "include the independent reproduction
        // command/test and result". A real sshpass patch wrote exactly that,
        // named the command and its exit code, and the guard rejected it
        // because the word list only held past-tense spellings.
        let response = r#"Subject: sshpass: do not hide a password that was never read

## Commit Message
`-e` without the environment variable set printed a diagnostic and then crashed.

## Evidence Confidence
reproduced

## Issue Connection
The user-visible symptom is that `sshpass -e` prints "environment variable is not set" and then dies on SIGSEGV instead of exiting with an argument error. The code-level cause is that `hide_password()` ran on the error path too and passed the null `orig_password` to `strdup`. The change moves `hide_password()` and `unsetenv()` into the branch where the variable was actually found. The expected effect is a clean exit code 1 on that path. I reproduced the crash independently before the change.

## Git Add Paths
main.c

## Validation
Independent reproduction against the installed package: `env -u SSHPASS /usr/bin/sshpass -e /bin/true` printed the diagnostic and then segfaulted, exit 139. After the patch the same command exits 1.
"#;

        assert_eq!(super::patch_explanation_quality_failure(response, None), None);
    }

    #[test]
    fn patch_explanation_quality_guard_rejects_inferred_pr_ready_patch() {
        let response = r#"Subject: python: reduce timed wait polling

## Commit Message
Use pidfds for timed waits when they are available.

## Evidence Confidence
inferred

## Issue Connection
The profiler signal suggests a poll/wait loop, but the bundle does not contain a direct Python stack. This patch is a plausible targeted mitigation rather than a proven root cause, so the expected effect is lower CPU in that path.

## Git Add Paths
Lib/subprocess.py

## Validation
Ran focused subprocess tests.
"#;

        let error = super::patch_explanation_quality_failure(response, None).unwrap();

        assert!(error.contains("must not mark"));
    }

    #[test]
    fn patch_explanation_quality_guard_accepts_inferred_no_patch_diagnosis() {
        let response = r#"Subject: No patch for idle postmaster wait

## Commit Message
No source change was made because the collected signal points at an idle wait path.

## Evidence Confidence
inferred

## Issue Connection
The profiler signal suggests a wait-loop sample, but the bundle does not contain direct evidence of a user-visible failure. This is a no-patch diagnosis rather than a source patch, so the expected effect is avoiding a speculative change until stronger evidence is gathered.

## Git Add Paths
None

## Validation
Ran configure and build checks.
"#;

        assert!(super::patch_explanation_quality_failure(response, None).is_none());
    }

    #[test]
    fn patch_explanation_quality_guard_requires_observed_patch_reproduction_caveat() {
        let response = r#"Subject: server: throttle cron RSS sampling

## Commit Message
Reduce periodic RSS sampling during idle cron ticks.

## Evidence Confidence
observed

## Issue Connection
Fixer observed a Redis trace repeatedly opening `/proc/self/stat`. This patch throttles the cron sampling path, so the expected effect is fewer idle proc reads.

## Git Add Paths
src/server.c

## Validation
Ran make.
"#;

        let error = super::patch_explanation_quality_failure(response, None).unwrap();

        assert!(error.contains("not independently reproduced"));
    }

    #[test]
    fn desktop_graphics_session_semantic_guard_rejects_packaging_only_cleanup() {
        let response = r#"Subject: debian: rename patch

## Commit Message
This is packaging metadata only.

## Issue Connection
Rename the Debian patch and rewrite the changelog.

## Git Add Paths
debian/changelog
debian/patches/series
debian/patches/upstream_fix_power_mode_freezing.patch
debian/patches/upstream_30a7f528_core-sessions-duplicate-dbus-owned-fds.patch

## Validation
not run
"#;

        let error = super::desktop_graphics_session_semantic_failure(
            response,
            &[
                "debian/changelog".to_string(),
                "debian/patches/series".to_string(),
                "debian/patches/upstream_fix_power_mode_freezing.patch".to_string(),
                "debian/patches/upstream_30a7f528_core-sessions-duplicate-dbus-owned-fds.patch"
                    .to_string(),
            ],
        )
        .expect("expected packaging-only graphics/session drift to fail");

        assert!(error.contains("packaging cleanup"));
    }

    #[test]
    fn desktop_graphics_session_semantic_guard_allows_runtime_source_patch() {
        let response = r#"Subject: backends/drm: keep outputs stable

## Commit Message
Adjust DRM output removal handling.

## Issue Connection
This keeps the graphics session from dropping to zero outputs during a transient disconnect.

## Git Add Paths
src/backends/drm/drm_backend.cpp
src/backends/drm/drm_backend.h
autotests/drm/mockDrmTest.cpp

## Validation
not run
"#;

        assert!(
            super::desktop_graphics_session_semantic_failure(
                response,
                &[
                    "src/backends/drm/drm_backend.cpp".to_string(),
                    "src/backends/drm/drm_backend.h".to_string(),
                    "autotests/drm/mockDrmTest.cpp".to_string(),
                ],
            )
            .is_none()
        );
    }

    #[test]
    fn desktop_graphics_session_semantic_guard_rejects_session_fd_detour() {
        let response = r#"Subject: core/session: centralize duplication of DBus-owned session fds

## Commit Message
Refactor session fd handling.

## Issue Connection
This moves QDBusUnixFileDescriptor duplication into a helper for logind and ConsoleKit sleep inhibitors.

## Git Add Paths
src/core/session_consolekit.cpp
src/core/session_fd.cpp
src/core/session_fd.h
src/core/session_logind.cpp
autotests/test_session_fd.cpp

## Validation
not run
"#;

        let error = super::desktop_graphics_session_semantic_failure(
            response,
            &[
                "src/core/session_consolekit.cpp".to_string(),
                "src/core/session_fd.cpp".to_string(),
                "src/core/session_fd.h".to_string(),
                "src/core/session_logind.cpp".to_string(),
                "autotests/test_session_fd.cpp".to_string(),
            ],
        )
        .expect("expected session-fd detour to fail");

        assert!(error.contains("session/DBus file-descriptor cleanup"));
    }

    #[test]
    fn apparmor_guard_rejects_new_profile_author_without_provenance() {
        let dir = tempfile::tempdir().unwrap();
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(dir.path())
            .status()
            .unwrap();
        let profile_dir = dir.path().join("profiles/apparmor.d");
        std::fs::create_dir_all(&profile_dir).unwrap();
        std::fs::write(
            profile_dir.join("lsusb"),
            r#"# vim:syntax=apparmor
#    Copyright (C) 2024 Canonical Ltd.
#    Author: Someone Else <someone@example.com>

profile lsusb /usr/bin/lsusb {
  include <abstractions/base>
}
"#,
        )
        .unwrap();
        let response = r#"Subject: profiles: add lsusb profile

## Commit Message
Add an AppArmor profile for lsusb.

## Evidence Confidence
observed

## Issue Connection
Fixer observed an AppArmor denial for lsusb and did not independently reproduce it. This patch adds a profile, so the expected effect is allowing the observed access.

## Git Add Paths
profiles/apparmor.d/lsusb

## Validation
Ran apparmor_parser.
"#;

        let error = super::apparmor_policy_patch_quality_failure(
            response,
            dir.path(),
            &["profiles/apparmor.d/lsusb".to_string()],
        )
        .expect("expected copied author metadata to be rejected");

        assert!(error.contains("Author"));
        assert!(error.contains("provenance"));
    }

    #[test]
    fn apparmor_guard_allows_new_profile_author_with_provenance() {
        let dir = tempfile::tempdir().unwrap();
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(dir.path())
            .status()
            .unwrap();
        let profile_dir = dir.path().join("profiles/apparmor.d");
        std::fs::create_dir_all(&profile_dir).unwrap();
        std::fs::write(
            profile_dir.join("lsb_release"),
            r#"# vim:syntax=apparmor
#    Author: Existing Maintainer <maintainer@example.com>

profile lsb_release /usr/bin/lsb_release {
  include <abstractions/base>
}
"#,
        )
        .unwrap();
        let response = r#"Subject: profiles: import lsb_release profile

## Commit Message
Import the existing upstream AppArmor profile for lsb_release.

## Evidence Confidence
observed

## Issue Connection
Fixer observed an AppArmor denial for lsb_release and did not independently reproduce it. The file is copied from the existing upstream profile, preserving the existing header, so the expected effect is packaging the policy that upstream already ships.

## Git Add Paths
profiles/apparmor.d/lsb_release

## Validation
Ran apparmor_parser.
"#;

        assert!(
            super::apparmor_policy_patch_quality_failure(
                response,
                dir.path(),
                &["profiles/apparmor.d/lsb_release".to_string()],
            )
            .is_none()
        );
    }

    #[test]
    fn apparmor_guard_rejects_observed_only_root_directory_grant() {
        let dir = tempfile::tempdir().unwrap();
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(dir.path())
            .status()
            .unwrap();
        let profile_dir = dir.path().join("profiles/apparmor.d");
        std::fs::create_dir_all(&profile_dir).unwrap();
        std::fs::write(
            profile_dir.join("lsusb"),
            r#"profile lsusb /usr/bin/lsusb {
  include <abstractions/base>
  / r,
}
"#,
        )
        .unwrap();
        let response = r#"Subject: profiles: allow lsusb to read /

## Commit Message
Allow lsusb to read the root directory.

## Evidence Confidence
observed

## Issue Connection
Fixer observed an AppArmor denial for lsusb opening `/`, and the failure was observed by Fixer and not independently reproduced. This patch grants read access to `/`, so the expected effect is allowing that access.

## Git Add Paths
profiles/apparmor.d/lsusb

## Validation
`aa-exec -p lsusb -- lsusb` was blocked by the sandbox.
"#;

        let error = super::apparmor_policy_patch_quality_failure(
            response,
            dir.path(),
            &["profiles/apparmor.d/lsusb".to_string()],
        )
        .expect("expected observed-only root grant to be rejected");

        assert!(error.contains("`/ r,`"));
        assert!(error.contains("reproduce"));
    }

    #[test]
    fn apparmor_guard_allows_reproduced_root_directory_grant() {
        let dir = tempfile::tempdir().unwrap();
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(dir.path())
            .status()
            .unwrap();
        let profile_dir = dir.path().join("profiles/apparmor.d");
        std::fs::create_dir_all(&profile_dir).unwrap();
        std::fs::write(
            profile_dir.join("lsusb"),
            r#"profile lsusb /usr/bin/lsusb {
  include <abstractions/base>
  / r,
}
"#,
        )
        .unwrap();
        let response = r#"Subject: profiles: allow lsusb to read /

## Commit Message
Allow lsusb to read the root directory after reproducing the confined access.

## Evidence Confidence
reproduced

## Issue Connection
I reproduced the denial with an aa-exec smoke test and traced lsusb opening `/` during normal enumeration. This patch grants read access to `/`, so the expected effect is allowing that reproduced access.

## Git Add Paths
profiles/apparmor.d/lsusb

## Validation
Reproduced with `aa-exec -p lsusb -- lsusb` before the patch and confirmed the denial disappeared after adding the rule.
"#;

        assert!(
            super::apparmor_policy_patch_quality_failure(
                response,
                dir.path(),
                &["profiles/apparmor.d/lsusb".to_string()],
            )
            .is_none()
        );
    }

    #[test]
    fn local_metadata_review_accepts_matching_git_add_paths() {
        let response = r#"Subject: Fix htop retry loop

## Commit Message
Keep the retry guard narrow.

## Issue Connection
This keeps htop from spinning when the watched file is missing.

## Git Add Paths
htop.c

## Validation
not run
"#;

        assert!(super::build_local_metadata_review(response, &["htop.c".to_string()]).is_none());
    }

    #[test]
    fn local_metadata_review_accepts_matching_git_add_paths_in_any_order() {
        let response = r#"Subject: Fix ordering-only metadata drift

## Commit Message
Keep the patch paths complete.

## Issue Connection
This keeps the declared patch file list aligned with the actual changed files.

## Git Add Paths
src/backends/drm/drm_backend.h
autotests/drm/mockDrmTest.cpp
src/backends/drm/drm_backend.cpp

## Validation
not run
"#;

        assert!(
            super::build_local_metadata_review(
                response,
                &[
                    "autotests/drm/mockDrmTest.cpp".to_string(),
                    "src/backends/drm/drm_backend.cpp".to_string(),
                    "src/backends/drm/drm_backend.h".to_string(),
                ],
            )
            .is_none()
        );
    }

    #[test]
    fn local_metadata_review_flags_git_add_path_drift() {
        let response = r#"Subject: Fix ssh loop

## Commit Message
Handle EINTR.

## Issue Connection
This tightens the main loop.

## Git Add Paths
serverloop.c

## Validation
not run
"#;

        let review = super::build_local_metadata_review(
            response,
            &["packet.c".to_string(), "serverloop.c".to_string()],
        )
        .unwrap();

        assert!(review.starts_with("RESULT: fix-needed"));
        assert!(review.contains("workspace currently changes `packet.c`, `serverloop.c`"));
        assert!(review.contains("Missing from `## Git Add Paths`: `packet.c`."));
    }

    #[test]
    fn generated_workspace_metadata_paths_are_ignored() {
        assert!(super::is_generated_workspace_metadata_path(".codex"));
        assert!(super::is_generated_workspace_metadata_path("./.codex"));
        assert!(super::is_generated_workspace_metadata_path(
            ".codex/session.json"
        ));
        assert_eq!(
            super::sanitize_git_add_paths(&[
                ".codex".to_string(),
                "./.codex/session.json".to_string(),
                "src/pk-spawn.c".to_string()
            ]),
            vec!["src/pk-spawn.c".to_string()]
        );
    }

    /// Writes an executable fake `codex` that logs its argv and then runs `body`
    /// (shell) with `$out` set to the `-o` file and `$root` to the `-C` dir.
    fn fake_codex_with_body(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("fake-codex.sh");
        let args_log = dir.join("codex-args.log");
        std::fs::write(
            &path,
            format!(
                r#"#!/bin/sh
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  printf '%s\n' 'Usage: codex exec [OPTIONS]'
  printf '%s\n' '      --json'
  exit 0
fi
printf '%s\n' "$*" >> '{args_log}'
out=''
root=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2;;
    -C) root="$2"; shift 2;;
    *) shift;;
  esac
done
{body}
"#,
                args_log = args_log.display(),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    /// Store + opportunity + prepared workspace + config around a fake codex.
    fn codex_job_fixture(
        dir: &Path,
        body: &str,
    ) -> (Store, FixerConfig, OpportunityRecord, PreparedWorkspace) {
        let workspace_root = dir.join("source");
        std::fs::create_dir_all(workspace_root.join("src")).unwrap();
        std::fs::write(workspace_root.join("src/file.cpp"), "before\n").unwrap();
        let store = Store::open(&dir.join("fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Provider outcome repro".to_string(),
                severity: "medium".to_string(),
                fingerprint: "provider-outcome-row".to_string(),
                summary: "Codex outcome handling".to_string(),
                details: json!({ "subsystem": "desktop-input-config" }),
                artifact: None,
                repo_root: None,
                ecosystem: Some("debian".to_string()),
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = dir.join("state");
        config.patch.codex_command = fake_codex_with_body(dir, body).display().to_string();
        config.patch.plan_before_patch = false;
        config.patch.review_after_patch = false;
        config.patch.model = None;
        config.patch.spark_model = None;
        config.patch.codex_timeout_seconds = 0;
        let workspace = PreparedWorkspace {
            repo_root: workspace_root,
            ecosystem: Some("debian".to_string()),
            source_kind: "debian-source".to_string(),
            package_name: Some("example".to_string()),
            source_package: Some("example".to_string()),
            homepage: None,
            acquisition_note: "prepared from test source".to_string(),
        };
        (store, config, opportunity, workspace)
    }

    #[test]
    fn codex_gets_exec_level_approval_override_on_fresh_and_resumed_threads() {
        let dir = tempfile::tempdir().unwrap();
        let fake = fake_codex_with_body(dir.path(), "printf 'x\\n' > \"$out\"");
        let repo_root = dir.path().join("workspace");
        std::fs::create_dir_all(&repo_root).unwrap();
        let mut config = FixerConfig::default();
        config.patch.codex_command = fake.display().to_string();
        config.patch.codex_timeout_seconds = 0;
        config.patch.approval_policy = Some("never".to_string());
        std::fs::write(dir.path().join("sid.txt"), "session-old\n").unwrap();
        let resume = super::CodexResumeState::new(dir.path().join("sid.txt"));
        for state in [None, Some(&resume)] {
            run_codex_process(
                &config,
                &repo_root,
                &dir.path().join("out.txt"),
                "p",
                None,
                None,
                state,
            )
            .unwrap();
        }
        let log = std::fs::read_to_string(dir.path().join("codex-args.log")).unwrap();
        let lines = log.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            assert!(line.starts_with("exec "), "no top-level -a before exec: {line}");
            assert!(line.contains("-c approval_policy=\"never\""), "{line}");
            assert!(!line.contains(" -a "), "{line}");
        }
        assert!(
            lines[1].contains("resume session-old -c approval_policy=\"never\" -"),
            "resume must carry the override itself: {}",
            lines[1]
        );
    }

    #[test]
    fn transient_provider_failure_reads_error_events_not_transcript_text() {
        // Real shapes seen on a production install.
        let usage = "{\"type\":\"error\",\"message\":\"Reconnecting... 3/5 (exceeded retry limit, last status: 429 Too Many Requests, request id: 17b6ddc0)\"}\n{\"type\":\"turn.failed\",\"error\":{\"message\":\"You've hit your usage limit. Try again later.\"}}";
        let burn = "{\"type\":\"turn.failed\",\"error\":{\"message\":\"unexpected status 503 Service Unavailable: opportunistic burn window closed: no expendable account has emergency foreground reserve\"}}";
        // A transcript quoting an evidence file must not look like a provider failure.
        let quoted = "{\"type\":\"item.completed\",\"item\":{\"aggregated_output\":\"quota exceeded 429 rate limit in evidence.json\"}}\n{\"type\":\"turn.failed\",\"error\":{\"message\":\"sandbox denied write\"}}";
        assert!(transient_provider_failure(usage));
        assert!(transient_provider_failure(burn));
        assert!(!transient_provider_failure(quoted));
    }

    #[test]
    fn rate_limited_plan_is_deferred_with_growing_backoff_not_failed() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut config, opportunity, workspace) = codex_job_fixture(
            dir.path(),
            r#"printf '%s\n' '{"type":"error","message":"Reconnecting... 5/5 (exceeded retry limit, last status: 429 Too Many Requests)"}'
printf '%s\n' '{"type":"turn.failed","error":{"message":"You have hit your usage limit."}}'
exit 1"#,
        );
        config.patch.plan_before_patch = true;
        assert!(codex_provider_deferred_until(&store).unwrap().is_none());

        let first = create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();
        assert_eq!(first.state, PROPOSAL_STATE_DEFERRED);
        let status = load_codex_job_status(&first.bundle_path).unwrap();
        assert_eq!(status.state, PROPOSAL_STATE_DEFERRED);
        assert_eq!(status.failure_stage.as_deref(), Some("plan"));
        let until1 = codex_provider_deferred_until(&store).unwrap().unwrap();

        let second = create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();
        assert_eq!(second.state, PROPOSAL_STATE_DEFERRED);
        let until2 = codex_provider_deferred_until(&store).unwrap().unwrap();
        assert!(until2 > until1, "backoff must grow: {until1} -> {until2}");
    }

    #[test]
    fn execution_failure_that_is_not_the_provider_stays_failed() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut config, opportunity, workspace) = codex_job_fixture(
            dir.path(),
            r#"printf '%s\n' '{"type":"turn.failed","error":{"message":"sandbox denied write"}}'
exit 1"#,
        );
        config.patch.plan_before_patch = true;
        let proposal = create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();
        assert_eq!(proposal.state, "failed");
        assert!(codex_provider_deferred_until(&store).unwrap().is_none());
    }

    #[test]
    fn ready_means_diff_and_a_no_patch_run_is_a_diagnosis() {
        let dir = tempfile::tempdir().unwrap();
        let (store, config, opportunity, workspace) = codex_job_fixture(
            dir.path(),
            r#"printf '%s\n' '## Patch Pass

No source change landed. The cause is outside this repository.
' > "$out""#,
        );
        let proposal = create_proposal(&store, &config, &opportunity, &workspace, "codex").unwrap();
        assert_eq!(proposal.state, PROPOSAL_STATE_DIAGNOSIS);
        // status.json still records the run as completed so recovery is unchanged.
        assert_eq!(load_codex_job_status(&proposal.bundle_path).unwrap().state, "ready");

        // Same fixture, but the engine edits the workspace and names the path.
        let dir2 = tempfile::tempdir().unwrap();
        let (store2, config2, opportunity2, workspace2) = codex_job_fixture(
            dir2.path(),
            r#"printf 'after\n' > "$root/src/file.cpp"
printf '%s\n' '## Patch Pass

Subject: example: fix

## Evidence Confidence
observed

## Commit Message
Keep the configured value instead of resetting it to the stale default. The reset happened every time the file was reloaded, so the setting was lost; the change preserves it across reloads.

## Issue Connection
The symptom Fixer collected was a setting that kept reverting after each reload. The likely cause is the stale default written back in src/file.cpp, and the failure was observed by Fixer and not independently reproduced. The change keeps the loaded value and updates the reload path to stop overwriting it. The expected effect is that the setting survives a reload; this should prevent the revert.

## Git Add Paths
- src/file.cpp

## Validation
- make check: not run because the fixture has no build system; the exact blocker is that no Makefile exists.
' > "$out""#,
        );
        let patched =
            create_proposal(&store2, &config2, &opportunity2, &workspace2, "codex").unwrap();
        assert_eq!(
            patched.state,
            "ready",
            "a run with a diff is a ready patch: {:?}",
            load_codex_job_status(&patched.bundle_path).unwrap().error
        );
        assert!(codex_bundle_has_source_diff(&patched.bundle_path));
    }

    // ---- root proofs ------------------------------------------------------
    // These need real root and a throwaway directory:
    //   FIXER_ROOT_PROOF_DIR=/var/tmp/fixer-validation-authorproof-X \
    //     sudo -n <test binary> --ignored --exact <name>
    // A repository owned by an unprivileged user must never get a command run
    // with root's privileges out of the code paths below.

    fn proof_nobody() -> (String, u32) {
        let out = std::process::Command::new("id").args(["-u", "nobody"]).output().unwrap();
        let uid = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        ("nobody".to_string(), uid)
    }

    fn proof_sh(dir: &Path, script: &str) {
        let status = std::process::Command::new("sh")
            .args(["-c", script])
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(status.success(), "{script}");
    }

    /// A lease-user-owned workspace whose repository config tries to run
    /// commands through textconv, fsmonitor and pager.
    fn proof_hostile_workspace(root: &Path, marker_dir: &Path) -> PathBuf {
        let ws = root.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(marker_dir).unwrap();
        proof_sh(&ws, "git init -q && printf 'int x;\\n' > sl.c && printf 'sl.c diff=evil\\n' > .gitattributes && git add -A && git -c user.name=t -c user.email=t@t commit -qm base");
        let m = marker_dir.display();
        std::fs::write(
            ws.join(".git/config"),
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = sh -c 'id -u >> {m}/fsmonitor' x\n\tpager = sh -c 'id -u >> {m}/pager' x\n[diff \"evil\"]\n\ttextconv = \"sh -c 'id -u >> {m}/textconv; cat \\\"$1\\\"' x\"\n"
            ),
        )
        .unwrap();
        std::fs::write(ws.join("sl.c"), "int y;\n").unwrap();
        let (_, uid) = proof_nobody();
        proof_sh(root, &format!("chown -R {uid}:{uid} {}", ws.display()));
        // The markers directory is writable by the unprivileged user too.
        proof_sh(root, &format!("chown {uid}:{uid} {}", marker_dir.display()));
        ws
    }

    fn proof_markers(marker_dir: &Path) -> Vec<(String, u32, String)> {
        use std::os::unix::fs::MetadataExt;
        let mut found = std::fs::read_dir(marker_dir)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| {
                (
                    e.file_name().to_string_lossy().to_string(),
                    e.metadata().unwrap().uid(),
                    std::fs::read_to_string(e.path()).unwrap_or_default().trim().to_string(),
                )
            })
            .collect::<Vec<_>>();
        found.sort();
        found
    }

    #[test]
    #[ignore = "needs root: see the comment above"]
    fn root_proof_repository_config_never_runs_with_roots_privileges() {
        let proof = PathBuf::from(std::env::var("FIXER_ROOT_PROOF_DIR").expect("FIXER_ROOT_PROOF_DIR"));
        assert_eq!(
            std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap(),
            0,
            "run as root"
        );
        let markers = proof.join("markers");
        let ws = proof_hostile_workspace(&proof.join("case1"), &markers);
        let (_, nobody) = proof_nobody();

        let diff = super::render_public_session_git_diff(&ws, &["sl.c".to_string()])
            .unwrap()
            .expect("the diff is still produced");
        assert!(diff.contains("-int x;") && diff.contains("+int y;"), "{diff}");
        let changed = super::workspace_changed_paths(&ws);
        assert_eq!(changed, vec!["sl.c".to_string()]);
        // This helper runs `git diff` without --no-textconv: the configured
        // textconv does run, and it must run as the workspace owner.
        let _ = super::apparmor_profile_adds_root_read(&ws, "sl.c", "int y;\n");
        // Textconv enabled and the directory declared safe, the way the flags
        // cannot help: only the identity the process runs as protects here.
        let out = crate::safe_git::run(
            Some(&ws),
            &[
                std::ffi::OsStr::new("-c"),
                std::ffi::OsStr::new("safe.directory=*"),
                std::ffi::OsStr::new("diff"),
                std::ffi::OsStr::new("HEAD"),
            ],
            std::time::Duration::from_secs(30),
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("+int y;"));

        for (name, uid, content) in proof_markers(&markers) {
            assert_ne!(uid, 0, "{name} was created by root");
            assert_eq!(uid, nobody, "{name}");
            assert!(content.lines().all(|line| line == nobody.to_string()), "{name}: {content}");
        }
        let textconv = proof_markers(&markers).into_iter().find(|m| m.0 == "textconv");
        println!("textconv marker (owner uid, id -u output): {:?}", textconv);
    }

    #[test]
    #[ignore = "needs root: see the comment above"]
    fn root_proof_gitfile_and_symlinked_git_are_refused_not_followed() {
        let proof = PathBuf::from(std::env::var("FIXER_ROOT_PROOF_DIR").expect("FIXER_ROOT_PROOF_DIR"));
        let markers = proof.join("markers2");
        let ws = proof_hostile_workspace(&proof.join("case2"), &markers);
        let (_, uid) = proof_nobody();
        // A second repository outside the workspace that the redirect points at.
        let outside = proof.join("case2/outside.git");
        proof_sh(&proof.join("case2"), &format!("cp -a {}/.git {}", ws.display(), outside.display()));
        std::fs::write(
            outside.join("config"),
            format!("[core]\n\trepositoryformatversion = 0\n\tfsmonitor = sh -c 'id -u >> {}/redirect' x\n", markers.display()),
        )
        .unwrap();
        proof_sh(&proof.join("case2"), &format!("chown -R {uid}:{uid} {}", outside.display()));
        for redirect in ["gitfile", "symlink"] {
            proof_sh(&ws, "rm -rf .git");
            if redirect == "gitfile" {
                std::fs::write(ws.join(".git"), format!("gitdir: {}\n", outside.display())).unwrap();
            } else {
                std::os::unix::fs::symlink(&outside, ws.join(".git")).unwrap();
            }
            proof_sh(&proof.join("case2"), &format!("chown -h {uid}:{uid} {}/.git", ws.display()));
            assert!(
                super::render_public_session_git_diff(&ws, &[]).is_err(),
                "{redirect} .git must be refused"
            );
            assert!(super::workspace_changed_paths(&ws).is_empty());
        }
        for (name, owner, _) in proof_markers(&markers) {
            assert_ne!(owner, 0, "{name} was created by root");
        }
        assert!(
            !markers.join("redirect").exists(),
            "the redirected repository's config never ran"
        );
    }

}
