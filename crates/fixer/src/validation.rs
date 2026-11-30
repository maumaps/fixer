//! Automatic validation of proposals that carry a source diff.
//!
//! Who runs what: the process that produced the proposal (the root daemon, or
//! an unprivileged `fixer` run) prepares a private copy of the pristine source
//! and the diff, then starts every step that touches untrusted content
//! (`git apply`, `dpkg-checkbuilddeps`, the build) as a transient systemd unit
//! with the properties in [`sandbox_properties`]. Nothing from the source
//! tree ever executes with the caller's privileges.
//!
//! Outcome mapping, see [`ValidationOutcome`]: a diff that applies and builds
//! keeps the proposal `ready`; a diff that does not apply or does not build
//! makes it `validation_failed`; a validation that could not run (no systemd,
//! unmet build dependencies, no known build for the source) is `skipped` with
//! the reason and leaves the state alone, because withholding every patch the
//! machine merely cannot build would be worse than saying it was not checked.

use crate::config::{FixerConfig, ValidationConfig};
use crate::proposal::{ProposalDiffInput, proposal_diff_input};
use crate::storage::Store;
use crate::util::{command_exists, now_rfc3339};
use anyhow::{Result, anyhow};
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Stored `proposals.state` of a diff that does not apply or does not build.
pub const STATE_VALIDATION_FAILED: &str = "validation_failed";

/// Stored `proposals.state` while validation of a finished proposal is
/// pending or running. It is written before the first validation step, so a
/// daemon that stops mid-run leaves a row that says "needs validation" instead
/// of `ready`; reconciliation validates it again. It is neither published nor
/// reused.
pub const STATE_VALIDATION_PENDING: &str = "validation_pending";

/// Dynamic user the sandbox runs as under the system manager. A fixed name,
/// so that every step of one run gets the same uid for its `StateDirectory=`.
const SANDBOX_USER: &str = "fixer-validate";

/// Which systemd manager starts the sandbox unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// Root daemon: system manager, unit runs as a `DynamicUser=`.
    System,
    /// Unprivileged caller: that user's manager, unit runs as the caller.
    User,
}

pub fn current_manager() -> Manager {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata("/proc/self").map(|meta| meta.uid()) {
        Ok(0) => Manager::System,
        _ => Manager::User,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationOutcome {
    Passed,
    BuildFailed,
    DiffDoesNotApply,
    Skipped,
}

impl ValidationOutcome {
    /// Value for `validation_runs.status`.
    pub fn status(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::BuildFailed | Self::DiffDoesNotApply => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// The stored proposal state after this outcome, given the state before.
    pub fn proposal_state(self, current: &str) -> String {
        match self {
            Self::BuildFailed | Self::DiffDoesNotApply => STATE_VALIDATION_FAILED.to_string(),
            Self::Passed | Self::Skipped => current.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidationReport {
    pub outcome: ValidationOutcome,
    pub reason: Option<String>,
    pub command: String,
    pub exit_status: Option<i32>,
    pub excerpt: String,
    pub started_at: String,
    pub finished_at: String,
    /// Skipped because the sandbox itself could not be set up or started: a
    /// broken installation, not "nothing to build". Logged as an error.
    pub setup_failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub name: &'static str,
    /// argv run inside the sandbox, in the source tree.
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Fed to the step's stdin (`systemd-run --pipe` forwards it): the diff
    /// reaches `git apply` this way, never as a file the host has to place.
    pub stdin: Option<Vec<u8>>,
    /// Host directory made visible read-only at `/srv` (the proposal workspace
    /// or the pristine source) for the step that copies it.
    pub read_only_bind: Option<PathBuf>,
    /// Runs in `<mount>/src`; false for the step that creates it (runs in `<mount>`).
    pub in_source: bool,
}

impl Step {
    fn new(name: &'static str, argv: &[&str]) -> Self {
        Self {
            name,
            argv: argv.iter().map(|arg| arg.to_string()).collect(),
            env: Vec::new(),
            stdin: None,
            read_only_bind: None,
            in_source: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StepOutput {
    pub exit_status: Option<i32>,
    pub log: String,
    /// The unit never ran (no manager, cannot start): not a verdict on the diff.
    pub sandbox_error: Option<String>,
    pub timed_out: bool,
    pub oom_killed: bool,
}

pub trait StepRunner {
    fn run(&self, run: &RunDir, step: &Step, wall_seconds: u64) -> StepOutput;
}

/// Where the private copy of one run lives and how the unit reaches it.
#[derive(Debug, Clone)]
pub struct RunDir {
    /// Unpredictable per-run name.
    pub id: String,
    /// Host path of the private copy (what root removes afterwards).
    pub host: PathBuf,
    /// The same directory as the unit sees it: `/mnt` (a bind of `host`) under
    /// the user manager; under the system manager the `$STATE_DIRECTORY`
    /// systemd hands the unit, `/var/lib/fixer-validate/<id>`. A hand-made
    /// bind of the host path is NOT equivalent there: with `DynamicUser=` the
    /// state directory is an id-mapped mount (owned by "nobody" on the host,
    /// by the service's uid only inside the unit), so binding the host path
    /// elsewhere shows it as root/nobody-owned and the unit cannot write it.
    pub mount: String,
}

/// Properties of the transient unit, as `Key=Value`. Each one is documented in
/// `man systemd.exec` / `man systemd.resource-control` / `man systemd.service`
/// of systemd 262:
///
/// * `DynamicUser=` + `User=` (system manager only): an unprivileged uid
///   allocated for the unit and released after it; implies a private /tmp,
///   read-only /usr, /boot, /etc and `RemoveIPC=`.
/// * `StateDirectory=` (system manager only): systemd itself creates the
///   per-run directory under `/var/lib/private` (mode 0700 root parent) and
///   owns it to the dynamic user. This replaces `chmod -R a+rwX` on a host
///   copy: nobody but root and the sandbox identity can enter it.
/// * `PrivateNetwork=`: new network namespace with only loopback: no network.
/// * `NoNewPrivileges=`, `RestrictSUIDSGID=`, `LockPersonality=`: no privilege
///   gain.
/// * `ProtectSystem=strict`: the whole file system hierarchy read-only except
///   `ReadWritePaths=`.
/// * `ProtectHome=tmpfs`: `/home`, `/root`, `/run/user` replaced by empty
///   read-only tmpfs: no access to the owner's files or credentials.
/// * `InaccessiblePaths=-/var/lib/fixer` and `-/etc/fixer`: Fixer's state and
///   configuration are invisible (leading `-` ignores a missing path). Left
///   out for the one step that must read a workspace, which may live there.
/// * `PrivateTmp=`, `PrivateDevices=`, `ProtectKernelTunables=`,
///   `ProtectKernelModules=`, `ProtectControlGroups=`: private /tmp and /dev, no
///   kernel knobs.
/// * `BindPaths=<private copy>:/mnt` plus `ReadWritePaths=/mnt`: the only
///   writable place is the private copy. `BindReadOnlyPaths=<src>:/srv` for the
///   one step that copies the baseline.
/// * `MemoryMax=`, `MemorySwapMax=0`, `CPUQuota=`, `TasksMax=`,
///   `RuntimeMaxSec=`, `LimitCORE=0`: hard resource limits; the unit is killed
///   at `RuntimeMaxSec=`.
pub fn sandbox_properties(
    config: &ValidationConfig,
    manager: Manager,
    run: &RunDir,
    read_only_bind: Option<&Path>,
    wall_seconds: u64,
) -> Vec<String> {
    let mut properties = Vec::new();
    if manager == Manager::System {
        properties.push("DynamicUser=yes".to_string());
        properties.push(format!("User={SANDBOX_USER}"));
        // Creates the directory, owns it to the unit, makes it writable under
        // ProtectSystem=strict, and mounts it at `run.mount`.
        properties.push(format!("StateDirectory={SANDBOX_USER}/{}", run.id));
        // systemd mounts it noexec (seen in /proc/self/mountinfo as root:
        // `rw,nosuid,nodev,noexec,idmapped`); the build runs `debian/rules`
        // and the tools it builds, so execution is allowed here and only here.
        properties.push(format!("ExecPaths={}", run.mount));
    }
    properties.extend(
        [
            "PrivateNetwork=yes",
            "NoNewPrivileges=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "ProtectSystem=strict",
            "ProtectHome=tmpfs",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
        ]
        .map(String::from),
    );
    if read_only_bind.is_none() {
        properties.push("InaccessiblePaths=-/var/lib/fixer".to_string());
    }
    properties.push("InaccessiblePaths=-/etc/fixer".to_string());
    if manager == Manager::User {
        properties.push(format!("BindPaths={}:{}", run.host.display(), run.mount));
        properties.push(format!("ReadWritePaths={}", run.mount));
    }
    if let Some(source) = read_only_bind {
        properties.push(format!("BindReadOnlyPaths={}:/srv", source.display()));
    }
    properties.push(format!("MemoryMax={}", config.memory_max));
    properties.push("MemorySwapMax=0".to_string());
    properties.push(format!("CPUQuota={}", config.cpu_quota));
    properties.push(format!("TasksMax={}", config.tasks_max));
    properties.push(format!("RuntimeMaxSec={wall_seconds}"));
    properties.push("LimitCORE=0".to_string());
    properties
}

/// Full `systemd-run` argv (program excluded) for one sandboxed step.
pub fn sandbox_command(
    config: &ValidationConfig,
    manager: Manager,
    unit: &str,
    run: &RunDir,
    step: &Step,
    wall_seconds: u64,
) -> Vec<String> {
    let mut args = Vec::new();
    if manager == Manager::User {
        args.push("--user".to_string());
    }
    args.extend(["--wait", "--collect", "--pipe"].map(String::from));
    args.push(format!("--unit={unit}"));
    for property in sandbox_properties(
        config,
        manager,
        run,
        step.read_only_bind.as_deref(),
        wall_seconds,
    ) {
        args.push("-p".to_string());
        args.push(property);
    }
    let working_directory = if step.in_source {
        format!("{}/src", run.mount)
    } else {
        run.mount.clone()
    };
    args.push(format!("--working-directory={working_directory}"));
    args.push(format!("--setenv=HOME={}/home", run.mount));
    args.push(format!("--setenv=STATE_DIR_MARK={}", run.mount));
    args.push("--setenv=LANG=C.UTF-8".to_string());
    for (key, value) in &step.env {
        args.push(format!("--setenv={key}={value}"));
    }
    args.push("--".to_string());
    args.extend(step.argv.iter().cloned());
    args
}

/// Keeps a bounded sample of an arbitrarily long log while it is being read:
/// the first bytes, the last bytes, and up to [`ERROR_LINES`] lines that look
/// like compiler errors from the part in between. Memory use does not depend
/// on the size of the log. `Command::output()` buffered the whole thing, and
/// the reader lives in the daemon, outside the unit's `MemoryMax=`.
const HEAD_BYTES: usize = 8 * 1024;
const TAIL_BYTES: usize = 64 * 1024;
const ERROR_LINES: usize = 30;
const ERROR_LINE_BYTES: usize = 512;

#[derive(Debug, Default)]
pub struct BoundedLog {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    errors: Vec<String>,
    line: Vec<u8>,
    total: u64,
}

impl BoundedLog {
    pub fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len() as u64;
        if self.head.len() < HEAD_BYTES {
            let take = (HEAD_BYTES - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
        }
        self.tail.extend(chunk.iter().copied());
        while self.tail.len() > TAIL_BYTES {
            self.tail.pop_front();
        }
        for &byte in chunk {
            if byte == b'\n' {
                self.finish_line();
            } else if self.line.len() < ERROR_LINE_BYTES {
                self.line.push(byte);
            }
        }
    }

    fn finish_line(&mut self) {
        if self.errors.len() < ERROR_LINES {
            let line = String::from_utf8_lossy(&self.line).to_string();
            let lower = line.to_ascii_lowercase();
            if lower.contains("error") || lower.contains("undefined reference") {
                self.errors.push(line);
            }
        }
        self.line.clear();
    }

    pub fn render(&self) -> String {
        let tail = self.tail.iter().copied().collect::<Vec<u8>>();
        if self.total as usize <= TAIL_BYTES {
            return String::from_utf8_lossy(&tail).to_string();
        }
        let omitted = self
            .total
            .saturating_sub((self.head.len() + tail.len()) as u64);
        format!(
            "{}\n[... {omitted} bytes omitted; error lines from the log ...]\n{}\n[... tail ...]\n{}",
            String::from_utf8_lossy(&self.head),
            self.errors.join("\n"),
            String::from_utf8_lossy(&tail),
        )
    }
}

struct SystemdRunner<'a> {
    config: &'a ValidationConfig,
    manager: Manager,
}

fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<BoundedLog> {
    std::thread::spawn(move || {
        let mut log = BoundedLog::default();
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(read) = pipe.read(&mut buffer) {
            if read == 0 {
                break;
            }
            log.push(&buffer[..read]);
        }
        log
    })
}

impl StepRunner for SystemdRunner<'_> {
    fn run(&self, run: &RunDir, step: &Step, wall_seconds: u64) -> StepOutput {
        let unit = format!("fixer-validate-{}-{}", run.id, step.name);
        // FIXER_VALIDATION_TRACE=1: every step prints the uid it runs as, and
        // the daemon repeats those lines on stderr (diagnostic, used for proofs).
        let trace = std::env::var_os("FIXER_VALIDATION_TRACE").is_some();
        let traced;
        let step = if trace {
            let mut wrapped = step.clone();
            wrapped.argv = [
                "sh",
                "-c",
                "echo \"STEP-UID:$0:$(id -u)\" >&2; \
                 echo \"STEP-MOUNT:$0:$(grep -m1 \" /var/lib/private/fixer-validate\" /proc/self/mountinfo)\" >&2; shift; exec \"$@\"",
                step.name,
                &run.mount,
            ]
            .iter()
            .map(|part| part.to_string())
            .chain(step.argv.iter().cloned())
            .collect();
            traced = wrapped;
            &traced
        } else {
            step
        };
        let args = sandbox_command(self.config, self.manager, &unit, run, step, wall_seconds);
        let spawned = Command::new("systemd-run")
            .args(&args)
            .stdin(if step.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(error) => {
                return StepOutput {
                    sandbox_error: Some(format!("could not start systemd-run: {error}")),
                    ..StepOutput::default()
                };
            }
        };
        let stdout = child.stdout.take().map(drain);
        let stderr = child.stderr.take().map(drain);
        let feeder = match (child.stdin.take(), step.stdin.clone()) {
            (Some(mut pipe), Some(data)) => Some(std::thread::spawn(move || {
                let _ = pipe.write_all(&data);
            })),
            _ => None,
        };
        let status = child.wait();
        if let Some(feeder) = feeder {
            let _ = feeder.join();
        }
        let mut log = String::new();
        for reader in [stdout, stderr].into_iter().flatten() {
            if let Ok(part) = reader.join() {
                log.push_str(&part.render());
            }
        }
        if trace {
            for line in log.lines().filter(|line| line.contains("STEP-")) {
                eprintln!("{}", line.trim());
            }
        }
        match status {
            Ok(status) => interpret_systemd_run(status.code(), log),
            Err(error) => StepOutput {
                sandbox_error: Some(format!("could not wait for systemd-run: {error}")),
                log,
                ..StepOutput::default()
            },
        }
    }
}

/// `systemd-run --wait` prints `Finished with result: <result>` once the unit
/// ran; without that line the unit never started and the exit code is
/// systemd-run's own, which must not be mistaken for a build verdict.
pub fn interpret_systemd_run(code: Option<i32>, log: String) -> StepOutput {
    let result = log
        .lines()
        .find_map(|line| line.trim().strip_prefix("Finished with result: "))
        .map(|value| value.trim().to_string());
    match result.as_deref() {
        None => StepOutput {
            sandbox_error: Some(format!(
                "the sandbox unit did not start: {}",
                log.lines().last().unwrap_or("no output").trim()
            )),
            log,
            ..StepOutput::default()
        },
        Some("timeout") => StepOutput {
            exit_status: code,
            timed_out: true,
            log,
            ..StepOutput::default()
        },
        Some("oom-kill") => StepOutput {
            exit_status: code,
            oom_killed: true,
            log,
            ..StepOutput::default()
        },
        // systemd reports its own failures to set the unit up (200/CHDIR,
        // 226/NAMESPACE, 203/EXEC, ...) as `exit-code` too, with a status in
        // 200..=243. Nothing of the patch ran then: not a verdict on it.
        Some("exit-code") if matches!(code, Some(200..=243)) => StepOutput {
            sandbox_error: Some(format!(
                "systemd could not set up the sandbox for this step (status {})",
                code.unwrap_or_default()
            )),
            log,
            ..StepOutput::default()
        },
        Some(_) => StepOutput {
            exit_status: code,
            log,
            ..StepOutput::default()
        },
    }
}

/// Steps for a source tree, or the reason there is no known build.
pub struct BuildPlan {
    pub preflight: Vec<Step>,
    pub build: Step,
}

pub fn build_plan(source_root: &Path) -> std::result::Result<BuildPlan, String> {
    if source_root.join("debian/control").is_file() && source_root.join("debian/rules").is_file() {
        return Ok(BuildPlan {
            preflight: vec![Step::new("deps", &["dpkg-checkbuilddeps"])],
            build: Step {
                env: vec![(
                    "DEB_BUILD_OPTIONS".to_string(),
                    "nocheck parallel=2".to_string(),
                )],
                // Tests are skipped: the question is whether the patched source builds.
                ..Step::new("build", &["dpkg-buildpackage", "-us", "-uc", "-b"])
            },
        });
    }
    Err(
        "no known build for this source: it is not a Debian source package \
         (no debian/control and debian/rules)"
            .to_string(),
    )
}

/// `git apply` runs in the sandbox, as the unprivileged identity, and reads
/// the diff from stdin: no file the host wrote has to be trusted or shared.
fn apply_step(diff: &str) -> Step {
    let mut data = diff.as_bytes().to_vec();
    if !data.ends_with(b"\n") {
        data.push(b'\n');
    }
    Step {
        stdin: Some(data),
        ..Step::new(
            "apply",
            &["git", "apply", "--whitespace=nowarn", "-p1", "-"],
        )
    }
}

/// Copies the pristine baseline into the private copy, inside the sandbox.
/// The commands are constants; nothing from the proposal is interpolated, and
/// `tar`/`cp` run as the sandbox identity, not as the daemon.
fn baseline_step(input: &ProposalDiffInput, mount: &str) -> std::result::Result<Step, String> {
    if input.workspace_root.join(".git").exists() && command_exists("git") && command_exists("tar")
    {
        // The proposal's snapshot starts from a baseline commit: the diff is
        // relative to exactly that tree.
        return Ok(Step {
            read_only_bind: Some(input.workspace_root.clone()),
            in_source: false,
            ..Step::new(
                "baseline",
                &[
                    "sh",
                    "-c",
                    &format!(
                        "mkdir -p {mount}/src {mount}/home && \
                         git -c safe.directory=/srv -c core.fsmonitor=false -C /srv archive --format=tar -o {mount}/baseline.tar HEAD && \
                         tar -x -C {mount}/src -f {mount}/baseline.tar && rm -f {mount}/baseline.tar"
                    ),
                ],
            )
        });
    }
    if let Some(source) = &input.source_workspace_root {
        return Ok(Step {
            read_only_bind: Some(source.clone()),
            in_source: false,
            ..Step::new(
                "baseline",
                &[
                    "sh",
                    "-c",
                    &format!("mkdir -p {mount}/src {mount}/home && cp -a /srv/. {mount}/src"),
                ],
            )
        });
    }
    Err("the proposal has no baseline and no pristine source".to_string())
}

/// Runs the steps and maps the results to a report. Pure given the runner.
pub fn execute_plan(
    plan: &BuildPlan,
    diff: &str,
    run: &RunDir,
    runner: &dyn StepRunner,
    config: &ValidationConfig,
) -> ValidationReport {
    let started_at = now_rfc3339();
    let deadline = Instant::now() + Duration::from_secs(config.wall_seconds);
    let command = plan.build.argv.join(" ");
    let finish = |outcome: ValidationOutcome,
                  reason: Option<String>,
                  exit_status: Option<i32>,
                  log: &str| ValidationReport {
        outcome,
        reason,
        command: command.clone(),
        exit_status,
        excerpt: log_excerpt(log, config.log_excerpt_bytes),
        started_at: started_at.clone(),
        finished_at: now_rfc3339(),
        setup_failure: false,
    };
    let setup_failure = |error: String, log: &str| {
        let mut report = finish(ValidationOutcome::Skipped, Some(error), None, log);
        report.setup_failure = true;
        report
    };
    let remaining = || {
        deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1)
    };

    let apply = apply_step(diff);
    let out = runner.run(run, &apply, remaining());
    if let Some(error) = out.sandbox_error {
        return setup_failure(error, &out.log);
    }
    if out.exit_status != Some(0) {
        return finish(
            ValidationOutcome::DiffDoesNotApply,
            Some("the proposal's diff does not apply to the pristine source".to_string()),
            out.exit_status,
            &out.log,
        );
    }
    for step in &plan.preflight {
        let out = runner.run(run, step, remaining());
        if let Some(error) = out.sandbox_error {
            return setup_failure(error, &out.log);
        }
        if out.exit_status != Some(0) {
            let first = out
                .log
                .lines()
                .find(|line| !line.trim().is_empty() && !line.contains("Running as unit"))
                .unwrap_or("build dependencies are not satisfied")
                .trim()
                .to_string();
            return finish(
                ValidationOutcome::Skipped,
                Some(format!(
                    "{}: {first}; Fixer never installs packages",
                    step.name
                )),
                out.exit_status,
                &out.log,
            );
        }
    }
    let out = runner.run(run, &plan.build, remaining());
    if let Some(error) = out.sandbox_error {
        return setup_failure(error, &out.log);
    }
    if out.timed_out {
        return finish(
            ValidationOutcome::BuildFailed,
            Some(format!(
                "build exceeded the {} s wall limit",
                config.wall_seconds
            )),
            out.exit_status,
            &out.log,
        );
    }
    if out.oom_killed {
        return finish(
            ValidationOutcome::BuildFailed,
            Some(format!("build exceeded MemoryMax={}", config.memory_max)),
            out.exit_status,
            &out.log,
        );
    }
    if out.exit_status == Some(0) {
        finish(ValidationOutcome::Passed, None, Some(0), &out.log)
    } else {
        finish(
            ValidationOutcome::BuildFailed,
            Some("the patched source does not build".to_string()),
            out.exit_status,
            &out.log,
        )
    }
}

/// Keeps a bounded excerpt: the first lines that look like errors, then the
/// tail of the log (the compiler error is usually well before `make: *** Error`).
pub fn log_excerpt(log: &str, max_bytes: usize) -> String {
    if log.len() <= max_bytes {
        return log.to_string();
    }
    let error_lines = log
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("error") || lower.contains("undefined reference")
        })
        .take(30)
        .collect::<Vec<_>>()
        .join("\n");
    let head_budget = (max_bytes / 2).min(error_lines.len());
    let mut head_end = head_budget;
    while head_end > 0 && !error_lines.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let tail_budget = max_bytes - head_end;
    let mut tail_start = log.len().saturating_sub(tail_budget);
    while tail_start < log.len() && !log.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "[error lines]\n{}\n[... log truncated ...]\n{}",
        &error_lines[..head_end],
        &log[tail_start..]
    )
}

fn work_root(config: &FixerConfig, manager: Manager) -> PathBuf {
    match manager {
        // Not under /var/lib/fixer, which the unit must not see; only the lock
        // file lives here, the copies are systemd's `StateDirectory=`.
        Manager::System => PathBuf::from("/var/cache/fixer-validation"),
        Manager::User => config.service.state_dir.join("validation"),
    }
}

/// Where systemd puts `StateDirectory=fixer-validate/<id>` of a dynamic user.
const SYSTEM_RUNS_DIR: &str = "/var/lib/private/fixer-validate";

/// Creates the directory if needed and refuses to use one that is not a real
/// directory, not ours, or open to anyone else.
fn ensure_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fs::create_dir_all(path)?;
    let meta = fs::symlink_metadata(path)?;
    let own_uid = fs::metadata("/proc/self")?.uid();
    if !meta.file_type().is_dir() || meta.uid() != own_uid {
        return Err(anyhow!(
            "{} is not a directory owned by the daemon",
            path.display()
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

struct LockGuard(fs::File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// One validation at a time per machine and state dir, across daemon and CLI.
fn acquire_lock(config: &FixerConfig, root: &Path) -> Option<LockGuard> {
    ensure_private_dir(root).ok()?;
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join("validation.lock"))
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(config.validation.lock_wait_seconds);
    loop {
        if file.try_lock().is_ok() {
            return Some(LockGuard(file));
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn skipped(reason: impl Into<String>, command: &str) -> ValidationReport {
    let now = now_rfc3339();
    ValidationReport {
        outcome: ValidationOutcome::Skipped,
        reason: Some(reason.into()),
        command: command.to_string(),
        exit_status: None,
        excerpt: String::new(),
        started_at: now.clone(),
        finished_at: now,
        setup_failure: false,
    }
}

fn setup_failed(reason: impl Into<String>) -> ValidationReport {
    ValidationReport {
        setup_failure: true,
        ..skipped(reason, "")
    }
}

/// One run's private copy. Under the system manager root creates nothing: the
/// first sandbox step makes the directory (systemd's `StateDirectory=`, owned
/// by the dynamic user, below root's 0700 `/var/lib/private`) and root only
/// removes it afterwards (`remove_dir_all` does not follow symlinks). Under
/// the user manager the caller makes a 0700 directory with an unpredictable
/// name inside its own 0700 work root, and it already is the unit's user.
struct RunGuard {
    run: RunDir,
}

fn random_id() -> Result<String> {
    let mut raw = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    Ok(raw.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl RunGuard {
    fn new(manager: Manager, root: &Path) -> Result<Self> {
        let id = random_id()?;
        let (host, mount) = match manager {
            Manager::System => (
                Path::new(SYSTEM_RUNS_DIR).join(&id),
                format!("/var/lib/{SANDBOX_USER}/{id}"),
            ),
            Manager::User => {
                use std::os::unix::fs::DirBuilderExt;
                let host = root.join(format!("run-{id}"));
                // Fails if the name exists, mode 0700 from the start.
                fs::DirBuilder::new().mode(0o700).create(&host)?;
                (host, "/mnt".to_string())
            }
        };
        Ok(Self {
            run: RunDir { id, host, mount },
        })
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.run.host);
        // Under the system manager systemd also leaves a symlink
        // /var/lib/fixer-validate/<id> -> ../private/fixer-validate/<id>.
        if self.run.mount.starts_with("/var/lib/") {
            let _ = fs::remove_file(&self.run.mount);
        }
    }
}

/// Copies left by a daemon that died mid-run. Called with the lock held, so
/// nothing else is using them.
fn sweep_stale_runs(manager: Manager, root: &Path) {
    if manager == Manager::System {
        // Dangling per-run symlinks systemd leaves behind.
        if let Ok(entries) = fs::read_dir(format!("/var/lib/{SANDBOX_USER}")) {
            for entry in entries.flatten() {
                if entry
                    .file_type()
                    .map(|kind| kind.is_symlink())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    let dir = match manager {
        Manager::System => PathBuf::from(SYSTEM_RUNS_DIR),
        Manager::User => root.to_path_buf(),
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let ours = match manager {
            Manager::System => true,
            Manager::User => name.starts_with("run-"),
        };
        if ours && entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Source directories the daemon itself owns, which a pristine source named in
/// a (lease-user-writable) `evidence.json` must be inside.
fn trusted_source_roots(store: &Store, config: &FixerConfig, opportunity_id: i64) -> Vec<PathBuf> {
    let mut roots = vec![config.service.state_dir.join("sources")];
    if let Some(repo_root) = store
        .get_opportunity(opportunity_id)
        .ok()
        .and_then(|opportunity| opportunity.repo_root)
    {
        roots.push(repo_root);
    }
    roots
}

/// Validates the diff of one proposal bundle and records the run. Never
/// returns an error for "could not validate": that is a `skipped` report.
///
/// The verdict is stored in `validation_runs` and nowhere else. Writing
/// `validation.json` / `validation-failure.txt` into the bundle directory was
/// rejected: the packaged `user-lease` setup chowns that directory to the lease
/// user, so a root `fs::write` of those names follows a symlink the lease user
/// planted and overwrites any root-owned file. Opening relative to the
/// directory would need `O_NOFOLLOW` on every component and still leave a file
/// the lease user can replace and the daemon would later trust, so no file is
/// written there at all.
pub fn validate_proposal_bundle(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
    proposal_id: Option<i64>,
    bundle_dir: &Path,
) -> Result<Option<ValidationReport>> {
    validate_proposal_bundle_with(store, config, opportunity_id, proposal_id, bundle_dir, None)
}

pub fn validate_proposal_bundle_with(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
    proposal_id: Option<i64>,
    bundle_dir: &Path,
    runner_override: Option<&dyn StepRunner>,
) -> Result<Option<ValidationReport>> {
    let source_roots = trusted_source_roots(store, config, opportunity_id);
    let input = match proposal_diff_input(bundle_dir, &source_roots) {
        Ok(Some(input)) => input,
        Ok(None) => return Ok(None),
        Err(error) => {
            let report = skipped(format!("could not read the proposal diff: {error:#}"), "");
            record(store, opportunity_id, proposal_id, &report)?;
            return Ok(Some(report));
        }
    };
    // An injected runner (tests) never talks to the system manager.
    let manager = if runner_override.is_some() {
        Manager::User
    } else {
        current_manager()
    };
    let report = run_validation(config, manager, &input, runner_override);
    if report.setup_failure {
        // Not a quiet skip: every proposal on this machine stays unvalidated
        // until the sandbox is fixed, and the journal must say so.
        tracing::error!(
            opportunity_id,
            "automatic validation could not set up its sandbox, so the proposal was NOT validated: {}",
            report.reason.as_deref().unwrap_or("unknown")
        );
    } else if report.outcome == ValidationOutcome::Skipped {
        tracing::warn!(
            opportunity_id,
            "validation skipped: {}",
            report.reason.as_deref().unwrap_or("")
        );
    }
    record(store, opportunity_id, proposal_id, &report)?;
    Ok(Some(report))
}

/// The verdict as it travels to the server: from the daemon-owned
/// `validation_runs` row of this proposal, with the same redaction Fixer
/// applies to the rest of the shared evidence (`privacy::redact_string`), and
/// the excerpt bounded.
pub fn public_validation_details(store: &Store, proposal_id: i64) -> Option<serde_json::Value> {
    let record = store.latest_validation_for_proposal(proposal_id).ok()??;
    let redact = |text: &str| crate::privacy::redact_string(text).0;
    let excerpt = record.output.chars().take(4096).collect::<String>();
    Some(serde_json::json!({
        "status": record.status,
        "reason": record.reason.as_deref().map(redact),
        "command": redact(&record.command),
        "exit_status": record.exit_status,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "log_excerpt": redact(&excerpt),
    }))
}

pub fn validation_passed(details: &serde_json::Value) -> bool {
    details.get("status").and_then(serde_json::Value::as_str) == Some("passed")
}

fn record(
    store: &Store,
    opportunity_id: i64,
    proposal_id: Option<i64>,
    report: &ValidationReport,
) -> Result<()> {
    store.record_validation_run(
        opportunity_id,
        proposal_id,
        &report.command,
        report.outcome.status(),
        report.reason.as_deref(),
        report.exit_status,
        &report.started_at,
        &report.finished_at,
        &report.excerpt,
    )?;
    Ok(())
}

/// Everything between "we have a diff" and a report, with an injectable runner.
pub fn run_validation(
    config: &FixerConfig,
    manager: Manager,
    input: &ProposalDiffInput,
    runner_override: Option<&dyn StepRunner>,
) -> ValidationReport {
    if runner_override.is_none() && !command_exists("systemd-run") {
        return skipped("systemd-run is not available, so there is no sandbox", "");
    }
    let root = work_root(config, manager);
    let Some(_lock) = acquire_lock(config, &root) else {
        return skipped(
            "another validation is running; not waiting longer than lock_wait_seconds",
            "",
        );
    };
    sweep_stale_runs(manager, &root);
    let guard = match RunGuard::new(manager, &root) {
        Ok(guard) => guard,
        Err(error) => return setup_failed(format!("validation setup failed: {error:#}")),
    };
    let systemd = SystemdRunner {
        config: &config.validation,
        manager,
    };
    let runner: &dyn StepRunner = runner_override.unwrap_or(&systemd);
    let baseline = match baseline_step(input, &guard.run.mount) {
        Ok(step) => step,
        Err(reason) => return skipped(reason, ""),
    };
    let out = runner.run(&guard.run, &baseline, config.validation.wall_seconds.max(1));
    if let Some(error) = out.sandbox_error {
        return setup_failed(error);
    }
    if out.exit_status != Some(0) {
        return setup_failed(format!(
            "could not copy the pristine source inside the sandbox: {}",
            log_excerpt(&out.log, 400)
        ));
    }
    match build_plan(&guard.run.host.join("src")) {
        Ok(plan) => execute_plan(&plan, &input.diff, &guard.run, runner, &config.validation),
        Err(reason) => skipped(reason, ""),
    }
}

/// Called with a freshly finished proposal whose stored state is `ready`:
/// validates when enabled and returns the state to store. The row is moved to
/// [`STATE_VALIDATION_PENDING`] first, so that stopping anywhere before the
/// verdict is recorded leaves "needs validation", never `ready`.
pub fn validate_ready_proposal(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
    proposal_id: Option<i64>,
    bundle_dir: &Path,
    ready_state: &str,
) -> Result<String> {
    validate_ready_proposal_with(
        store,
        config,
        opportunity_id,
        proposal_id,
        bundle_dir,
        ready_state,
        None,
    )
}

pub fn validate_ready_proposal_with(
    store: &Store,
    config: &FixerConfig,
    opportunity_id: i64,
    proposal_id: Option<i64>,
    bundle_dir: &Path,
    ready_state: &str,
    runner_override: Option<&dyn StepRunner>,
) -> Result<String> {
    if !config.validation.enabled || ready_state != "ready" {
        return Ok(ready_state.to_string());
    }
    if let Some(id) = proposal_id {
        let row = store.get_proposal(id)?;
        store.update_proposal_state(id, STATE_VALIDATION_PENDING, row.output_path.as_deref())?;
    }
    match validate_proposal_bundle_with(
        store,
        config,
        opportunity_id,
        proposal_id,
        bundle_dir,
        runner_override,
    )? {
        Some(report) => Ok(report.outcome.proposal_state(ready_state)),
        None => Ok(ready_state.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Runner answering per step name; records the steps it was asked to run.
    struct FakeRunner {
        apply: StepOutput,
        deps: StepOutput,
        build: StepOutput,
        ran: RefCell<Vec<&'static str>>,
    }

    impl FakeRunner {
        fn ok() -> Self {
            let ok = StepOutput {
                exit_status: Some(0),
                ..StepOutput::default()
            };
            Self {
                apply: ok.clone(),
                deps: ok.clone(),
                build: ok,
                ran: RefCell::new(Vec::new()),
            }
        }
    }

    impl StepRunner for FakeRunner {
        fn run(&self, _run: &RunDir, step: &Step, _wall_seconds: u64) -> StepOutput {
            self.ran.borrow_mut().push(step.name);
            match step.name {
                "apply" => self.apply.clone(),
                "deps" => self.deps.clone(),
                _ => self.build.clone(),
            }
        }
    }

    fn plan() -> BuildPlan {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("debian")).unwrap();
        fs::write(dir.path().join("debian/control"), "Source: x\n").unwrap();
        fs::write(dir.path().join("debian/rules"), "#!/usr/bin/make -f\n").unwrap();
        build_plan(dir.path()).ok().unwrap()
    }

    fn run_dir() -> RunDir {
        RunDir {
            id: "abc123".to_string(),
            host: PathBuf::from("/var/lib/private/fixer-validate/abc123"),
            mount: "/var/lib/fixer-validate/abc123".to_string(),
        }
    }

    fn failed(code: i32, log: &str) -> StepOutput {
        StepOutput {
            exit_status: Some(code),
            log: log.to_string(),
            ..StepOutput::default()
        }
    }

    #[test]
    fn diff_that_applies_and_builds_passes_and_stays_ready() {
        let runner = FakeRunner::ok();
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::Passed);
        assert_eq!(report.outcome.status(), "passed");
        assert_eq!(report.outcome.proposal_state("ready"), "ready");
        assert_eq!(*runner.ran.borrow(), vec!["apply", "deps", "build"]);
        assert_eq!(report.command, "dpkg-buildpackage -us -uc -b");
    }

    #[test]
    fn diff_that_applies_but_does_not_build_fails_with_the_compiler_error() {
        let mut runner = FakeRunner::ok();
        runner.build = failed(
            2,
            "gcc -c sl.c\nsl.c:12:5: error: expected ';' before 'return'\nmake: *** [Makefile:9: sl] Error 1\n",
        );
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::BuildFailed);
        assert_eq!(report.exit_status, Some(2));
        assert!(report.excerpt.contains("error: expected ';'"));
        assert_eq!(report.outcome.status(), "failed");
        assert_eq!(
            report.outcome.proposal_state("ready"),
            STATE_VALIDATION_FAILED
        );
    }

    #[test]
    fn diff_that_does_not_apply_fails_and_never_builds() {
        let mut runner = FakeRunner::ok();
        runner.apply = failed(1, "error: patch failed: sl.c:10\n");
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::DiffDoesNotApply);
        assert_eq!(
            report.outcome.proposal_state("ready"),
            STATE_VALIDATION_FAILED
        );
        assert_eq!(*runner.ran.borrow(), vec!["apply"]);
    }

    #[test]
    fn unmet_build_dependencies_and_unknown_builds_are_skipped_with_a_reason() {
        let mut runner = FakeRunner::ok();
        runner.deps = failed(
            1,
            "dpkg-checkbuilddeps: error: unmet build dependencies: texinfo\n",
        );
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::Skipped);
        assert!(
            report
                .reason
                .as_deref()
                .unwrap()
                .contains("unmet build dependencies: texinfo")
        );
        assert!(
            report
                .reason
                .as_deref()
                .unwrap()
                .contains("never installs packages")
        );
        assert_eq!(report.outcome.proposal_state("ready"), "ready");
        assert_eq!(
            *runner.ran.borrow(),
            vec!["apply", "deps"],
            "no build after unmet deps"
        );

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("configure.ac"), "").unwrap();
        let reason = build_plan(dir.path()).err().unwrap();
        assert!(reason.contains("no known build"));

        // A sandbox that never started is not a verdict on the diff.
        let mut runner = FakeRunner::ok();
        runner.apply = interpret_systemd_run(Some(1), "Failed to connect to bus\n".to_string());
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::Skipped);
    }

    #[test]
    fn wall_limit_and_oom_are_build_failures_with_the_limit_named() {
        let mut runner = FakeRunner::ok();
        runner.build = interpret_systemd_run(
            Some(1),
            "Finished with result: timeout\nMain processes terminated with: code=killed, status=15/TERM\n".to_string(),
        );
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert_eq!(report.outcome, ValidationOutcome::BuildFailed);
        assert!(report.reason.unwrap().contains("900 s wall limit"));
        runner.build =
            interpret_systemd_run(Some(1), "Finished with result: oom-kill\n".to_string());
        let report = execute_plan(
            &plan(),
            "diff\n",
            &run_dir(),
            &runner,
            &ValidationConfig::default(),
        );
        assert!(report.reason.unwrap().contains("MemoryMax=4G"));
    }

    #[test]
    fn sandbox_properties_are_exactly_the_documented_set() {
        let config = ValidationConfig::default();
        let run = run_dir();
        let system = sandbox_properties(&config, Manager::System, &run, None, 900);
        assert_eq!(
            system,
            [
                "DynamicUser=yes",
                "User=fixer-validate",
                "StateDirectory=fixer-validate/abc123",
                "ExecPaths=/var/lib/fixer-validate/abc123",
                "PrivateNetwork=yes",
                "NoNewPrivileges=yes",
                "RestrictSUIDSGID=yes",
                "LockPersonality=yes",
                "ProtectSystem=strict",
                "ProtectHome=tmpfs",
                "PrivateTmp=yes",
                "PrivateDevices=yes",
                "ProtectKernelTunables=yes",
                "ProtectKernelModules=yes",
                "ProtectControlGroups=yes",
                "InaccessiblePaths=-/var/lib/fixer",
                "InaccessiblePaths=-/etc/fixer",
                "MemoryMax=4G",
                "MemorySwapMax=0",
                "CPUQuota=200%",
                "TasksMax=1024",
                "RuntimeMaxSec=900",
                "LimitCORE=0",
            ]
        );
        let user = sandbox_properties(&config, Manager::User, &run, None, 300);
        assert!(!user.contains(&"DynamicUser=yes".to_string()));
        assert!(
            !user
                .iter()
                .any(|p| p.starts_with("StateDirectory=") || p.starts_with("User="))
        );
        assert!(user.contains(&"RuntimeMaxSec=300".to_string()));
        // The system unit does not bind the host path: its StateDirectory= is
        // the writable copy; the user unit binds its own 0700 directory.
        assert!(
            !system
                .iter()
                .any(|p| p.starts_with("BindPaths=") || p.starts_with("ReadWritePaths="))
        );
        assert!(
            user.contains(
                &"BindPaths=/var/lib/private/fixer-validate/abc123:/var/lib/fixer-validate/abc123"
                    .to_string()
            )
        );
        assert_eq!(user.len(), system.len() - 2);
    }

    #[test]
    fn the_baseline_step_sees_the_source_read_only_and_nothing_is_world_writable() {
        let config = ValidationConfig::default();
        let run = run_dir();
        let with_source = sandbox_properties(
            &config,
            Manager::System,
            &run,
            Some(Path::new("/data/ws")),
            60,
        );
        assert!(with_source.contains(&"BindReadOnlyPaths=/data/ws:/srv".to_string()));
        // The workspace may live under the state dir the other steps cannot see.
        assert!(!with_source.contains(&"InaccessiblePaths=-/var/lib/fixer".to_string()));
        assert!(with_source.contains(&"InaccessiblePaths=-/etc/fixer".to_string()));
        for property in &with_source {
            assert!(!property.contains("a+rwX") && !property.starts_with("ReadWritePaths=/srv"));
        }
        let input = ProposalDiffInput {
            diff: "d".to_string(),
            workspace_root: PathBuf::from("/nonexistent-ws"),
            source_workspace_root: Some(PathBuf::from("/data/src")),
        };
        let step = baseline_step(&input, "/mnt").unwrap();
        assert_eq!(step.read_only_bind.as_deref(), Some(Path::new("/data/src")));
        // Constant script: no proposal-controlled text in the argv.
        assert_eq!(step.argv[..2], ["sh", "-c"]);
        assert!(!step.argv.join(" ").contains("data"));
        let apply = apply_step("diff --git a/x b/x");
        assert_eq!(apply.stdin.as_deref(), Some(&b"diff --git a/x b/x\n"[..]));
        assert_eq!(apply.argv.last().map(String::as_str), Some("-"));
    }

    #[test]
    fn systemd_setup_failures_are_skipped_not_a_verdict_on_the_patch() {
        let setup = interpret_systemd_run(
            Some(200),
            "Running as unit: u.service\nFinished with result: exit-code\n".to_string(),
        );
        assert!(setup.sandbox_error.is_some());
        let real = interpret_systemd_run(
            Some(2),
            "make: *** Error 2\nFinished with result: exit-code\n".to_string(),
        );
        assert!(real.sandbox_error.is_none());
        assert_eq!(real.exit_status, Some(2));
    }

    #[test]
    fn bounded_log_keeps_memory_flat_and_the_lines_that_matter() {
        let mut log = BoundedLog::default();
        log.push(b"first line\n");
        let chunk = vec![b'x'; 1024 * 1024 - 1];
        for i in 0..40 {
            if i == 20 {
                log.push(b"sl.c:12:5: error: expected ';'\n");
            }
            log.push(&chunk);
            log.push(b"\n");
        }
        log.push(b"Finished with result: exit-code\n");
        let rendered = log.render();
        // 40 MiB went through; what is held is bounded, whatever the size.
        assert!(log.head.len() + log.tail.len() <= HEAD_BYTES + TAIL_BYTES);
        assert!(rendered.len() < 100 * 1024, "{}", rendered.len());
        assert!(rendered.starts_with("first line"));
        assert!(rendered.contains("error: expected ';'"));
        assert!(
            rendered
                .trim_end()
                .ends_with("Finished with result: exit-code")
        );
        let parsed = interpret_systemd_run(Some(1), rendered);
        assert!(parsed.sandbox_error.is_none());
    }

    #[test]
    fn sandbox_command_uses_the_right_manager_and_runs_the_step_in_the_copy() {
        let config = ValidationConfig::default();
        let step = Step {
            env: vec![("DEB_BUILD_OPTIONS".into(), "nocheck".into())],
            ..Step::new("build", &["dpkg-buildpackage", "-b"])
        };
        let run = RunDir {
            id: "w".into(),
            host: PathBuf::from("/w"),
            mount: "/mnt".to_string(),
        };
        let system = sandbox_command(&config, Manager::System, "u", &run, &step, 900);
        assert_eq!(&system[..4], ["--wait", "--collect", "--pipe", "--unit=u"]);
        assert!(!system.contains(&"--user".to_string()));
        assert!(system.windows(2).any(|w| w == ["-p", "PrivateNetwork=yes"]));
        assert!(system.contains(&"--working-directory=/mnt/src".to_string()));
        assert!(system.contains(&"--setenv=DEB_BUILD_OPTIONS=nocheck".to_string()));
        assert_eq!(
            &system[system.len() - 3..],
            ["--", "dpkg-buildpackage", "-b"]
        );
        let user = sandbox_command(&config, Manager::User, "u", &run, &step, 900);
        assert_eq!(user[0], "--user");
    }

    #[test]
    fn log_excerpt_is_bounded_and_keeps_the_error_before_the_tail() {
        let mut log = String::from("gcc -c sl.c\nsl.c:12:5: error: expected ';'\n");
        for i in 0..5000 {
            log.push_str(&format!("make[1]: building target {i}\n"));
        }
        let excerpt = log_excerpt(&log, 2048);
        assert!(excerpt.len() <= 2048 + 100, "{}", excerpt.len());
        assert!(excerpt.contains("error: expected ';'"));
        assert!(excerpt.contains("building target 4999"));
    }

    #[test]
    fn disabled_validation_does_not_touch_the_proposal() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("f.sqlite")).unwrap();
        let mut config = FixerConfig::default();
        config.validation.enabled = false;
        let state = validate_ready_proposal(
            &store,
            &config,
            1,
            None,
            &dir.path().join("no-such-bundle"),
            "ready",
        )
        .unwrap();
        assert_eq!(state, "ready");
        // Not "ready" at all (diagnosis): nothing to validate either.
        config.validation.enabled = true;
        assert_eq!(
            validate_ready_proposal(&store, &config, 1, None, dir.path(), "diagnosis").unwrap(),
            "diagnosis"
        );
    }

    use crate::models::FindingInput;
    use serde_json::json;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    /// A proposal bundle the way the lease user leaves it: `workspace/` is a git
    /// repository with one committed file and one uncommitted edit.
    struct Fixture {
        dir: tempfile::TempDir,
        config: FixerConfig,
        store: Store,
        bundle: PathBuf,
        opportunity_id: i64,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let mut config = FixerConfig::default();
        config.service.state_dir = root.join("state");
        fs::create_dir_all(&config.service.state_dir).unwrap();
        let store = Store::open(&root.join("state/fixer.sqlite3")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example".to_string(),
                severity: "medium".to_string(),
                fingerprint: "validation-fixture".to_string(),
                summary: "s".to_string(),
                details: json!({}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity_id = store.get_opportunity_by_finding(finding_id).unwrap().id;
        let bundle = root.join("state/proposals/1-test");
        let ws = bundle.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.c"), "int x;\n").unwrap();
        git(&ws, &["init", "-q"]);
        git(&ws, &["add", "-A"]);
        git(&ws, &["commit", "-qm", "base"]);
        fs::write(ws.join("a.c"), "int y;\n").unwrap();
        fs::write(
            bundle.join("evidence.json"),
            serde_json::to_vec(&json!({"workspace": {"repo_root": ws}})).unwrap(),
        )
        .unwrap();
        Fixture {
            dir,
            config,
            store,
            bundle,
            opportunity_id,
        }
    }

    /// Plays the sandbox: the baseline step materialises a Debian-shaped source
    /// in the run directory, the other steps answer as told.
    struct Scripted {
        build: StepOutput,
        crash_in_baseline: bool,
        ran: RefCell<Vec<String>>,
        run_dir_mode: RefCell<Option<u32>>,
        run_id: RefCell<Option<String>>,
        stdin_seen: RefCell<Option<Vec<u8>>>,
    }

    impl Scripted {
        fn new(build: StepOutput) -> Self {
            Self {
                build,
                crash_in_baseline: false,
                ran: RefCell::new(Vec::new()),
                run_dir_mode: RefCell::new(None),
                run_id: RefCell::new(None),
                stdin_seen: RefCell::new(None),
            }
        }
        fn passing() -> Self {
            Self::new(StepOutput {
                exit_status: Some(0),
                ..StepOutput::default()
            })
        }
    }

    impl StepRunner for Scripted {
        fn run(&self, run: &RunDir, step: &Step, _wall_seconds: u64) -> StepOutput {
            self.ran.borrow_mut().push(step.name.to_string());
            let ok = StepOutput {
                exit_status: Some(0),
                ..StepOutput::default()
            };
            match step.name {
                "baseline" => {
                    if self.crash_in_baseline {
                        panic!("the daemon was killed mid-validation");
                    }
                    *self.run_dir_mode.borrow_mut() =
                        Some(fs::metadata(&run.host).unwrap().permissions().mode() & 0o777);
                    *self.run_id.borrow_mut() = Some(run.id.clone());
                    fs::create_dir_all(run.host.join("src/debian")).unwrap();
                    fs::write(run.host.join("src/debian/control"), "Source: x\n").unwrap();
                    fs::write(run.host.join("src/debian/rules"), "#!/usr/bin/make -f\n").unwrap();
                    ok
                }
                "apply" => {
                    *self.stdin_seen.borrow_mut() = step.stdin.clone();
                    ok
                }
                "deps" => ok,
                _ => self.build.clone(),
            }
        }
    }

    fn build_failure() -> StepOutput {
        failed(
            2,
            "a.c:1:5: error: expected ';'\nFinished with result: exit-code\n",
        )
    }

    #[test]
    fn symlinks_planted_in_the_bundle_are_never_followed_by_the_root_daemon() {
        let fx = fixture();
        let victim_json = fx.dir.path().join("root-owned-1");
        let victim_txt = fx.dir.path().join("root-owned-2");
        fs::write(&victim_json, "precious 1").unwrap();
        fs::write(&victim_txt, "precious 2").unwrap();
        symlink(&victim_json, fx.bundle.join("validation.json")).unwrap();
        symlink(&victim_txt, fx.bundle.join("validation-failure.txt")).unwrap();
        let names = |dir: &Path| {
            let mut names = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let before = names(&fx.bundle);

        let runner = Scripted::new(build_failure());
        let report = validate_proposal_bundle_with(
            &fx.store,
            &fx.config,
            fx.opportunity_id,
            None,
            &fx.bundle,
            Some(&runner),
        )
        .unwrap()
        .unwrap();

        assert_eq!(
            report.outcome,
            ValidationOutcome::BuildFailed,
            "{:?}",
            report.reason
        );
        assert_eq!(fs::read_to_string(&victim_json).unwrap(), "precious 1");
        assert_eq!(fs::read_to_string(&victim_txt).unwrap(), "precious 2");
        assert!(
            fs::symlink_metadata(fx.bundle.join("validation.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            names(&fx.bundle),
            before,
            "nothing is written into the bundle"
        );
        // The verdict is in the daemon's database.
        assert_eq!(
            fx.store.list_validations(fx.opportunity_id).unwrap()[0].status,
            "failed"
        );
    }

    #[test]
    fn a_passed_verdict_is_never_read_from_the_bundle_and_is_redacted_when_published() {
        let fx = fixture();
        let proposal = fx
            .store
            .create_proposal(fx.opportunity_id, "codex", "ready", &fx.bundle, None)
            .unwrap();
        // The lease user writes a convincing file; the daemon never looks at it.
        fs::write(fx.bundle.join("validation.json"), r#"{"status":"passed"}"#).unwrap();
        assert!(public_validation_details(&fx.store, proposal.id).is_none());

        fx.store
            .record_validation_run(
                fx.opportunity_id,
                Some(proposal.id),
                "dpkg-buildpackage -us -uc -b",
                "failed",
                Some("the patched source does not build"),
                Some(2),
                "2026-12-01T00:00:00Z",
                "2026-12-01T00:01:00Z",
                "cc: error: bad\nconnect http://h/x?token=hunter2\nPASSWORD=hunter3\n",
            )
            .unwrap();
        let details = public_validation_details(&fx.store, proposal.id).unwrap();
        let excerpt = details["log_excerpt"].as_str().unwrap();
        assert!(excerpt.contains("cc: error: bad"));
        assert!(
            !excerpt.contains("hunter2") && !excerpt.contains("hunter3"),
            "{excerpt}"
        );
        assert!(excerpt.contains("[redacted]"));
        assert!(!validation_passed(&details));
    }

    #[test]
    fn evidence_paths_outside_what_the_daemon_owns_are_refused_before_root_touches_them() {
        let fx = fixture();
        // 1. evidence.json points the workspace at another repository.
        let outside = fx.dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "not yours\n").unwrap();
        git(&outside, &["init", "-q"]);
        git(&outside, &["add", "-A"]);
        git(&outside, &["commit", "-qm", "base"]);
        fs::write(outside.join("secret.txt"), "changed\n").unwrap();
        fs::write(
            fx.bundle.join("evidence.json"),
            serde_json::to_vec(&json!({"workspace": {"repo_root": outside}})).unwrap(),
        )
        .unwrap();
        let runner = Scripted::passing();
        let report = validate_proposal_bundle_with(
            &fx.store,
            &fx.config,
            fx.opportunity_id,
            None,
            &fx.bundle,
            Some(&runner),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.outcome, ValidationOutcome::Skipped);
        assert!(
            report.reason.unwrap().contains("outside"),
            "refused with a reason"
        );
        assert!(
            runner.ran.borrow().is_empty(),
            "no step ran for an untrusted path"
        );

        // 2. bundle/workspace swapped for a symlink to that repository.
        let ws = fx.bundle.join("workspace");
        fs::rename(&ws, fx.dir.path().join("moved")).unwrap();
        symlink(&outside, &ws).unwrap();
        fs::write(
            fx.bundle.join("evidence.json"),
            serde_json::to_vec(&json!({"workspace": {"repo_root": ws}})).unwrap(),
        )
        .unwrap();
        let report = validate_proposal_bundle_with(
            &fx.store,
            &fx.config,
            fx.opportunity_id,
            None,
            &fx.bundle,
            Some(&runner),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.outcome, ValidationOutcome::Skipped);
        assert!(runner.ran.borrow().is_empty());
    }

    #[test]
    fn trusted_evidence_path_rejects_dotdot_symlink_components_and_foreign_roots() {
        use crate::proposal::trusted_evidence_path;
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let owned = root.join("sources");
        fs::create_dir_all(owned.join("pkg")).unwrap();
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        symlink(root.join("elsewhere"), owned.join("link")).unwrap();
        symlink(owned.join("pkg"), owned.join("inner-link")).unwrap();
        let allowed = [owned.clone()];
        assert!(trusted_evidence_path(&owned.join("pkg"), &allowed).is_ok());
        assert!(trusted_evidence_path(&owned.join("pkg/../../elsewhere"), &allowed).is_err());
        assert!(trusted_evidence_path(&owned.join("link"), &allowed).is_err());
        // Even a link that stays inside the root is refused: its spelling is not canonical.
        assert!(trusted_evidence_path(&owned.join("inner-link"), &allowed).is_err());
        assert!(trusted_evidence_path(&root.join("elsewhere"), &allowed).is_err());
        assert!(trusted_evidence_path(Path::new("relative/path"), &allowed).is_err());
        // The pristine source named in evidence.json is dropped unless it is under a trusted root.
        let fx = fixture();
        let evidence = |source: &Path| {
            fs::write(
                fx.bundle.join("evidence.json"),
                serde_json::to_vec(&json!({
                    "workspace": {"repo_root": fx.bundle.join("workspace")},
                    "source_workspace": {"repo_root": source},
                }))
                .unwrap(),
            )
            .unwrap();
        };
        let trusted = fx.config.service.state_dir.join("sources/pkg");
        fs::create_dir_all(&trusted).unwrap();
        let roots = vec![fx.config.service.state_dir.join("sources")];
        evidence(&trusted);
        let kept = crate::proposal::proposal_diff_input(&fx.bundle, &roots)
            .unwrap()
            .unwrap();
        assert_eq!(
            kept.source_workspace_root.as_deref(),
            Some(trusted.as_path())
        );
        evidence(Path::new("/etc"));
        let dropped = crate::proposal::proposal_diff_input(&fx.bundle, &roots)
            .unwrap()
            .unwrap();
        assert!(dropped.source_workspace_root.is_none());
    }

    #[test]
    fn the_private_copy_is_mode_0700_with_an_unpredictable_name_the_diff_goes_by_stdin_and_it_is_removed()
     {
        let fx = fixture();
        let mut ids = Vec::new();
        for _ in 0..2 {
            let runner = Scripted::passing();
            let report = validate_proposal_bundle_with(
                &fx.store,
                &fx.config,
                fx.opportunity_id,
                None,
                &fx.bundle,
                Some(&runner),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                report.outcome,
                ValidationOutcome::Passed,
                "{:?}",
                report.reason
            );
            assert_eq!(*runner.run_dir_mode.borrow(), Some(0o700));
            let id = runner.run_id.borrow().clone().unwrap();
            assert_eq!(id.len(), 32);
            ids.push(id);
            let seen = String::from_utf8(runner.stdin_seen.borrow().clone().unwrap()).unwrap();
            assert!(
                seen.contains("-int x;") && seen.contains("+int y;"),
                "{seen}"
            );
            assert_eq!(
                *runner.ran.borrow(),
                vec!["baseline", "apply", "deps", "build"]
            );
        }
        assert_ne!(ids[0], ids[1]);
        let root = fx.config.service.state_dir.join("validation");
        assert_eq!(fs::metadata(&root).unwrap().permissions().mode() & 0o077, 0);
        let leftovers = fs::read_dir(&root)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().is_dir())
            .count();
        assert_eq!(leftovers, 0, "private copy removed");
    }

    #[test]
    fn a_validation_interrupted_by_a_restart_leaves_needs_validation_not_ready() {
        let fx = fixture();
        let proposal = fx
            .store
            .create_proposal(fx.opportunity_id, "codex", "ready", &fx.bundle, None)
            .unwrap();
        let mut crash = Scripted::passing();
        crash.crash_in_baseline = true;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_ready_proposal_with(
                &fx.store,
                &fx.config,
                fx.opportunity_id,
                Some(proposal.id),
                &fx.bundle,
                "ready",
                Some(&crash),
            )
        }));
        assert!(result.is_err(), "the run was cut short");
        let row = fx.store.get_proposal(proposal.id).unwrap();
        assert_eq!(row.state, STATE_VALIDATION_PENDING);
        assert!(
            fx.store
                .latest_ready_codex_proposal_for_opportunity(fx.opportunity_id)
                .unwrap()
                .is_none(),
            "a half-validated proposal is not reusable or publishable"
        );

        // After the restart reconciliation validates it again: failure ...
        let broken = Scripted::new(build_failure());
        let n = crate::proposal::reconcile_running_codex_proposals_with(
            &fx.store,
            &fx.config,
            fx.opportunity_id,
            Some(&broken),
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            fx.store.get_proposal(proposal.id).unwrap().state,
            STATE_VALIDATION_FAILED
        );
        // ... or, for a fresh interrupted row, success.
        let again = fx
            .store
            .create_proposal(
                fx.opportunity_id,
                "codex",
                STATE_VALIDATION_PENDING,
                &fx.bundle,
                None,
            )
            .unwrap();
        let good = Scripted::passing();
        crate::proposal::reconcile_running_codex_proposals_with(
            &fx.store,
            &fx.config,
            fx.opportunity_id,
            Some(&good),
        )
        .unwrap();
        assert_eq!(fx.store.get_proposal(again.id).unwrap().state, "ready");
    }

    #[test]
    fn feedback_about_a_failed_diff_stops_once_a_later_diff_passes() {
        let fx = fixture();
        let run = |status: &str| {
            fx.store
                .record_validation_run(
                    fx.opportunity_id,
                    None,
                    "dpkg-buildpackage",
                    status,
                    None,
                    None,
                    "t",
                    "t",
                    "x",
                )
                .unwrap();
        };
        run("failed");
        assert!(
            fx.store
                .latest_failed_validation(fx.opportunity_id)
                .unwrap()
                .is_some()
        );
        run("skipped");
        assert!(
            fx.store
                .latest_failed_validation(fx.opportunity_id)
                .unwrap()
                .is_some()
        );
        run("passed");
        assert!(
            fx.store
                .latest_failed_validation(fx.opportunity_id)
                .unwrap()
                .is_none()
        );
        run("failed");
        assert!(
            fx.store
                .latest_failed_validation(fx.opportunity_id)
                .unwrap()
                .is_some()
        );
    }
}
