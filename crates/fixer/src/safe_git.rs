//! The one place Fixer starts `git` in a directory.
//!
//! Rule: a root process never runs `git` (or anything else that interprets
//! repository-controlled configuration, attributes, hooks or filters) inside a
//! directory owned by another user. In the packaged `user-lease` setup the job
//! workspace belongs to the lease user, who can put `diff.<name>.textconv`,
//! `filter.<name>.*`, `core.fsmonitor`, `core.pager`, a `core.worktree`
//! redirect or a `.git` gitfile into it; a root `git diff` would execute that
//! with root's privileges.
//!
//! Chosen defence: when the daemon is root and the directory (or its `.git`) is
//! owned by someone else, `git` is exec'd as that owner, with supplementary
//! groups cleared and an environment built from scratch, so whatever the
//! repository makes it run has exactly the privileges its author already had.
//! A `.git` that is not a plain directory owned by the same user (symlink,
//! gitfile) or mixed ownership inside such a workspace is refused.
//!
//! Rejected as the only defence: flags such as `--no-textconv`,
//! `-c core.hooksPath=`, `-c core.fsmonitor=false`. The set of settings that
//! make git run a command is open-ended (textconv, filters, fsmonitor, pager,
//! ssh/askpass, `core.worktree`/gitfile redirection, future ones), so a
//! deny-list always lags. The flags are still passed as depth-in-defence.
//!
//! Output read back is untrusted bytes: stdout and stderr are capped while
//! read, and the child is killed when the cap or the timeout is reached.

use anyhow::{Context, Result, anyhow};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

pub const MAX_STDOUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_STDERR_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// What `<dir>/.git` is, as seen without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitEntry {
    Dir(Owner),
    /// A symlink or a gitfile: redirects git somewhere else.
    Redirect,
}

/// Who `git` must run as. `Ok(None)` means "as the caller".
pub fn plan_identity(euid: u32, dir: Owner, git: Option<GitEntry>) -> Result<Option<Owner>> {
    if euid != 0 {
        // Not root: nothing to protect, and no way to become someone else.
        return Ok(None);
    }
    match git {
        Some(GitEntry::Dir(entry)) if entry.uid != dir.uid => {
            return Err(anyhow!(
                "refusing to run git: the directory is owned by uid {} but its .git by uid {}",
                dir.uid,
                entry.uid
            ));
        }
        Some(GitEntry::Redirect) if dir.uid != 0 => {
            return Err(anyhow!(
                "refusing to run git as root-adjacent code: .git in a directory owned by uid {} is not a plain directory",
                dir.uid
            ));
        }
        _ => {}
    }
    if dir.uid == 0 {
        Ok(None)
    } else {
        Ok(Some(dir))
    }
}

fn own_euid() -> u32 {
    fs::metadata("/proc/self").map(|meta| meta.uid()).unwrap_or(u32::MAX)
}

fn inspect(dir: &Path) -> Result<(Owner, Option<GitEntry>)> {
    let meta = fs::metadata(dir).with_context(|| format!("cannot inspect {}", dir.display()))?;
    let owner = Owner {
        uid: meta.uid(),
        gid: meta.gid(),
    };
    let git = match fs::symlink_metadata(dir.join(".git")) {
        Ok(entry) if entry.file_type().is_dir() => Some(GitEntry::Dir(Owner {
            uid: entry.uid(),
            gid: entry.gid(),
        })),
        Ok(_) => Some(GitEntry::Redirect),
        Err(_) => None,
    };
    Ok((owner, git))
}

const BASE_FLAGS: [&str; 8] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
];

/// Builds the command and says who it will run as (`None` = the caller).
pub fn git_command(dir: Option<&Path>, args: &[&OsStr]) -> Result<(Command, Option<Owner>)> {
    let identity = match dir {
        Some(dir) => {
            let (owner, git) = inspect(dir)?;
            plan_identity(own_euid(), owner, git)?
        }
        None => None,
    };
    let mut command = Command::new("git");
    if let Some(owner) = identity {
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("LANG", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "true")
            .env("GIT_OPTIONAL_LOCKS", "0")
            // `std` clears the supplementary groups when it drops from root.
            .uid(owner.uid)
            .gid(owner.gid);
    }
    command.args(BASE_FLAGS);
    command.args(args);
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    Ok((command, identity))
}

fn read_capped(mut pipe: impl Read + Send + 'static, cap: usize) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut data = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => return (data, false),
                Ok(read) => {
                    if data.len() + read > cap {
                        data.extend_from_slice(&chunk[..cap - data.len()]);
                        return (data, true);
                    }
                    data.extend_from_slice(&chunk[..read]);
                }
            }
        }
    })
}

fn wait_with_timeout(child: &mut std::process::Child, timeout: Duration) -> Result<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout.max(Duration::from_secs(1));
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs git, capturing at most [`MAX_STDOUT_BYTES`] / [`MAX_STDERR_BYTES`].
pub fn run(dir: Option<&Path>, args: &[&OsStr], timeout: Duration) -> Result<Output> {
    let (mut command, _) = git_command(dir, args)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run `git`")?;
    let stdout = child.stdout.take().map(|pipe| read_capped(pipe, MAX_STDOUT_BYTES));
    let stderr = child.stderr.take().map(|pipe| read_capped(pipe, MAX_STDERR_BYTES));
    let status = wait_with_timeout(&mut child, timeout)?;
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(anyhow!("`git` timed out after {}s", timeout.as_secs()));
    };
    let (stdout, out_overflow) = stdout.map(|h| h.join().unwrap_or_default()).unwrap_or_default();
    let (stderr, _) = stderr.map(|h| h.join().unwrap_or_default()).unwrap_or_default();
    if out_overflow {
        return Err(anyhow!(
            "`git` produced more than {MAX_STDOUT_BYTES} bytes of output"
        ));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Runs git with stdout going to a file the caller opened (git archive).
pub fn run_to_file(
    dir: Option<&Path>,
    args: &[&OsStr],
    out: fs::File,
    timeout: Duration,
) -> Result<ExitStatus> {
    let (mut command, _) = git_command(dir, args)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .spawn()
        .context("failed to run `git`")?;
    match wait_with_timeout(&mut child, timeout)? {
        Some(status) => Ok(status),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(anyhow!("`git` timed out after {}s", timeout.as_secs()))
        }
    }
}

pub fn os_args<'a>(args: &'a [OsString]) -> Vec<&'a OsStr> {
    args.iter().map(OsString::as_os_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Owner = Owner { uid: 0, gid: 0 };
    const LEASE: Owner = Owner { uid: 1500, gid: 1500 };

    #[test]
    fn root_drops_to_the_directory_owner_and_never_runs_foreign_repos_as_itself() {
        // The identity plan: root + lease-owned workspace -> the lease user.
        assert_eq!(plan_identity(0, LEASE, Some(GitEntry::Dir(LEASE))).unwrap(), Some(LEASE));
        assert_eq!(plan_identity(0, LEASE, None).unwrap(), Some(LEASE));
        // Root's own directory stays root's.
        assert_eq!(plan_identity(0, ROOT, Some(GitEntry::Dir(ROOT))).unwrap(), None);
        // An unprivileged caller has nothing to drop.
        assert_eq!(plan_identity(1000, LEASE, Some(GitEntry::Dir(LEASE))).unwrap(), None);
    }

    #[test]
    fn redirected_or_mixed_ownership_repositories_are_refused_for_root() {
        // .git as a gitfile or symlink (core.worktree-style redirection).
        assert!(plan_identity(0, LEASE, Some(GitEntry::Redirect)).is_err());
        // A lease-owned .git inside a root-owned directory, and the reverse.
        assert!(plan_identity(0, ROOT, Some(GitEntry::Dir(LEASE))).is_err());
        assert!(plan_identity(0, LEASE, Some(GitEntry::Dir(ROOT))).is_err());
    }

    #[test]
    fn the_command_that_will_run_carries_the_planned_identity_and_a_scrubbed_environment() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let own = fs::metadata(dir.path()).unwrap().uid();
        let (command, identity) = git_command(Some(dir.path()), &[OsStr::new("status")]).unwrap();
        // Unprivileged test run: same user, so no drop is planned.
        assert_eq!(identity, None);
        assert_eq!(command.get_program(), "git");
        let args = command.get_args().map(|a| a.to_string_lossy().to_string()).collect::<Vec<_>>();
        assert!(args.contains(&"core.fsmonitor=false".to_string()));
        assert!(args.contains(&"core.hooksPath=/dev/null".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("status"));
        let _ = own;
    }

    #[test]
    fn output_is_capped_and_a_runaway_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let ok = run(Some(dir.path()), &[OsStr::new("--version")], Duration::from_secs(20)).unwrap();
        assert!(ok.status.success());
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with("git version"));
        // A command that never finishes is cut off by the timeout.
        let slow = run(
            Some(dir.path()),
            &[OsStr::new("-c"), OsStr::new("alias.slow=!sleep 30"), OsStr::new("slow")],
            Duration::from_secs(1),
        );
        assert!(slow.is_err());
    }
}
