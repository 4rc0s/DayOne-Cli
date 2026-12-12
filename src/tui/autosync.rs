//! Push the TUI's own changes soon after they are made.
//!
//! A save or delete in the TUI only queues outbox work; without this, it waits
//! for the next scheduled or manual `dayone sync`. After a change, the event
//! loop calls [`AutoSync::request`]; once no further change has arrived for
//! [`DEBOUNCE`], [`AutoSync::poll`] runs `dayone sync` as a child process.
//!
//! A child process keeps the TUI out of the sync code path: it runs exactly
//! what the scheduler runs, a slow network can't stall the editor, and the
//! TUI's `DbWatcher` picks up whatever the sync writes. The sync engine's
//! database lock already keeps it from overlapping a scheduled run.

use std::ffi::OsString;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

/// Quiet period after the last change before a sync starts, so a burst of
/// saves produces one sync.
const DEBOUNCE: Duration = Duration::from_secs(3);
/// Wait before retrying when another sync held the lock. That sync may have
/// read the outbox before the change was queued.
const LOCKED_RETRY: Duration = Duration::from_secs(20);
/// Retries after a locked run, per change, before leaving the change to the
/// next scheduled or manual sync.
const MAX_LOCKED_RETRIES: u32 = 3;
/// Longest error text shown in the footer.
const MAX_ERROR_CHARS: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Synced,
    /// Another sync held the lock, so this run did nothing.
    Locked,
    Failed(String),
}

pub struct AutoSync {
    /// Program and arguments; `None` when sync-on-save is turned off.
    command: Option<Vec<OsString>>,
    debounce: Duration,
    locked_retry: Duration,
    due: Option<Instant>,
    running: Option<Receiver<Outcome>>,
    locked_retries: u32,
}

impl AutoSync {
    /// Sync the given profile against `base_url` with this same binary, the
    /// way the scheduled sync runs it.
    pub fn for_profile(enabled: bool, profile_name: &str, base_url: &str) -> Self {
        let command = enabled
            .then(|| {
                let exe = std::env::current_exe().ok()?;
                Some(vec![
                    exe.into_os_string(),
                    "--profile".into(),
                    profile_name.into(),
                    "--api-host".into(),
                    base_url.into(),
                    "sync".into(),
                ])
            })
            .flatten();
        Self::with_command(command, DEBOUNCE, LOCKED_RETRY)
    }

    fn with_command(
        command: Option<Vec<OsString>>,
        debounce: Duration,
        locked_retry: Duration,
    ) -> Self {
        Self {
            command,
            debounce,
            locked_retry,
            due: None,
            running: None,
            locked_retries: 0,
        }
    }

    /// Note a local change: sync once changes have stopped for the debounce.
    pub fn request(&mut self, now: Instant) {
        if self.command.is_some() {
            self.due = Some(now + self.debounce);
            self.locked_retries = 0;
        }
    }

    /// Start a due sync, or collect a finished one. Returns a footer message
    /// when something user-visible happened.
    pub fn poll(&mut self, now: Instant) -> Option<String> {
        if let Some(rx) = &self.running {
            match rx.try_recv() {
                Ok(outcome) => {
                    self.running = None;
                    return self.finished(outcome, now);
                }
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    self.running = None;
                    return Some("sync failed: sync thread ended".to_string());
                }
            }
        }
        // A change made while a sync ran keeps `due` set, so it starts the
        // next run once that one has finished.
        let due = self.due?;
        if now < due {
            return None;
        }
        self.due = None;
        let command = self.command.clone()?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(run(&command));
        });
        self.running = Some(rx);
        Some("syncing…".to_string())
    }

    fn finished(&mut self, outcome: Outcome, now: Instant) -> Option<String> {
        match outcome {
            Outcome::Synced => {
                self.locked_retries = 0;
                // A change during the run has its own sync coming; say so
                // rather than claiming it went up.
                Some(
                    if self.due.is_some() {
                        "synced (more changes queued)"
                    } else {
                        "synced"
                    }
                    .to_string(),
                )
            }
            Outcome::Locked => {
                if self.due.is_none() && self.locked_retries < MAX_LOCKED_RETRIES {
                    self.locked_retries += 1;
                    self.due = Some(now + self.locked_retry);
                }
                None
            }
            Outcome::Failed(message) => Some(format!("sync failed: {message}")),
        }
    }

    /// On quit, start a sync that is still due without waiting for it, so a
    /// change made just before quitting still goes up promptly. Returns
    /// whether one was started.
    pub fn flush_on_quit(&mut self) -> bool {
        if self.due.take().is_none() {
            return false;
        }
        let Some(command) = &self.command else {
            return false;
        };
        let Some((program, args)) = command.split_first() else {
            return false;
        };
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach(&mut command);
        command.spawn().is_ok()
    }
}

/// Keep the quit-time sync alive when the TUI's terminal closes. Closing a
/// terminal (or a tmux pane) hangs up its foreground process group, which
/// would otherwise include the child and kill it before it syncs.
#[cfg(unix)]
fn detach(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(windows)]
fn detach(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    // Without a console of its own, closing the TUI's console doesn't end it.
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    command.creation_flags(DETACHED_PROCESS);
}

#[cfg(not(any(unix, windows)))]
fn detach(_command: &mut Command) {}

/// Run the sync and classify its result. Its stdout carries the JSON summary;
/// a failure also exits non-zero with the error on stderr.
fn run(command: &[OsString]) -> Outcome {
    let Some((program, args)) = command.split_first() else {
        return Outcome::Failed("no sync command".to_string());
    };
    let output = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(e) => return Outcome::Failed(truncate(&e.to_string())),
    };
    let summary: Option<serde_json::Value> = serde_json::from_slice(&output.stdout).ok();
    if output.status.success() {
        let locked = summary
            .as_ref()
            .and_then(|v| v.get("locked"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return if locked {
            Outcome::Locked
        } else {
            Outcome::Synced
        };
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(str::trim)
        .map(str::to_owned)
        .or_else(|| {
            summary
                .as_ref()
                .and_then(|v| v.get("fatal_error"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("exit status {}", output.status));
    Outcome::Failed(truncate(&message))
}

fn truncate(message: &str) -> String {
    if message.chars().count() <= MAX_ERROR_CHARS {
        return message.to_string();
    }
    let mut cut: String = message.chars().take(MAX_ERROR_CHARS - 1).collect();
    cut.push('…');
    cut
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn shell(script: &str) -> Option<Vec<OsString>> {
        Some(vec!["sh".into(), "-c".into(), script.into()])
    }

    fn sync_with(script: &str) -> AutoSync {
        AutoSync::with_command(
            shell(script),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
    }

    /// Poll until the running sync reports, or panic after a few seconds.
    fn wait_for_result(sync: &mut AutoSync) -> Option<String> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            // Nothing running means the last result has already been read.
            sync.running.as_ref()?;
            if let Some(message) = sync.poll(Instant::now()) {
                return Some(message);
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("sync did not finish");
    }

    #[test]
    fn waits_for_the_quiet_period_then_syncs() {
        let mut sync = sync_with(r#"echo '{"ok":true,"locked":false}'"#);
        let t0 = Instant::now();
        sync.request(t0);
        assert_eq!(sync.poll(t0), None, "nothing runs before the debounce");
        assert_eq!(
            sync.poll(t0 + Duration::from_millis(60)).as_deref(),
            Some("syncing…")
        );
        assert_eq!(wait_for_result(&mut sync).as_deref(), Some("synced"));
        assert!(sync.due.is_none());
    }

    #[test]
    fn later_change_pushes_the_sync_back() {
        let mut sync = sync_with("true");
        let t0 = Instant::now();
        sync.request(t0);
        sync.request(t0 + Duration::from_millis(40));
        assert_eq!(sync.poll(t0 + Duration::from_millis(60)), None);
        assert!(sync.poll(t0 + Duration::from_millis(100)).is_some());
    }

    #[test]
    fn change_during_a_run_starts_another_after_it() {
        let mut sync = sync_with(r#"sleep 0.2; echo '{"locked":false}'"#);
        let t0 = Instant::now();
        sync.request(t0);
        assert!(sync.poll(t0 + Duration::from_millis(60)).is_some());
        sync.request(Instant::now());
        assert_eq!(
            wait_for_result(&mut sync).as_deref(),
            Some("synced (more changes queued)")
        );
        assert_eq!(
            sync.poll(Instant::now() + Duration::from_millis(60))
                .as_deref(),
            Some("syncing…")
        );
    }

    #[test]
    fn locked_run_retries_quietly_a_bounded_number_of_times() {
        let mut sync = sync_with(r#"echo '{"ok":true,"locked":true}'"#);
        sync.request(Instant::now());
        for _ in 0..MAX_LOCKED_RETRIES + 1 {
            assert!(
                sync.poll(Instant::now() + Duration::from_millis(60))
                    .is_some()
            );
            assert_eq!(wait_for_result(&mut sync), None);
        }
        assert!(
            sync.due.is_none(),
            "gives up after {MAX_LOCKED_RETRIES} retries"
        );
    }

    #[test]
    fn failure_shows_the_last_stderr_line() {
        let mut sync = sync_with("echo noise >&2; echo 'auth required' >&2; exit 1");
        sync.request(Instant::now());
        sync.poll(Instant::now() + Duration::from_millis(60));
        assert_eq!(
            wait_for_result(&mut sync).as_deref(),
            Some("sync failed: auth required")
        );
    }

    #[test]
    fn disabled_never_runs() {
        let mut sync = AutoSync::with_command(None, Duration::ZERO, Duration::ZERO);
        sync.request(Instant::now());
        assert_eq!(sync.poll(Instant::now()), None);
        assert!(!sync.flush_on_quit());
    }

    #[test]
    fn quit_starts_only_a_due_sync() {
        let mut sync = sync_with("true");
        assert!(!sync.flush_on_quit());
        sync.request(Instant::now());
        assert!(sync.flush_on_quit());
        assert!(!sync.flush_on_quit());
    }
}
