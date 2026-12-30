//! POSIX process-group signalling and RAII teardown guard.
//!
//! Ensures every spawned child process group (`CommandExt::process_group(0)`)
//! is terminated via `kill(-pgid, SIGKILL)` on abnormal exit or drop, while
//! guarding against `pgid <= 1` broadcast hazards and PGID reuse after reaping.

use std::io::{self, ErrorKind};

/// Sends `SIGTERM` (when `force == false`) or `SIGKILL` (when `force == true`)
/// to every process in POSIX process group `pgid` (`kill(-pgid, sig)`).
///
/// Rejects `pgid <= 1` (since `0` targets the caller's own group and `-1`
/// broadcasts to every process on the system) or `pgid > i32::MAX as u32` with
/// [`ErrorKind::InvalidInput`]. Treats `ESRCH` as `Ok(())` so already-exited
/// process groups do not fail cleanup.
#[allow(unsafe_code)]
pub fn kill_process_group(pgid: u32, force: bool) -> io::Result<()> {
    if pgid <= 1 || pgid > i32::MAX as u32 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid process group id: {pgid}"),
        ));
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    let target = -(pgid as libc::pid_t);
    // SAFETY: `pgid` is validated to lie in `2..=i32::MAX`, so `target` is
    // strictly `< -1` (targeting only process group `pgid`, never `0` or `-1`)
    // and `sig` is a valid POSIX signal constant (`SIGTERM` or `SIGKILL`).
    if unsafe { libc::kill(target, sig) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

/// RAII guard that sends `SIGKILL` to process group `-pgid` on [`Drop`] unless
/// disarmed immediately after reaping the group leader.
#[derive(Debug)]
pub struct ProcessGroupGuard {
    pgid: u32,
    armed: bool,
}

impl ProcessGroupGuard {
    /// Creates an armed guard for process group `pid`, returning `None` if
    /// `pid <= 1 || pid > i32::MAX as u32`.
    pub fn new(pid: u32) -> Option<Self> {
        if pid <= 1 || pid > i32::MAX as u32 {
            return None;
        }
        Some(Self {
            pgid: pid,
            armed: true,
        })
    }

    /// Returns the guarded process group ID.
    pub fn pgid(&self) -> u32 {
        self.pgid
    }

    /// Returns `true` if the guard is still armed.
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// Disarms the guard so subsequent [`Self::signal`], [`Self::kill_now`],
    /// and [`Drop`] calls become no-ops (call immediately on child reap to
    /// prevent PGID-reuse races).
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Sends `SIGTERM` (`force == false`) or `SIGKILL` (`force == true`) to the
    /// guarded process group when armed; returns `Ok(())` when disarmed.
    pub fn signal(&self, force: bool) -> io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        kill_process_group(self.pgid, force)
    }

    /// Immediately sends `SIGKILL` to the guarded process group if still armed,
    /// ignoring errors.
    pub fn kill_now(&self) {
        if self.armed {
            let _ = kill_process_group(self.pgid, true);
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn rejects_invalid_pgids() {
        for bad in [0, 1, u32::MAX] {
            assert!(ProcessGroupGuard::new(bad).is_none(), "pgid={bad}");
            for force in [false, true] {
                let err = kill_process_group(bad, force).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "pgid={bad}");
            }
        }
    }

    #[test]
    fn disarm_prevents_signalling() {
        let mut guard = ProcessGroupGuard::new(99_999_999).unwrap();
        assert_eq!(guard.pgid(), 99_999_999);
        assert!(guard.is_armed());
        guard.disarm();
        assert!(!guard.is_armed());
        guard.signal(false).unwrap();
        guard.signal(true).unwrap();
        guard.kill_now();
    }

    #[test]
    #[allow(unsafe_code)]
    fn drop_kills_child_and_grandchild_process_group() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();

        let guard = ProcessGroupGuard::new(child.id()).unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let grandchild_pid: libc::pid_t = line.trim().parse().unwrap();
        assert!(grandchild_pid > 1);

        // Dropping the armed guard must SIGKILL both the shell and its `sleep` grandchild.
        drop(guard);

        let status = child.wait().unwrap();
        assert!(!status.success());

        // Wait briefly for init/subreaper to reap the killed grandchild.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut gone = false;
        while Instant::now() < deadline {
            // SAFETY: `kill(pid, 0)` only checks process existence without sending a signal.
            let rc = unsafe { libc::kill(grandchild_pid, 0) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                gone = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            gone,
            "grandchild pid {grandchild_pid} survived ProcessGroupGuard drop"
        );
    }
}
