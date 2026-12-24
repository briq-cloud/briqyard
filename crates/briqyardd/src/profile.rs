//! Opt-in lifecycle stage durations. No request payload, filesystem path or guest data.

use std::sync::OnceLock;
use std::time::Instant;

static EPOCH: OnceLock<Instant> = OnceLock::new();

#[cfg(all(target_os = "linux", feature = "suspend-qualification"))]
pub(crate) fn suspend_cut(machine: &str, phase: &str) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    let Some(path) = std::env::var_os("BRIQYARD_SUSPEND_QUALIFICATION_SOCKET") else {
        return;
    };
    if let Ok(mut socket) = UnixStream::connect(path) {
        let timeout = Some(Duration::from_secs(20));
        let _ = socket.set_write_timeout(timeout);
        let _ = socket.set_read_timeout(timeout);
        if writeln!(socket, "{machine} {phase}").is_ok() {
            let _ = socket.read(&mut [0]);
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "suspend-qualification")))]
pub(crate) fn suspend_cut(_machine: &str, _phase: &str) {}

pub(crate) fn stage(
    operation: &str,
    stage: &str,
    machine: &str,
    pid: u32,
    start: Instant,
    completed: bool,
) {
    if !tracing::enabled!(target: "briqyardd::profile", tracing::Level::DEBUG) {
        return;
    }
    let epoch = EPOCH.get_or_init(|| start);
    tracing::debug!(
        target: "briqyardd::profile",
        profile = "lifecycle",
        operation,
        stage,
        machine,
        pid,
        finished_us = epoch.elapsed().as_micros() as u64,
        elapsed_us = start.elapsed().as_micros() as u64,
        completed,
        "lifecycle stage"
    );
}
