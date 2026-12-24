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

/// One create stage of one machine, emitted when dropped, however its step ended, so its
/// line says nothing about completion. Nothing
/// when profiling is off, or when `name` holds no machine id: a record key, a dataset or a
/// path is never logged.
pub(crate) struct Span<'a>(Option<(&'static str, &'a str, Instant)>);

pub(crate) fn span<'a>(stage: &'static str, name: &'a str) -> Span<'a> {
    let on = tracing::enabled!(target: "briqyardd::profile", tracing::Level::DEBUG);
    Span(
        on.then(|| machine_in(name))
            .flatten()
            .map(|machine| (stage, machine, Instant::now())),
    )
}

/// The machine id (`m_` and 12 hex digits) that is one part of a key or dataset name.
fn machine_in(name: &str) -> Option<&str> {
    name.split(['/', '@']).find(|part| {
        part.strip_prefix("m_")
            .is_some_and(|hex| hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

impl Drop for Span<'_> {
    fn drop(&mut self) {
        if let Some((name, machine, start)) = self.0 {
            stage("create", name, machine, 0, start, None);
        }
    }
}

pub(crate) fn stage(
    operation: &str,
    stage: &str,
    machine: &str,
    pid: u32,
    start: Instant,
    completed: impl Into<Option<bool>>,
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
        completed = completed.into(),
        "lifecycle stage"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_span_names_a_machine_and_nothing_else() {
        assert_eq!(machine_in("m_0123456789ab"), Some("m_0123456789ab"));
        assert_eq!(
            machine_in("byard/m/m_0123456789ab/root@s_1"),
            Some("m_0123456789ab")
        );
        for other in [
            "byard",
            "byard/images/abc",
            "admission-token",
            "m_short",
            "/dev/zd16",
            "",
        ] {
            assert_eq!(machine_in(other), None, "{other}");
        }
    }
}
