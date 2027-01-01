//! The wall clock of a resumed guest whose init is older than `realtime_ns` (ADR 0217): the
//! daemon puts a small program in the guest and runs it. `exec` runs as root on every init.

use super::{collect, dial, put, write_request, Request};
use anyhow::Result;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// On the tmpfs every init mounts: root alone writes it, and nothing reaches the root disk.
const PATH: &str = "/run/briqyard-clock";

/// All it may take. The guest has answered already: this delays its wake no longer and never
/// fails it. A clock set within it is behind by less.
const BOUND: Duration = Duration::from_secs(1);

// A static ELF program in the guest's architecture, which is the host's. It removes itself
// (`argv[0]`), reads a `timespec` from its standard input, sets CLOCK_REALTIME to it and exits
// with 0 or the errno.
#[cfg(target_os = "linux")]
macro_rules! program {
    ($machine:literal, $($code:literal),+ $(,)?) => {
        std::arch::global_asm!(
            ".pushsection .rodata.briqyard_clock, \"a\"",
            ".balign 8",
            ".globl briqyard_clock_start",
            "briqyard_clock_start:",
            // The ELF header.
            ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0",
            ".zero 8",
            ".short 2",
            concat!(".short ", $machine),
            ".long 1",
            ".quad 0x400000 + (.Lbriqyard_clock_entry - briqyard_clock_start)",
            ".quad 64",
            ".quad 0",
            ".long 0",
            ".short 64, 56, 1, 0, 0, 0",
            // One loadable segment, the whole file.
            ".long 1, 5",
            ".quad 0, 0x400000, 0x400000",
            ".quad briqyard_clock_end - briqyard_clock_start",
            ".quad briqyard_clock_end - briqyard_clock_start",
            ".quad 0x1000",
            ".Lbriqyard_clock_entry:",
            $($code,)+
            ".globl briqyard_clock_end",
            "briqyard_clock_end:",
            ".popsection",
        );
    };
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
program!(
    "62",
    "mov eax, 87", // unlink
    "mov rdi, [rsp + 8]",
    "syscall",
    "sub rsp, 16",
    "xor eax, eax", // read
    "xor edi, edi",
    "mov rsi, rsp",
    "mov edx, 16",
    "syscall",
    "mov edi, 5", // EIO
    "cmp rax, 16",
    "jne 2f",
    "mov eax, 227", // clock_settime
    "xor edi, edi", // CLOCK_REALTIME
    "mov rsi, rsp",
    "syscall",
    "mov edi, eax",
    "neg edi",
    "2:",
    "mov eax, 60", // exit
    "syscall",
);

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
program!(
    "183",
    "mov x8, #35", // unlinkat
    "mov x0, #-100",
    "ldr x1, [sp, #8]",
    "mov x2, #0",
    "svc #0",
    "sub sp, sp, #16",
    "mov x8, #63", // read
    "mov x0, #0",
    "mov x1, sp",
    "mov x2, #16",
    "svc #0",
    "mov x9, x0",
    "mov x0, #5", // EIO
    "cmp x9, #16",
    "b.ne 2f",
    "mov x8, #112", // clock_settime
    "mov x0, #0",   // CLOCK_REALTIME
    "mov x1, sp",
    "svc #0",
    "neg x0, x0",
    "2:",
    "mov x8, #93", // exit
    "svc #0",
);

#[cfg(target_os = "linux")]
fn program() -> &'static [u8] {
    extern "C" {
        static briqyard_clock_start: u8;
        static briqyard_clock_end: u8;
    }
    // SAFETY: the two symbols bound one run of read-only bytes, assembled above.
    unsafe {
        let start = std::ptr::addr_of!(briqyard_clock_start);
        let end = std::ptr::addr_of!(briqyard_clock_end);
        std::slice::from_raw_parts(start, end as usize - start as usize)
    }
}

/// A guest runs the host's architecture on Linux only; elsewhere the daemon runs no guest.
#[cfg(not(target_os = "linux"))]
fn program() -> &'static [u8] {
    &[]
}

/// `since_epoch` as the `timespec` the program reads.
fn timespec(since_epoch: Duration) -> Vec<u8> {
    let nanos = u64::from(since_epoch.subsec_nanos());
    [since_epoch.as_secs().to_le_bytes(), nanos.to_le_bytes()].concat()
}

/// Sets the guest's clock to the host's through `put` and `exec`, which every init has.
pub(super) async fn set(uds: &Path) -> Result<()> {
    tokio::time::timeout(BOUND, run(uds))
        .await
        .map_err(|_| anyhow::anyhow!("the clock program did not end within {BOUND:?}"))?
}

async fn run(uds: &Path) -> Result<()> {
    put(uds, PATH, 0o700, program().to_vec()).await?;
    // Read once the connection is up, as for a ping. The guest also ends the command at the
    // bound, so that it never runs later with a time gone by.
    let mut conn = dial(uds).await?;
    let request = Request {
        op: "exec".into(),
        cmd: vec![PATH.into()],
        cwd: "/".into(),
        stdin: timespec(SystemTime::now().duration_since(UNIX_EPOCH)?),
        timeout_ms: BOUND.as_millis() as u64,
        ..Default::default()
    };
    write_request(&mut conn, &request).await?;
    let out = collect(&mut conn).await?;
    anyhow::ensure!(
        out.code == 0,
        "the clock program exited {}: {}",
        out.code,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn the_program_loads_exits_with_the_errno_and_removes_itself() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clock");
        // An impossible nanosecond is refused with EINVAL before any privilege is asked: the
        // test moves no clock, whoever runs it. A short input sets nothing.
        let mut impossible = timespec(Duration::from_secs(1));
        impossible[8..].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        for (input, code) in [(impossible, libc::EINVAL), (b"short".to_vec(), libc::EIO)] {
            // Written by a child: Linux refuses to execute a file that another test's fork
            // still holds open for writing.
            let mut writer = Command::new("sh")
                .args(["-c", "cat > \"$0\" && chmod 700 \"$0\""])
                .arg(&path)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            writer.stdin.take().unwrap().write_all(program()).unwrap();
            assert!(writer.wait().unwrap().success());

            let mut run = Command::new(&path).stdin(Stdio::piped()).spawn().unwrap();
            run.stdin.take().unwrap().write_all(&input).unwrap();
            assert_eq!(run.wait().unwrap().code(), Some(code));
            assert!(!path.exists());
        }
    }
}
