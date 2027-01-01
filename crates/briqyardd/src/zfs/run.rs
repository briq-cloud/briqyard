use super::*;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

impl Zfs {
    pub(super) async fn get(&self, name: &str, property: &str) -> Result<String> {
        self.get_ds(&self.ds(name), property).await
    }

    pub(super) async fn get_ds(&self, ds: &str, property: &str) -> Result<String> {
        let out = self
            .run(&["get", "-H", "-o", "value", property, ds])
            .await?;
        Ok(out.trim().to_string())
    }

    pub(super) fn ds(&self, name: &str) -> String {
        format!("{}/{}", self.pool, name)
    }

    /// Where a volume's device link is, whether or not it is there.
    pub(crate) fn dev(&self, name: &str) -> PathBuf {
        self.dev_root.join(self.ds(name))
    }

    pub(super) async fn run(&self, args: &[&str]) -> Result<String> {
        self.call(args, None).await
    }

    /// `run` with `input` on the command's stdin.
    pub(super) async fn run_input(&self, args: &[&str], input: &[u8]) -> Result<String> {
        self.call(args, Some(input.to_vec())).await
    }

    /// Runs a `zfs` command, counted as running until it exits: one that never does (stuck in
    /// the kernel) is the host's `storage_stalled` (ADR 0046). It is not timed out: a command
    /// stuck in the kernel cannot be killed, and one that is only slow finishes what it started.
    pub(super) async fn call(&self, args: &[&str], input: Option<Vec<u8>>) -> Result<String> {
        use std::process::Stdio;
        use tokio::io::AsyncWriteExt;
        let mut command = self.tools.zfs.command();
        command
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped());
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let what = format!("zfs {}", args.join(" "));
        let _span = crate::profile::span(
            match args.first().map(String::as_str) {
                Some("clone") => "zfs_clone",
                Some("create") => "zfs_create",
                Some("list") => "zfs_list",
                Some("get") => "zfs_get",
                _ => "zfs_other",
            },
            args.last().map_or("", String::as_str),
        );
        let out = self
            .owned(command, what.clone(), false, move |child| {
                let stdin = child.stdin.take();
                let stdout = child.stdout.take().expect("piped stdout");
                async move {
                    if let (Some(mut stdin), Some(input)) = (stdin, input) {
                        let _ = stdin.write_all(&input).await;
                    }
                    owned::read_answer(stdout).await
                }
            })
            .await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub(super) fn begin(&self, what: &str, pace: Pace) -> Call {
        let mut r = self.running.lock().unwrap();
        r.next += 1;
        let id = r.next;
        r.calls.insert(id, (pace, what.to_string()));
        Call(self.running.clone(), id)
    }

    /// The `zfs` command longest without progress, when that is over `after`: how long, and
    /// what. A command makes progress only as a transfer (`Pace`); any other counts from its
    /// start. Real time, whatever clock a test pauses.
    pub fn stalled(&self, after: Duration) -> Option<(Duration, String)> {
        let r = self.running.lock().unwrap();
        let (since, what) = r
            .calls
            .values()
            .filter_map(|(pace, what)| Some((pace.since()?, what)))
            .min_by_key(|(t, _)| *t)?;
        let ran = since.elapsed();
        (ran > after).then(|| (ran, what.clone()))
    }

    pub(super) fn is_missing(err: &anyhow::Error) -> bool {
        err.to_string().contains("does not exist")
    }
}

/// Since when a `zfs` command has been waited on. A transfer is waited on only while its pipe
/// has nothing for us or no room: a `send` or `receive` of any length that keeps moving is not
/// stalled, nor is one held back by the store (ADR 0203).
#[derive(Clone)]
pub(super) struct Pace(Arc<Mutex<Option<Instant>>>);

impl Pace {
    /// Waited on from now: a command, from its start.
    pub(super) fn waiting() -> Self {
        Self(Arc::new(Mutex::new(Some(Instant::now()))))
    }

    /// Not waited on: a transfer before its first read or write.
    pub(super) fn moving() -> Self {
        Self(Arc::default())
    }

    fn since(&self) -> Option<Instant> {
        *self.0.lock().unwrap()
    }

    /// Waited on from now, unless it already was.
    pub(super) fn wait(&self) {
        self.0.lock().unwrap().get_or_insert_with(Instant::now);
    }

    fn observe<T>(&self, polled: Poll<T>) -> Poll<T> {
        match polled {
            Poll::Pending => self.wait(),
            Poll::Ready(_) => *self.0.lock().unwrap() = None,
        }
        polled
    }
}

/// A transfer's end of a `zfs` pipe, which keeps its command's pace.
pub struct Paced<P> {
    pub(super) pipe: P,
    pub(super) pace: Pace,
}

impl<P: AsyncRead + Unpin> AsyncRead for Paced<P> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.pipe).poll_read(cx, buf);
        self.pace.observe(polled)
    }
}

impl<P: AsyncWrite + Unpin> AsyncWrite for Paced<P> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.pipe).poll_write(cx, buf);
        self.pace.observe(polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zfs::fake::{Fake, Scripts};
    use std::time::Instant;

    /// A `zfs` command is counted as running until it exits: past the time given, it is the
    /// host's stalled command (ADR 0046).
    #[tokio::test]
    async fn a_command_running_past_its_time_is_stalled() {
        let f = Fake::open("byard").await.unwrap();
        f.zfs.create("m/x/root", 1 << 20).await.unwrap();
        assert_eq!(f.zfs.stalled(Duration::ZERO), None);
        let hold = f.dev().join("hold.snapshot");
        std::fs::write(&hold, "").unwrap();
        let z = f.zfs.clone();
        let snap = tokio::spawn(async move { z.snapshot("m/x/root", "s_1").await });
        let stalled = loop {
            if let Some(s) = f.zfs.stalled(Duration::ZERO) {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(stalled.1, "zfs snapshot byard/m/x/root@s_1");
        assert_eq!(f.zfs.stalled(Duration::from_secs(3600)), None);
        std::fs::remove_file(&hold).unwrap();
        snap.await.unwrap().unwrap();
        assert_eq!(f.zfs.stalled(Duration::ZERO), None);
    }

    /// A request no longer observing a command does not prove that command exited.
    #[tokio::test]
    async fn cancelled_command_keeps_its_running_owner_until_actual_exit() {
        struct Hold(PathBuf);
        impl Drop for Hold {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let f = Fake::open("byard").await.unwrap();
        let hold = Hold(f.dev().join("hold.snapshot"));
        std::fs::write(&hold.0, "").unwrap();
        let z = f.zfs.clone();
        let task = tokio::spawn(async move { z.snapshot("m/x/root", "s_1").await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while f.zfs.stalled(Duration::ZERO).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            f.zfs.stalled(Duration::ZERO).is_some(),
            "dropping the waiter cannot erase an actual running command"
        );
        drop(hold);
        tokio::time::timeout(Duration::from_secs(5), async {
            while f.zfs.stalled(Duration::ZERO).is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    /// Waits until the fake has logged its call: past that line, it waits on its hold.
    fn held_from_now(s: &Scripts) {
        let calls = s.dev.parent().unwrap().join("calls");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !std::fs::read_to_string(&calls).is_ok_and(|c| c.contains("snapshot")) {
            assert!(Instant::now() < deadline, "the command never started");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A command its test holds ends once the test is gone, by a panic too: the test's state
    /// goes with its destructors, and the hold with it.
    #[test]
    fn a_held_command_ends_with_its_test_a_panic_included() {
        let s = Scripts::new();
        std::fs::write(s.dev.join("hold.snapshot"), "").unwrap();
        let mut held = std::process::Command::new("sh")
            .arg(&s.zfs)
            .args(["snapshot", "byard/x@s"])
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        held_from_now(&s);
        let test = std::thread::spawn(move || {
            let _state = s;
            panic!("a test that fails while its command is held (expected)");
        });
        assert!(test.join().is_err());
        let deadline = Instant::now() + Duration::from_secs(5);
        while held.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the held command still runs");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A command held by a test binary that exited ends too, though no destructor ran and the
    /// hold is still there: it ends with its parent.
    #[test]
    fn a_held_command_ends_once_its_parent_is_gone() {
        let s = Scripts::new();
        std::fs::write(s.dev.join("hold.snapshot"), "").unwrap();
        // Its parent starts it and exits at once, as a test binary killed mid-test would.
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"sh "$0" snapshot byard/x@s >/dev/null 2>&1 & echo $!"#)
            .arg(&s.zfs)
            .output()
            .unwrap();
        let pid: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        held_from_now(&s);
        let deadline = Instant::now() + Duration::from_secs(5);
        // Reparented, it is reaped by init (launchd) once it exits.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(Instant::now() < deadline, "the held command still runs");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(s.dev.join("hold.snapshot").exists());
    }

    /// The same when the parent was gone before the command started: its `$PPID` is then
    /// init's (1), not a pid that ends. (Where the tests run as root, `kill -0 1` succeeds and
    /// the command spins forever without the check.)
    #[test]
    fn a_held_command_started_after_its_parent_is_gone_ends() {
        let s = Scripts::new();
        std::fs::write(s.dev.join("hold.snapshot"), "").unwrap();
        // The parent exits at once; the command starts 0.3 s later, an orphan from its first line.
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"(sleep 0.3; exec sh "$0" snapshot byard/x@s) >/dev/null 2>&1 & echo $!"#)
            .arg(&s.zfs)
            .output()
            .unwrap();
        let pid: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        held_from_now(&s);
        let deadline = Instant::now() + Duration::from_secs(5);
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(Instant::now() < deadline, "the held command still runs");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[tokio::test]
    async fn a_missing_binary_is_an_error() {
        let tools = Tools {
            zfs: Tool::program("/nonexistent/zfs"),
            udevadm: Tool::program("/nonexistent/udevadm"),
            zvol_id: Tool::program("/nonexistent/zvol_id"),
        };
        let err = Zfs::with_paths("byard", &tools, Path::new("/dev/zvol"))
            .await
            .err()
            .unwrap();
        // On Linux `choom` starts the tool and says it could not (ADR 0111).
        let said = if cfg!(target_os = "linux") {
            "failed to execute /nonexistent/zfs"
        } else {
            "run zfs"
        };
        assert!(format!("{err:#}").contains(said), "{err:#}");
        // The device wait needs udevadm as much as it needs zfs.
        let s = Scripts::new();
        let udevadm = s.udevadm.clone();
        let f = s.open("byard").await.unwrap();
        std::fs::remove_file(&udevadm).unwrap();
        let err = f.zfs.create("m/x/root", 1 << 20).await.unwrap_err();
        assert!(format!("{err:#}").contains("udevadm"), "{err:#}");
    }
}
