use super::*;

pub(super) fn saw_oom() -> bool {
    let mut buf = vec![0u8; 1 << 16];
    let n = unsafe {
        libc::klogctl(
            3,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len() as libc::c_int,
        )
    };
    if n <= 0 {
        return false;
    }
    String::from_utf8_lossy(&buf[..n as usize]).contains("Out of memory")
}

pub(super) fn halt() -> ! {
    // A write to the console returns once the tty holds the bytes; the serial port sends
    // them as the kernel gets to it. The exit line must be out before the reset.
    if let Some(c) = CONSOLE.get() {
        let _ = unsafe { libc::tcdrain(c.lock().unwrap().as_raw_fd()) };
    }
    nix::unistd::sync();
    // Firecracker exits when the guest resets.
    let _ = nix::sys::reboot::reboot(nix::sys::reboot::RebootMode::RB_AUTOBOOT);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

// --- the host's side: vsock ---

pub(super) async fn serve(st: Arc<State>) {
    serve_ready(st, None).await;
}

/// Assigned evidence becomes reachable only after installation verification, before main.
pub(super) async fn serve_assigned(st: Arc<State>) -> Result<()> {
    let (ready, listener) = tokio::sync::oneshot::channel();
    tokio::spawn(serve_ready(st, Some(ready)));
    listener
        .await
        .context("assigned listener ended before binding")?
        .map_err(anyhow::Error::msg)
}
async fn serve_ready(
    st: Arc<State>,
    ready: Option<tokio::sync::oneshot::Sender<std::result::Result<(), String>>>,
) {
    let mut listener = None;
    for _ in 0..50 {
        match VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, guest::PORT)) {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let mut listener = match listener {
        Some(l) => l,
        None => {
            log!("vsock listen failed");
            if let Some(ready) = ready {
                let _ = ready.send(Err("vsock listen failed".into()));
            }
            return;
        }
    };
    if let Some(ready) = ready {
        let _ = ready.send(Ok(()));
    }
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(handle(st.clone(), stream));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

pub(super) async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Request> {
    let mut hdr = [0u8; 4];
    AsyncReadExt::read_exact(&mut *stream, &mut hdr).await?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n > guest::MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut body = vec![0u8; n];
    AsyncReadExt::read_exact(&mut *stream, &mut body).await?;
    guest::decode_frame(&body)
}

pub(super) async fn send<S: AsyncWrite + Unpin>(
    stream: &Arc<tokio::sync::Mutex<S>>,
    resp: &Response,
) {
    if let Ok(frame) = guest::encode_frame(resp) {
        let mut s = stream.lock().await;
        let _ = AsyncWriteExt::write_all(&mut *s, &frame).await;
        let _ = AsyncWriteExt::flush(&mut *s).await;
    }
}

pub(super) async fn handle<S>(st: Arc<State>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Read and written at once: an exec takes input frames while its output goes out.
    let (mut input, output) = tokio::io::split(stream);
    let req = match read_request(&mut input).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let stream = Arc::new(tokio::sync::Mutex::new(output));
    let admission = {
        let gate = st.clone_gate.lock().await;
        if gate.allows(&req.op) {
            matches!(
                req.op.as_str(),
                "exec" | "exec_stream_v1" | "exec_renewable_v1"
            )
            .then(|| Admission::new(&st))
        } else {
            drop(gate);
            send(
                &stream,
                &Response::error("clone barrier: operation unavailable"),
            )
            .await;
            return;
        }
    };
    match req.op.as_str() {
        "fs_sync" | "fs_freeze" => {
            filesystems::serve(st.config(), input, stream, req).await;
        }
        "fs_thaw" => {
            send(
                &stream,
                &Response::error("fs_thaw requires the freeze connection"),
            )
            .await
        }
        "destination_bind_v1" => {
            let response = destination::bind(&st, req.destination_bind).await;
            send(&stream, &response).await;
        }
        guest::SERVICE_PARK_OP => {
            let response = service::park(&st).await;
            send(&stream, &response).await;
        }
        "clone_configure_v1" => {
            let response = clone::configure(&st, req.clone_configure).await;
            send(&stream, &response).await;
        }
        "clone_activate_v1" => {
            let response = clone::activate(
                &st,
                &req.clone_generation,
                req.realtime_ns
                    .map(Duration::from_nanos)
                    .or(req.clone_activation_realtime_sec.map(Duration::from_secs)),
            )
            .await;
            send(&stream, &response).await;
        }
        "ping" => {
            let clock_set = req.realtime_ns.is_some_and(set_clock);
            let uptime = fs::read_to_string("/proc/uptime")
                .ok()
                .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
                .unwrap_or(0.0);
            let main_pid = st.main_pid.lock().unwrap().unwrap_or(0);
            let (clone_status, sha256) = {
                let gate = st.clone_gate.lock().await;
                (gate.status(), gate.destination_fingerprint())
            };
            send(
                &stream,
                &Response {
                    kind: "pong".into(),
                    uptime,
                    main_pid,
                    clock_set,
                    version: briqyard_api::version::GUEST_VERSION.into(),
                    file_stream_v1: true,
                    exec_stream_v1: true,
                    exec_renewable_v1: true,
                    assigned_run: st.assigned_run.clone(),
                    clone_status,
                    sha256,
                    init_sha256: if st.cfg.template_profile.is_some() || st.assigned_run.is_some() {
                        clone_identity::executable_sha256()
                    } else {
                        String::new()
                    },
                    ..Default::default()
                },
            )
            .await;
        }
        "exec" | "exec_stream_v1" | "exec_renewable_v1" => {
            exec_op(&st, input, stream, req, admission).await
        }
        "put_stream" | "get_stream" => files::serve(input, stream, req).await,
        "put" => {
            // A frozen filesystem can block writes until thaw; never park a runtime
            // worker here, because it must continue reading the held freeze connection.
            let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                if let Some(parent) = Path::new(&req.path).parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&req.path, &req.data)?;
                fs::set_permissions(&req.path, fs::Permissions::from_mode(file_mode(req.mode)))
            })
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(format!("put worker: {e}"))));
            match res {
                Ok(()) => send(&stream, &Response::new("ok")).await,
                Err(e) => send(&stream, &files::io_failure(&e)).await,
            }
        }
        "get" => match fs::read(&req.path) {
            Ok(data) => send(&stream, &Response::chunk("file", data)).await,
            Err(e) => send(&stream, &files::io_failure(&e)).await,
        },
        "shutdown" => {
            *st.requested.lock().unwrap() = true;
            send(&stream, &Response::new("ok")).await;
            let pid = *st.main_pid.lock().unwrap();
            if let Some(pid) = pid {
                let grace = Duration::from_secs(if req.grace_sec == 0 {
                    10
                } else {
                    req.grace_sec
                });
                log!("stopping pid={pid} grace={}s", grace.as_secs());
                let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
                if tokio::time::timeout(grace, st.main_done.notified())
                    .await
                    .is_err()
                    && st.main_pid.lock().unwrap().is_some()
                {
                    log!("killing pid={pid}");
                    let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
                }
            }
        }
        other => send(&stream, &Response::error(format!("unknown op {other}"))).await,
    }
}

/// Whether the wall clock is now the one given. A refusal is logged and does not fail the ping.
fn set_clock(realtime_ns: u64) -> bool {
    let now = Duration::from_nanos(realtime_ns);
    if !guest::wall_clock_supported(now) {
        log!("wall clock not set: {realtime_ns} ns is outside the supported interval");
        return false;
    }
    match clone_identity::set_clock(now) {
        Ok(()) => true,
        Err(e) => {
            log!("wall clock not set: {e:#}");
            false
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::init::testutil::*;
    use std::time::Instant;

    // --- the handler over an in-memory stream ---

    /// Sends one request through `handle` and returns every response it wrote.
    async fn roundtrip(st: &Arc<State>, req: Request) -> Vec<Response> {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(handle(st.clone(), server));
        client
            .write_all(&guest::encode_frame(&req).unwrap())
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        frames(&out)
    }

    async fn ping(st: &Arc<State>) -> Vec<Response> {
        tokio::time::timeout(
            Duration::from_secs(5),
            roundtrip(
                st,
                Request {
                    op: "ping".into(),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("ping must finish without retaining the clone gate lock")
    }

    #[tokio::test]
    async fn sandbox_ping_returns_status_and_binding_hash_without_locking_twice() {
        let st = state();
        let identity = guest::CloneIdentity {
            generation: "g_test".into(),
            hostname: "test".into(),
            ip: "10.1.0.2/24".into(),
            mac: [2, 1, 2, 3, 4, 5],
            machine_id: "test-machine".into(),
        };
        let digest = "a".repeat(64);
        *st.clone_gate.lock().await = clone::Gate::Sandbox(destination::Barrier::Bound {
            fingerprint: digest.clone(),
            identity: identity.clone(),
            active: true,
            activating: false,
        });
        let frames = ping(&st).await;
        assert_eq!(frames[0].sha256, digest);
        let status = frames[0].clone_status.as_ref().unwrap();
        assert_eq!(status.profile, guest::SANDBOX_READY_V1);
        assert_eq!(status.stage, "active");
        assert_eq!(status.identity.as_ref(), Some(&identity));
        assert!(
            st.clone_gate.try_lock().is_ok(),
            "ping releases the gate before returning"
        );
    }

    #[tokio::test]
    async fn template_barrier_denies_files_and_exec_before_activation() {
        let st = state_with(Config {
            template_profile: Some(guest::INIT_READY_V1.into()),
            ..Default::default()
        });
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("forbidden");
        for op in ["exec", "put", "get", "put_stream", "get_stream", "shutdown"] {
            let frames = roundtrip(
                &st,
                Request {
                    op: op.into(),
                    path: path.to_string_lossy().into(),
                    cmd: vec!["/bin/true".into()],
                    data: b"forbidden".to_vec(),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].kind, "error");
            assert!(frames[0].message.starts_with("clone barrier:"));
        }
        assert!(!path.exists());
        assert!(!*st.requested.lock().unwrap());
        let pong = ping(&st).await;
        assert_eq!(pong[0].main_pid, 0);
        assert_eq!(pong[0].clone_status.as_ref().unwrap().stage, "builder");
    }

    #[tokio::test]
    async fn handle_ping() {
        let st = state();
        *st.main_pid.lock().unwrap() = Some(42);
        let f = ping(&st).await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "pong");
        assert_eq!(f[0].main_pid, 42);
        assert!(f[0].uptime > 0.0, "read from /proc/uptime");
        assert_eq!(f[0].version, briqyard_api::version::GUEST_VERSION);
        assert!(f[0].file_stream_v1);
        assert!(f[0].clone_status.is_none());
        assert!(f[0].sha256.is_empty());
    }

    #[tokio::test]
    async fn handle_put_and_get() {
        let st = state();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("deep/dir/file.txt");
        let f = roundtrip(
            &st,
            Request {
                op: "put".into(),
                path: path.to_string_lossy().into_owned(),
                data: b"content".to_vec(),
                mode: 0o600,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "ok");
        assert_eq!(fs::read(&path).unwrap(), b"content");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        let f = roundtrip(
            &st,
            Request {
                op: "get".into(),
                path: path.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "file");
        assert_eq!(f[0].data, b"content");
        // No mode means 0644.
        let plain = root.path().join("plain");
        roundtrip(
            &st,
            Request {
                op: "put".into(),
                path: plain.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(fs::metadata(&plain).unwrap().mode() & 0o7777, 0o644);
        // A missing file is an error response, not a dropped connection.
        let f = roundtrip(
            &st,
            Request {
                op: "get".into(),
                path: root.path().join("missing").to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "error");
        assert!(f[0].message.contains("No such file"), "{}", f[0].message);
    }

    #[tokio::test]
    async fn handle_unknown_op_and_bad_frames() {
        let st = state();
        let f = roundtrip(
            &st,
            Request {
                op: "dance".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "error");
        assert_eq!(f[0].message, "unknown op dance");
        // A frame past the limit, or not JSON: the connection is dropped with no answer.
        for bad in [
            ((guest::MAX_FRAME as u32 + 1).to_be_bytes().to_vec()),
            [&3u32.to_be_bytes()[..], b"{x}"].concat(),
            b"\0\0".to_vec(),
        ] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let task = tokio::spawn(handle(st.clone(), server));
            client.write_all(&bad).await.unwrap();
            drop(client);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_ping_with_no_clock_or_an_impossible_one_leaves_the_clock_alone() {
        // Nothing here sets the clock of the machine the test runs on.
        for realtime_ns in [None, Some(0), Some(u64::MAX)] {
            let request = Request {
                op: "ping".into(),
                realtime_ns,
                ..Default::default()
            };
            let answers = roundtrip(&state(), request).await;
            assert_eq!(answers[0].kind, "pong");
            assert!(!answers[0].clock_set);
        }
    }

    #[tokio::test]
    async fn handle_exec() {
        let f = roundtrip(&state(), exec_req(&["echo", "through", "vsock"])).await;
        assert_eq!(text(&f, "stdout"), "through vsock\n");
        assert_eq!(exit_of(&f).code, 0);
    }

    /// Plays the main process for a shutdown: a tracked child, waited for as `run` does.
    struct Main {
        pid: i32,
        status: tokio::task::JoinHandle<std::process::ExitStatus>,
    }

    fn main_process(st: &Arc<State>, script: &str) -> Main {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd.kill_on_drop(false);
        let mut tracked = TRACKED.lock().unwrap();
        let mut child = cmd.spawn().unwrap();
        let pid = child.id().unwrap() as i32;
        tracked.insert(pid);
        drop(tracked);
        *st.main_pid.lock().unwrap() = Some(pid);
        let st = st.clone();
        let status = tokio::spawn(async move {
            let status = child.wait().await.unwrap();
            untrack(pid);
            *st.main_pid.lock().unwrap() = None;
            st.main_done.notify_waiters();
            status
        });
        Main { pid, status }
    }

    #[tokio::test]
    async fn shutdown_terminates_the_main_process() {
        let st = state();
        let main = main_process(&st, "sleep 60");
        let f = roundtrip(
            &st,
            Request {
                op: "shutdown".into(),
                grace_sec: 5,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "ok");
        assert!(
            *st.requested.lock().unwrap(),
            "the exit is marked as requested"
        );
        let status = main.status.await.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
        assert_eq!(*st.main_pid.lock().unwrap(), None);
        assert!(matches!(proc_state(main.pid), None | Some('Z')));
    }

    #[tokio::test]
    async fn shutdown_kills_after_the_grace() {
        let st = state();
        // Ignores SIGTERM; exec keeps it one process so SIGKILL on the pid ends it all.
        let main = main_process(&st, "trap '' TERM; exec sleep 60");
        // Not before the trap is set and sleep is running, or SIGTERM lands on a shell
        // that still honours it.
        wait_until("the main process is sleep", || {
            fs::read_to_string(format!("/proc/{}/comm", main.pid))
                .map(|c| c.trim() == "sleep")
                .unwrap_or(false)
        });
        let start = Instant::now();
        let f = roundtrip(
            &st,
            Request {
                op: "shutdown".into(),
                grace_sec: 1,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "ok");
        let status = main.status.await.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
        assert!(
            start.elapsed() >= Duration::from_secs(1),
            "the grace was given"
        );
    }

    #[tokio::test]
    async fn assigned_run_ping_is_boot_local_measured_and_stable() {
        let cfg = Config {
            assigned_run_generation: Some("a".repeat(64)),
            ..Default::default()
        };
        let first = state_with(cfg.clone());
        let pong1 = ping(&first).await.remove(0);
        let pong2 = ping(&first).await.remove(0);
        let proof = pong1.assigned_run.unwrap();
        assert_eq!(proof, pong2.assigned_run.unwrap());
        assert_eq!(proof.init_sha256, clone_identity::executable_sha256());
        assert_eq!(pong1.init_sha256, proof.init_sha256);
        let fresh = state_with(cfg);
        let next = ping(&fresh).await.remove(0).assigned_run.unwrap();
        assert_eq!(proof.generation, next.generation);
        assert_ne!(proof.boot_marker, next.boot_marker);
        assert!(ping(&state()).await.remove(0).assigned_run.is_none());
    }

    #[tokio::test]
    async fn shutdown_with_no_main_process() {
        let st = state();
        let f = roundtrip(
            &st,
            Request {
                op: "shutdown".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(f[0].kind, "ok");
        assert!(*st.requested.lock().unwrap());
    }
}
