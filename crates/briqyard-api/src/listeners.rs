//! Listening sockets that outlive their process (ADR 0051). Each one is handed to systemd's
//! file descriptor store when it is bound, and handed back to the next process at its start
//! (`LISTEN_FDS`, `LISTEN_FDNAMES`): while no process runs, the kernel completes handshakes and
//! queues the connections instead of refusing them. Outside systemd (no `NOTIFY_SOCKET`, no
//! `LISTEN_FDS`) a socket is bound and closed as any other.

use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

/// The queue of connections the kernel completes before the process accepts them: what waits
/// out a hand-over. The kernel caps it at `net.core.somaxconn` (4096 by default).
pub const BACKLOG: i32 = 4096;

/// What systemd tells this process about its store, which a child must not read as its own:
/// cleared from the environment of the processes the daemon starts.
pub const ENV: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
    "NOTIFY_SOCKET",
];

/// The first descriptor systemd passes (`SD_LISTEN_FDS_START`).
const FIRST_FD: RawFd = 3;

pub struct Listeners {
    /// What the previous process stored, by name, not taken yet.
    inherited: Mutex<HashMap<String, Vec<OwnedFd>>>,
    /// systemd's notification socket: a path, or `@name` for an abstract one.
    notify: Option<String>,
}

impl Listeners {
    /// The sockets systemd passed to this process, and its notification socket.
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let passed = passed(
            &var("LISTEN_PID"),
            &var("LISTEN_FDS"),
            &var("LISTEN_FDNAMES"),
            std::process::id(),
        );
        let fds = passed
            .into_iter()
            .map(|(name, fd)| {
                // Ours from here on; not for the children (Firecracker, the jailer).
                let _ = nix::fcntl::fcntl(
                    fd,
                    nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
                );
                // SAFETY: systemd passed these descriptors to this process (LISTEN_PID is ours),
                // and nothing else in it owns them.
                (name, unsafe { OwnedFd::from_raw_fd(fd) })
            })
            .collect();
        Self::new(fds, std::env::var("NOTIFY_SOCKET").ok())
    }

    pub fn new(inherited: Vec<(String, OwnedFd)>, notify: Option<String>) -> Self {
        let mut by_name: HashMap<String, Vec<OwnedFd>> = HashMap::new();
        for (name, fd) in inherited {
            by_name.entry(name).or_default().push(fd);
        }
        Self {
            inherited: Mutex::new(by_name),
            notify: notify.filter(|s| !s.is_empty()),
        }
    }

    /// No store: every socket bound afresh and kept nowhere.
    pub fn none() -> Self {
        Self::new(vec![], None)
    }

    pub fn has_inherited(&self, name: &str) -> bool {
        self.inherited.lock().unwrap().contains_key(name)
    }

    pub fn hold_unbound_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        if addr.port() == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero TCP port"));
        }
        let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        sock.bind(&addr.into())?;
        sock.listen(1)?;
        Ok(sock.into())
    }

    /// A TCP listener on `addr` under `name`: the one the previous process stored, when it is
    /// on that address, else a new one, stored. A stored one on another address (the
    /// configuration changed) is closed and leaves the store.
    pub fn tcp(&self, name: &str, addr: SocketAddr) -> io::Result<TcpListener> {
        let stored = self
            .inherited
            .lock()
            .unwrap()
            .remove(name)
            .unwrap_or_default();
        let mut kept = None;
        let mut stale = false;
        for fd in stored {
            let sock = Socket::from(fd);
            let on = sock.local_addr().ok().and_then(|a| a.as_socket());
            if kept.is_none() && on == Some(addr) && sock.r#type().ok() == Some(Type::STREAM) {
                kept = Some(sock);
            } else {
                stale = true;
            }
        }
        if stale {
            self.remove(name)?;
        }
        match kept {
            Some(sock) if !stale => Ok(sock.into()),
            // Removing the name took the kept one out of the store too: it goes back in.
            Some(sock) => {
                self.store(name, &sock)?;
                Ok(sock.into())
            }
            None => {
                // A stored socket on another address was just removed: systemd closes its
                // copy when it reads that message, a moment after we sent it.
                let sock = if stale {
                    bind_while_released(addr, STORE_RELEASE_WAIT)?
                } else {
                    bind(addr)?
                };
                self.store(name, &sock)?;
                Ok(sock.into())
            }
        }
    }

    /// The socket under `name` leaves the store (an endpoint removed).
    pub fn release(&self, name: &str) -> io::Result<()> {
        self.inherited.lock().unwrap().remove(name);
        self.remove(name)
    }

    /// Withdraws a retired TCP listener and holds its exact address without storing a new FD.
    /// The caller must already have joined its accept loop and must serialize its reuse.
    pub fn hold_released_tcp(&self, name: &str, addr: SocketAddr) -> io::Result<TcpListener> {
        self.release_matching_tcp(name, addr)?;
        Ok(bind(addr)?.into())
    }

    pub fn wait_released_tcp(&self, name: &str, addr: SocketAddr) -> io::Result<TcpListener> {
        self.release_matching_tcp(name, addr)?;
        Ok(bind_while_released(addr, STORE_RELEASE_WAIT)?.into())
    }

    fn release_matching_tcp(&self, name: &str, addr: SocketAddr) -> io::Result<()> {
        if !crate::valid_id(name) || addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "listener withdrawal requires an exact name and nonzero port",
            ));
        }
        {
            let mut inherited = self.inherited.lock().unwrap();
            for fd in inherited.get(name).into_iter().flatten() {
                let sock = socket2::SockRef::from(fd);
                if sock.local_addr()?.as_socket() != Some(addr) || sock.r#type()? != Type::STREAM {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored listener does not match the retired TCP address",
                    ));
                }
            }
            inherited.remove(name);
        }
        self.remove(name)
    }

    /// What the previous process stored and this one did not take (an endpoint removed while
    /// no process ran, a listener turned off) leaves the store and is closed.
    pub fn release_unused(&self) -> io::Result<Vec<String>> {
        self.release_unused_except(|_| false)
    }

    pub fn release_unused_except(&self, retain: impl Fn(&str) -> bool) -> io::Result<Vec<String>> {
        let names: Vec<String> = {
            let mut inherited = self.inherited.lock().unwrap();
            let mut removed = Vec::new();
            inherited.retain(|name, _| {
                if retain(name) {
                    true
                } else {
                    removed.push(name.clone());
                    false
                }
            });
            removed
        };
        // Every name is removed even when one fails: a name left behind keeps its port bound by
        // PID 1. The first failure is the answer.
        let mut first = None;
        for n in &names {
            if let Err(e) = self.remove(n) {
                first.get_or_insert(e);
            }
        }
        match first {
            Some(e) => Err(e),
            None => Ok(names),
        }
    }

    fn store(&self, name: &str, sock: &Socket) -> io::Result<()> {
        self.send(
            &format!("FDSTORE=1\nFDNAME={name}\n"),
            Some(sock.as_raw_fd()),
        )
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.send(&format!("FDSTOREREMOVE=1\nFDNAME={name}\n"), None)
    }

    /// One `sd_notify` message, with a descriptor as `SCM_RIGHTS`: systemd keeps its own copy.
    fn send(&self, msg: &str, fd: Option<RawFd>) -> io::Result<()> {
        use nix::sys::socket::{
            sendmsg, socket, AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType,
        };
        let Some(path) = &self.notify else {
            return Ok(());
        };
        let addr = notify_addr(path)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = SockFlag::SOCK_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = SockFlag::empty();
        let sock = socket(AddressFamily::Unix, SockType::Datagram, flags, None)?;
        let fds = fd.map(|f| [f]);
        let cmsgs: Vec<ControlMessage> = fds.iter().map(|f| ControlMessage::ScmRights(f)).collect();
        sendmsg(
            sock.as_raw_fd(),
            &[IoSlice::new(msg.as_bytes())],
            &cmsgs,
            MsgFlags::empty(),
            Some(&addr),
        )
        .map_err(|e| io::Error::other(format!("sd_notify to {path}: {e}")))?;
        Ok(())
    }
}

fn notify_addr(path: &str) -> io::Result<nix::sys::socket::UnixAddr> {
    let bad = |e: nix::Error| io::Error::other(format!("NOTIFY_SOCKET {path}: {e}"));
    match path.strip_prefix('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(name) => nix::sys::socket::UnixAddr::new_abstract(name.as_bytes()).map_err(bad),
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Some(_) => Err(io::Error::other(format!(
            "NOTIFY_SOCKET {path}: abstract sockets are Linux's"
        ))),
        None => nix::sys::socket::UnixAddr::new(path).map_err(bad),
    }
}

/// How long a bind waits for systemd to close a stored socket we asked it to remove.
const STORE_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// `bind`, retried while the address is in use, up to `wait`: the condition is the other
/// holder (systemd's copy of a removed stored socket) closing it.
fn bind_while_released(addr: SocketAddr, wait: std::time::Duration) -> io::Result<Socket> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match bind(addr) {
            Err(e)
                if e.kind() == io::ErrorKind::AddrInUse && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// A new listening socket, as `TcpListener::bind` makes one, with the backlog set.
fn bind(addr: SocketAddr) -> io::Result<Socket> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())
        .map_err(|e| io::Error::new(e.kind(), format!("bind {addr}: {e}")))?;
    sock.listen(BACKLOG)?;
    Ok(sock)
}

/// The descriptors systemd passed, with their names (`sd_listen_fds_with_names`): none unless
/// `LISTEN_PID` is this process, a name `unknown` where `LISTEN_FDNAMES` has none.
fn passed(pid: &str, count: &str, names: &str, me: u32) -> Vec<(String, RawFd)> {
    if pid.parse::<u32>().ok() != Some(me) {
        return vec![];
    }
    let n: RawFd = count.parse().unwrap_or(0);
    let mut names = names.split(':');
    (0..n.max(0))
        .map(|i| {
            let name = names.next().filter(|s| !s.is_empty()).unwrap_or("unknown");
            (name.to_string(), FIRST_FD + i)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    use std::io::{IoSliceMut, Read};
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn passed_descriptors_are_ours_only() {
        assert_eq!(
            passed("42", "3", "api:http:ep_1", 42),
            vec![("api".into(), 3), ("http".into(), 4), ("ep_1".into(), 5)],
            "a colon separates names: an endpoint's name carries none"
        );
        assert_eq!(passed("42", "2", "api", 42)[1], ("unknown".into(), 4));
        assert!(passed("41", "2", "api:http", 42).is_empty());
        assert!(passed("", "2", "api:http", 42).is_empty());
        assert!(passed("42", "x", "", 42).is_empty());
    }

    /// systemd's side of the notification socket: each message and the descriptors it carried.
    struct Notify {
        sock: UnixDatagram,
        path: String,
        _dir: tempfile::TempDir,
    }

    impl Notify {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("notify").display().to_string();
            let sock = UnixDatagram::bind(&path).unwrap();
            sock.set_nonblocking(true).unwrap();
            Self {
                sock,
                path,
                _dir: dir,
            }
        }

        fn messages(&self) -> Vec<(String, Vec<OwnedFd>)> {
            let mut out = vec![];
            loop {
                let mut buf = [0u8; 256];
                let mut cmsg = nix::cmsg_space!([RawFd; 1]);
                let mut iov = [IoSliceMut::new(&mut buf)];
                let Ok(r) = recvmsg::<()>(
                    self.sock.as_raw_fd(),
                    &mut iov,
                    Some(&mut cmsg),
                    MsgFlags::empty(),
                ) else {
                    return out;
                };
                let mut fds = vec![];
                for c in r.cmsgs().unwrap() {
                    if let ControlMessageOwned::ScmRights(f) = c {
                        // SAFETY: received with this message, owned by nothing else.
                        fds.extend(f.into_iter().map(|f| unsafe { OwnedFd::from_raw_fd(f) }));
                    }
                }
                let n = r.bytes;
                out.push((String::from_utf8_lossy(&buf[..n]).into_owned(), fds));
            }
        }
    }

    fn any_port() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    struct CloseProbe {
        addr: SocketAddr,
        peer: std::net::TcpStream,
    }

    impl CloseProbe {
        fn new(addr: SocketAddr) -> Self {
            let peer =
                std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1))
                    .unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            Self { addr, peer }
        }

        fn closed(&mut self) -> bool {
            // An unaccepted connection belongs to this exact listening socket. When
            // its last reference closes, the kernel ends that queued connection;
            // another listener reusing the address cannot keep it alive.
            match self.peer.read(&mut [0u8; 1]) {
                Ok(0) => true,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    true
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    false
                }
                other => panic!("unexpected queued connection result: {other:?}"),
            }
        }
    }

    #[test]
    fn closure_is_observed_on_the_original_socket_after_address_reuse() {
        let old = bind(any_port()).unwrap();
        let addr = old.local_addr().unwrap().as_socket().unwrap();
        let mut probe = CloseProbe::new(addr);
        drop(old);
        // An unrelated listener can take the released address. Its presence must not
        // turn closure of the original socket into a failed lifecycle assertion.
        let _replacement = bind(addr).unwrap();
        assert!(
            probe.closed(),
            "the original socket at {} closed",
            probe.addr
        );
    }

    #[test]
    fn a_retained_listener_keeps_its_queued_connection_open() {
        let old = bind(any_port()).unwrap();
        let mut probe = CloseProbe::new(old.local_addr().unwrap().as_socket().unwrap());
        let retained = old.try_clone().unwrap();
        drop(old);
        probe
            .peer
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        assert!(!probe.closed(), "a retained listener still owns this queue");
        probe
            .peer
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        drop(retained);
        assert!(probe.closed(), "the last listener reference closed");
    }

    #[test]
    fn a_new_listener_is_stored_and_queues_once_its_process_closed_it() {
        let n = Notify::new();
        let l = Listeners::new(vec![], Some(n.path.clone()));
        let ln = l.tcp("api", any_port()).unwrap();
        let addr = ln.local_addr().unwrap();
        let mut msgs = n.messages();
        assert_eq!(msgs.len(), 1);
        let (msg, mut fds) = msgs.remove(0);
        assert_eq!(msg, "FDSTORE=1\nFDNAME=api\n");
        assert_eq!(fds.len(), 1);
        // The process goes; the store's copy stays, and a client is queued, not refused.
        drop(ln);
        let client = std::net::TcpStream::connect(addr).expect("queued by the stored socket");
        // The next process gets the stored socket back and accepts that client.
        let next = Listeners::new(vec![("api".into(), fds.remove(0))], Some(n.path.clone()));
        let ln = next.tcp("api", addr).unwrap();
        assert!(n.messages().is_empty(), "taken back, not stored again");
        let (_, from) = ln.accept().unwrap();
        assert_eq!(from, client.local_addr().unwrap());
    }

    #[test]
    fn a_stored_listener_on_another_address_is_replaced() {
        let n = Notify::new();
        let old = bind(any_port()).unwrap();
        let other = old.local_addr().unwrap().as_socket().unwrap();
        let mut probe = CloseProbe::new(other);
        let l = Listeners::new(vec![("http".into(), old.into())], Some(n.path.clone()));
        // Port zero may legitimately reuse the released address. Keep the returned
        // listener alive: the store messages and original queue prove replacement.
        let _ln = l.tcp("http", any_port()).unwrap();
        let msgs: Vec<String> = n.messages().into_iter().map(|(m, _)| m).collect();
        assert_eq!(
            msgs,
            ["FDSTOREREMOVE=1\nFDNAME=http\n", "FDSTORE=1\nFDNAME=http\n"]
        );
        assert!(probe.closed(), "the original socket at {other} closed");
    }

    #[test]
    fn what_is_not_taken_leaves_the_store() {
        let n = Notify::new();
        let gone = bind(any_port()).unwrap();
        let kept = bind(any_port()).unwrap();
        let kept_addr = kept.local_addr().unwrap().as_socket().unwrap();
        let l = Listeners::new(
            vec![("ep_gone".into(), gone.into()), ("api".into(), kept.into())],
            Some(n.path.clone()),
        );
        l.tcp("api", kept_addr).unwrap();
        assert_eq!(l.release_unused().unwrap(), ["ep_gone"]);
        l.release("ep_2").unwrap();
        let msgs: Vec<String> = n.messages().into_iter().map(|(m, _)| m).collect();
        assert_eq!(
            msgs,
            [
                "FDSTOREREMOVE=1\nFDNAME=ep_gone\n",
                "FDSTOREREMOVE=1\nFDNAME=ep_2\n"
            ]
        );
    }

    #[test]
    fn a_failed_removal_goes_on_with_the_others() {
        let n = Notify::new();
        let (a, b) = (bind(any_port()).unwrap(), bind(any_port()).unwrap());
        let mut probes =
            [&a, &b].map(|sock| CloseProbe::new(sock.local_addr().unwrap().as_socket().unwrap()));
        let l = Listeners::new(
            vec![("ep_a".into(), a.into()), ("ep_b".into(), b.into())],
            Some(n.path.clone()),
        );
        // systemd's socket is gone: every removal fails, and each is still tried.
        std::fs::remove_file(&n.path).unwrap();
        assert!(l.release_unused().is_err());
        assert!(l.inherited.lock().unwrap().is_empty());
        for probe in &mut probes {
            assert!(
                probe.closed(),
                "the original socket at {} closed",
                probe.addr
            );
        }
    }

    #[test]
    fn a_retired_socket_is_kept_for_exact_withdrawal_not_generic_sweep() {
        let n = Notify::new();
        let held = bind(any_port()).unwrap();
        let addr = held.local_addr().unwrap().as_socket().unwrap();
        let unused = bind(any_port()).unwrap();
        let listeners = Listeners::new(
            vec![
                ("ep_held".into(), held.into()),
                ("ep_gone".into(), unused.into()),
            ],
            Some(n.path.clone()),
        );
        assert_eq!(
            listeners
                .release_unused_except(|name| name == "ep_held")
                .unwrap(),
            ["ep_gone"]
        );
        assert_eq!(bind(addr).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            n.messages().into_iter().map(|(m, _)| m).collect::<Vec<_>>(),
            ["FDSTOREREMOVE=1\nFDNAME=ep_gone\n"]
        );
        let probe = listeners.hold_released_tcp("ep_held", addr).unwrap();
        assert_eq!(probe.local_addr().unwrap(), addr);
        assert_eq!(
            n.messages().into_iter().map(|(m, _)| m).collect::<Vec<_>>(),
            ["FDSTOREREMOVE=1\nFDNAME=ep_held\n"]
        );
    }

    #[test]
    fn without_systemd_a_listener_is_only_bound() {
        let l = Listeners::none();
        let ln = l.tcp("api", any_port()).unwrap();
        let addr = ln.local_addr().unwrap();
        let mut probe = CloseProbe::new(addr);
        drop(ln);
        assert!(probe.closed(), "the original socket at {addr} closed");
        assert!(l.release_unused().unwrap().is_empty());
    }

    #[test]
    fn a_bind_waits_for_the_removed_stored_socket_to_close() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = held.local_addr().unwrap();
        assert!(bind_while_released(addr, std::time::Duration::from_millis(100)).is_err());
        let closer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(held);
        });
        bind_while_released(addr, std::time::Duration::from_secs(5)).unwrap();
        closer.join().unwrap();
    }

    #[test]
    fn exact_withdrawal_waits_for_exclusive_reuse_and_does_not_store_the_probe() {
        let n = Notify::new();
        let original = bind(any_port()).unwrap();
        let addr = original.local_addr().unwrap().as_socket().unwrap();
        let retained = original.try_clone().unwrap();
        let listeners = Listeners::new(
            vec![("ep_old".into(), original.into())],
            Some(n.path.clone()),
        );
        assert_eq!(
            listeners
                .hold_released_tcp("ep_old", any_port())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(n.messages().is_empty());
        assert_eq!(
            listeners
                .hold_released_tcp("ep_old", addr)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        drop(retained);

        let probe = listeners.hold_released_tcp("ep_old", addr).unwrap();
        assert_eq!(probe.local_addr().unwrap(), addr);
        assert_eq!(bind(addr).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let mut queued = CloseProbe::new(addr);
        drop(probe);
        let _next = bind(addr).unwrap();
        assert!(queued.closed());
        let messages: Vec<_> = n.messages().into_iter().map(|(m, _)| m).collect();
        assert_eq!(
            messages,
            [
                "FDSTOREREMOVE=1\nFDNAME=ep_old\n",
                "FDSTOREREMOVE=1\nFDNAME=ep_old\n"
            ]
        );
    }

    #[test]
    fn an_unbound_port_probe_drops_queued_connections_before_reuse() {
        let old = bind(any_port()).unwrap();
        let addr = old.local_addr().unwrap().as_socket().unwrap();
        assert_eq!(
            Listeners::hold_unbound_tcp(addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(old);
        let probe = Listeners::hold_unbound_tcp(addr).unwrap();
        let mut queued = CloseProbe::new(addr);
        drop(probe);
        let replacement = bind(addr).unwrap();
        replacement.set_nonblocking(true).unwrap();
        assert_eq!(
            replacement.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(queued.closed());
    }

    #[test]
    fn withdrawal_does_not_remove_a_stored_listener_on_a_different_address() {
        let n = Notify::new();
        let old = bind(any_port()).unwrap();
        let old_addr = old.local_addr().unwrap().as_socket().unwrap();
        let other = bind(any_port()).unwrap();
        let other_addr = other.local_addr().unwrap().as_socket().unwrap();
        drop(other);
        let listeners = Listeners::new(vec![("ep_old".into(), old.into())], Some(n.path.clone()));
        assert_eq!(
            listeners
                .hold_released_tcp("ep_old", other_addr)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(n.messages().is_empty());
        assert_eq!(bind(old_addr).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            listeners
                .tcp("ep_old", old_addr)
                .unwrap()
                .local_addr()
                .unwrap(),
            old_addr
        );
    }
}
