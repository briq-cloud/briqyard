//! The gateway's DNS: answers `<name>.internal` for the namespace whose gateway the query came in
//! on, and forwards everything else upstream as raw packets, except for the sources whose
//! egress policy keeps them inside (ADR 0015): they get internal answers only. Packets are
//! decoded and encoded by hickory-proto (ADR 0033); the names and the policy are ours.

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;

#[derive(Clone)]
pub struct Resolver {
    upstream: Arc<Vec<SocketAddr>>,
    /// gateway → name (lowercase, no trailing dot) → address
    names: Arc<RwLock<HashMap<Ipv4Addr, HashMap<String, Ipv4Addr>>>>,
    /// gateway → the sources answered from `names` alone
    internal_only: Arc<RwLock<HashMap<Ipv4Addr, HashSet<Ipv4Addr>>>>,
    listeners: Arc<RwLock<HashMap<Ipv4Addr, tokio::task::JoinHandle<()>>>>,
    /// Whether `internal_only` holds every source the policies keep inside. A resolver starts
    /// without it, and forwards nothing until `restore`.
    restored: Arc<watch::Sender<bool>>,
}

impl Resolver {
    pub fn new(upstream: &[String]) -> Self {
        let mut ups: Vec<SocketAddr> = Vec::new();
        let sources: Vec<String> = if upstream.is_empty() {
            system_upstreams()
        } else {
            upstream.to_vec()
        };
        for u in sources {
            let u = if u.contains(':') {
                u
            } else {
                format!("{u}:53")
            };
            if let Ok(a) = u.parse() {
                ups.push(a);
            }
        }
        if ups.is_empty() {
            ups.push("1.1.1.1:53".parse().unwrap());
        }
        Self {
            upstream: Arc::new(ups),
            names: Default::default(),
            internal_only: Default::default(),
            listeners: Default::default(),
            restored: Arc::new(watch::channel(false).0),
        }
    }

    /// Opens the resolver to forwarding: every source kept inside has been registered, and
    /// the tables that hold them are applied. Each socket first discards what reached it
    /// before (see `serve`).
    pub fn restore(&self) {
        self.restored.send_replace(true);
    }

    /// Replaces the names served on a gateway.
    pub fn set(&self, gateway: Ipv4Addr, names: HashMap<String, Ipv4Addr>) {
        let names = names
            .into_iter()
            .map(|(k, v)| (k.to_lowercase().trim_end_matches('.').to_string(), v))
            .collect();
        self.names.write().unwrap().insert(gateway, names);
    }

    /// Answers `source` on `gateway` from the namespace's names alone; `false` ends that.
    pub fn internal_only(&self, gateway: Ipv4Addr, source: Ipv4Addr, on: bool) {
        let mut all = self.internal_only.write().unwrap();
        let set = all.entry(gateway).or_default();
        if on {
            set.insert(source);
        } else {
            set.remove(&source);
            if set.is_empty() {
                all.remove(&gateway);
            }
        }
    }

    #[cfg(test)]
    pub fn is_restored(&self) -> bool {
        *self.restored.borrow()
    }

    /// Whether `internal_only` holds `source` on `gateway`.
    pub fn is_internal_only(&self, gateway: Ipv4Addr, source: Ipv4Addr) -> bool {
        self.internal_only
            .read()
            .unwrap()
            .get(&gateway)
            .is_some_and(|s| s.contains(&source))
    }

    pub fn unset(&self, gateway: Ipv4Addr) {
        self.names.write().unwrap().remove(&gateway);
        self.internal_only.write().unwrap().remove(&gateway);
        if let Some(h) = self.listeners.write().unwrap().remove(&gateway) {
            h.abort();
        }
    }

    /// Counts `gateway` as served without a socket, for tests of code that plumbs namespaces.
    #[cfg(test)]
    pub fn assume_listening(&self, gateway: Ipv4Addr) {
        let idle = tokio::spawn(async {});
        self.listeners.write().unwrap().insert(gateway, idle);
    }

    /// Serves DNS on the gateway address. Idempotent per address.
    pub async fn listen(&self, gateway: Ipv4Addr) -> Result<()> {
        if self.listeners.read().unwrap().contains_key(&gateway) {
            return Ok(());
        }
        let sock = UdpSocket::bind(SocketAddr::from((gateway, 53)))
            .await
            .with_context(|| format!("dns on {gateway}:53"))?;
        let me = self.clone();
        let h = tokio::spawn(async move { me.serve(gateway, sock).await });
        self.listeners.write().unwrap().insert(gateway, h);
        Ok(())
    }

    /// A datagram is answered as open only if it reached the socket after `restore`: one that
    /// was sent before, under the tables the start replaces, may come from a source whose
    /// policy those tables held and the new ones do not. So the loop discards what the socket
    /// holds when it first sees the resolver restored (a real read, not tokio's cached
    /// readiness), and stamps every datagram it reads with whether it has done so.
    async fn serve(self, gateway: Ipv4Addr, sock: UdpSocket) {
        let sock = Arc::new(sock);
        let mut buf = vec![0u8; 4096];
        let mut restored = self.restored.subscribe();
        let mut open = false;
        loop {
            if !open && *restored.borrow_and_update() {
                discard_queued(&sock);
                open = true;
            }
            let (n, from) = tokio::select! {
                v = sock.recv_from(&mut buf) => match v {
                    Ok(v) => v,
                    Err(_) => continue,
                },
                _ = restored.changed(), if !open => continue,
            };
            let q = buf[..n].to_vec();
            let me = self.clone();
            let sock = sock.clone();
            tokio::spawn(async move {
                let std::net::IpAddr::V4(source) = from.ip() else {
                    return;
                };
                if let Some(resp) = me.answer_as(gateway, source, &q, open).await {
                    let _ = sock.send_to(&resp, from).await;
                }
            });
        }
    }

    /// `answer_as` as of now, for tests that call it without a socket.
    #[cfg(test)]
    async fn answer(&self, gateway: Ipv4Addr, source: Ipv4Addr, q: &[u8]) -> Option<Vec<u8>> {
        self.answer_as(gateway, source, q, self.is_restored()).await
    }

    /// `open`: whether the resolver was restored when the query reached the socket.
    async fn answer_as(
        &self,
        gateway: Ipv4Addr,
        source: Ipv4Addr,
        q: &[u8],
        open: bool,
    ) -> Option<Vec<u8>> {
        let query = parse_query(q)?;
        let name = query_name(&query);
        // Before `restore` nothing is forwarded, and nothing else is answered: the sources
        // kept inside are not all registered yet. Dropped, not NXDOMAIN, so a source that is
        // not kept inside retries and no negative answer is cached.
        if !open && !name.ends_with(".internal") {
            return None;
        }
        // A source kept inside gets NXDOMAIN for every name the namespace does not have, never
        // a forward. Not REFUSED: glibc and Go fail at once on it, but musl ignores it and
        // waits out its timeout (5 s; res_msend.c: "ignore all other codes such as
        // refusal"), while NXDOMAIN is final for all three.
        if self.is_internal_only(gateway, source) || name.ends_with(".internal") {
            let ip = self
                .names
                .read()
                .unwrap()
                .get(&gateway)
                .and_then(|m| m.get(&name).copied());
            return build_answer(&query, ip);
        }
        self.forward(q).await
    }

    /// Sends the query to each upstream in turn and answers the first reply that is from that
    /// upstream (a connected socket drops any other source) and carries the query's ID; a
    /// datagram with another ID is ignored, so a spoofed one cannot answer in its place.
    async fn forward(&self, q: &[u8]) -> Option<Vec<u8>> {
        let id = q.get(..2)?;
        for up in self.upstream.iter() {
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                continue;
            };
            if sock.connect(up).await.is_err() || sock.send(q).await.is_err() {
                continue;
            }
            let reply = async {
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = sock.recv(&mut buf).await.ok()?;
                    if buf[..n].get(..2) == Some(id) {
                        return Some(buf[..n].to_vec());
                    }
                }
            };
            if let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(4), reply).await {
                return Some(r);
            }
        }
        None
    }
}

/// Reads and drops every datagram the socket holds. A second descriptor of the same socket, so
/// the read is a system call whatever readiness tokio has cached; the socket is already
/// non-blocking, so it ends when the queue is empty.
fn discard_queued(sock: &UdpSocket) {
    let Ok(fd) = sock.as_fd().try_clone_to_owned() else {
        return;
    };
    let sock = std::net::UdpSocket::from(fd);
    let mut buf = [0u8; 4096];
    while sock.recv_from(&mut buf).is_ok() {}
}

fn system_upstreams() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in s.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 && f[0] == "nameserver" && f[1].parse::<Ipv4Addr>().is_ok() {
                out.push(f[1].to_string());
            }
        }
    }
    out.push("1.1.1.1".into());
    out
}

/// A guest's query, decoded whole by hickory-proto (ADR 0033): anything that does not parse,
/// is not a query or asks nothing is dropped, never forwarded.
pub fn parse_query(q: &[u8]) -> Option<Message> {
    let m = Message::from_vec(q).ok()?;
    (m.metadata.message_type == MessageType::Query && !m.queries.is_empty()).then_some(m)
}

/// The first question's name, lowercase, without the trailing dot.
pub fn query_name(query: &Message) -> String {
    let name = query.queries[0].name().to_lowercase().to_ascii();
    name.trim_end_matches('.').to_string()
}

/// The answer to the first question: the address for A (and ANY) when the name is known,
/// NOERROR with no record for another type of a known name, NXDOMAIN otherwise. TTL 5 s.
pub fn build_answer(query: &Message, ip: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    let question = query.queries[0].clone();
    let mut r = Message::response(query.metadata.id, query.metadata.op_code);
    r.metadata.authoritative = true;
    r.metadata.recursion_desired = query.metadata.recursion_desired;
    r.metadata.recursion_available = true;
    r.metadata.response_code = match ip {
        Some(_) => ResponseCode::NoError,
        None => ResponseCode::NXDomain,
    };
    if let Some(ip) = ip {
        if matches!(question.query_type(), RecordType::A | RecordType::ANY) {
            r.add_answer(Record::from_rdata(
                question.name().clone(),
                5,
                RData::A(A(ip)),
            ));
        }
    }
    r.add_query(question);
    r.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    fn answer_to(q: &[u8], ip: Option<Ipv4Addr>) -> Message {
        let query = parse_query(q).unwrap();
        Message::from_vec(&build_answer(&query, ip).unwrap()).unwrap()
    }

    #[test]
    fn parses_and_answers() {
        let q = query("Db.Internal", 1);
        assert_eq!(query_name(&parse_query(&q).unwrap()), "db.internal");
        let ip = Ipv4Addr::new(10, 64, 0, 2);
        let r = answer_to(&q, Some(ip));
        assert_eq!(r.metadata.id, 0x1234);
        assert_eq!(r.metadata.message_type, MessageType::Response);
        assert!(r.metadata.authoritative && r.metadata.recursion_desired);
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].data, RData::A(A(ip)));
        assert_eq!(r.answers[0].ttl, 5);
        // The question comes back as asked: resolvers that randomise case compare it.
        assert_eq!(r.queries[0].name().to_ascii(), "Db.Internal.");
        assert_eq!(
            answer_to(&q, None).metadata.response_code,
            ResponseCode::NXDomain
        );
        // A known name asked for another type: NOERROR, no record (musl asks A and AAAA).
        let aaaa = answer_to(&query("db.internal", 28), Some(ip));
        assert_eq!(aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(aaaa.answers.is_empty());
        assert_eq!(
            answer_to(&query("db.internal", 255), Some(ip))
                .answers
                .len(),
            1
        );
    }

    #[test]
    fn edns_and_compressed_questions_parse() {
        let mut q = query("db.internal", 1);
        q[11] = 1; // ARCOUNT: an OPT record, as glibc and Go send
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(query_name(&parse_query(&q).unwrap()), "db.internal");
        // Two questions, the second a pointer to the first: only the first is answered.
        let mut q = query("db.internal", 1);
        q[5] = 2;
        q.extend_from_slice(&[0xC0, 12, 0, 28, 0, 1]);
        let r = answer_to(&q, Some(Ipv4Addr::new(10, 64, 0, 2)));
        assert_eq!(r.queries.len(), 1);
    }

    #[test]
    fn what_is_not_a_query_is_dropped() {
        let mut response = query("db.internal", 1);
        response[2] |= 0x80;
        assert!(parse_query(&response).is_none());
        let mut no_question = query("db.internal", 1);
        no_question[5] = 0;
        no_question.truncate(12);
        assert!(parse_query(&no_question).is_none());
    }

    #[tokio::test]
    async fn a_forwarded_answer_must_carry_the_query_id() {
        // The upstream first sends a reply with another ID, then the right one.
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut buf).await {
                let mut wrong = buf[..n].to_vec();
                wrong[0] ^= 0xFF;
                wrong.extend_from_slice(b"wrong");
                let _ = up.send_to(&wrong, from).await;
                let mut right = buf[..n].to_vec();
                right.extend_from_slice(b"right");
                let _ = up.send_to(&right, from).await;
            }
        });
        let reply = r.forward(&query("example.com", 1)).await.unwrap();
        assert!(reply.ends_with(b"right"), "{reply:?}");
    }

    /// Malformed packets from a guest are dropped, and none panics the daemon (release
    /// builds abort on a panic).
    #[test]
    fn malformed_packets_are_dropped() {
        let q = query("db.internal", 1);
        for n in 0..q.len() {
            assert!(parse_query(&q[..n]).is_none(), "truncated at {n}");
        }
        let header = |qd: u16, an: u16| {
            let mut h = vec![0xab, 0xcd, 0x01, 0x00];
            h.extend_from_slice(&qd.to_be_bytes());
            h.extend_from_slice(&an.to_be_bytes());
            h.extend_from_slice(&[0, 0, 0, 0]);
            h
        };
        let long: Vec<u8> = (0..5)
            .flat_map(|_| [vec![63], vec![b'a'; 63]].concat())
            .collect();
        let bad: Vec<Vec<u8>> = vec![
            // A name pointing at itself, two names pointing at each other, a pointer past the end.
            [header(1, 0), vec![0xC0, 12, 0, 1, 0, 1]].concat(),
            [
                header(2, 0),
                vec![0xC0, 18, 0, 1, 0, 1, 0xC0, 12, 0, 1, 0, 1],
            ]
            .concat(),
            [header(1, 0), vec![0xC0, 0xFF, 0, 1, 0, 1]].concat(),
            // A label longer than 63, a name longer than 255.
            [header(1, 0), vec![64], vec![b'a'; 64], vec![0, 0, 1, 0, 1]].concat(),
            [header(1, 0), long, vec![0, 0, 1, 0, 1]].concat(),
            // Counts far beyond what the packet holds, a record longer than the packet.
            [header(0xFFFF, 0), q[12..].to_vec()].concat(),
            [header(1, 0xFFFF), q[12..].to_vec()].concat(),
            [
                header(1, 1),
                q[12..].to_vec(),
                vec![0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0xFF, 0xFF],
            ]
            .concat(),
        ];
        for (i, p) in bad.iter().enumerate() {
            assert!(parse_query(p).is_none(), "packet {i} parsed");
        }
        // Random bytes, and random bytes behind a valid header: dropped or answered, never a panic.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        };
        for i in 0..20_000 {
            let len = 1 + (next() as usize) * 2;
            let mut p: Vec<u8> = (0..len).map(|_| next()).collect();
            if i % 2 == 0 && p.len() > 12 {
                p[..12].copy_from_slice(&header(1, 0));
            }
            if let Some(m) = parse_query(&p) {
                let _ = query_name(&m);
                let _ = build_answer(&m, Some(Ipv4Addr::LOCALHOST));
            }
        }
    }

    #[tokio::test]
    async fn a_source_kept_inside_gets_internal_answers_only() {
        // The upstream is a socket that answers every query with the same reply, so a
        // forward is seen for what it is.
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80;
                resp.extend_from_slice(b"upstream");
                let _ = up.send_to(&resp, from).await;
            }
        });
        let gw = Ipv4Addr::new(10, 64, 1, 1);
        let (kept, open) = (Ipv4Addr::new(10, 64, 1, 3), Ipv4Addr::new(10, 64, 1, 4));
        let db = Ipv4Addr::new(10, 64, 1, 2);
        r.set(gw, HashMap::from([("db.internal".to_string(), db)]));
        r.restore();
        r.internal_only(gw, kept, true);
        let outside = query("example.com", 1);
        let from_open = r.answer(gw, open, &outside).await.unwrap();
        assert!(
            from_open.ends_with(b"upstream"),
            "an open source is forwarded"
        );
        let from_kept = r.answer(gw, kept, &outside).await.unwrap();
        assert_eq!(from_kept[3] & 0x0F, 3, "NXDOMAIN");
        assert!(!from_kept.ends_with(b"upstream"));
        let inside = r.answer(gw, kept, &query("db.internal", 1)).await.unwrap();
        assert_eq!(&inside[inside.len() - 4..], &db.octets());
        // Only on its own gateway, and until it is lifted.
        let other_gw = Ipv4Addr::new(10, 64, 2, 1);
        assert!(r
            .answer(other_gw, kept, &outside)
            .await
            .unwrap()
            .ends_with(b"upstream"));
        r.internal_only(gw, kept, false);
        assert!(r
            .answer(gw, kept, &outside)
            .await
            .unwrap()
            .ends_with(b"upstream"));
        assert!(r.internal_only.read().unwrap().is_empty());
    }

    /// A daemon that starts serves every gateway before its policies have re-registered the
    /// sources kept inside: until `restore`, a name outside the namespace is dropped, never
    /// forwarded and never answered, whoever asks.
    #[tokio::test]
    async fn an_unrestored_resolver_never_forwards() {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        let forwarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = forwarded.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut buf).await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80;
                resp.extend_from_slice(b"upstream");
                let _ = up.send_to(&resp, from).await;
            }
        });
        let gw = Ipv4Addr::new(10, 64, 1, 1);
        let (kept, open) = (Ipv4Addr::new(10, 64, 1, 3), Ipv4Addr::new(10, 64, 1, 4));
        let db = Ipv4Addr::new(10, 64, 1, 2);
        r.set(gw, HashMap::from([("db.internal".to_string(), db)]));
        let outside = query("example.com", 1);
        for source in [kept, open] {
            assert!(r.answer(gw, source, &outside).await.is_none(), "{source}");
            let inside = r
                .answer(gw, source, &query("db.internal", 1))
                .await
                .unwrap();
            assert_eq!(&inside[inside.len() - 4..], &db.octets());
            let unknown = r
                .answer(gw, source, &query("no.internal", 1))
                .await
                .unwrap();
            assert_eq!(unknown[3] & 0x0F, 3, "NXDOMAIN");
        }
        assert_eq!(
            forwarded.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing reached upstream"
        );
        r.internal_only(gw, kept, true);
        r.restore();
        assert_eq!(
            r.answer(gw, kept, &outside).await.unwrap()[3] & 0x0F,
            3,
            "a source kept inside is answered NXDOMAIN"
        );
        assert!(r
            .answer(gw, open, &outside)
            .await
            .unwrap()
            .ends_with(b"upstream"));
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A datagram that reached the socket while the resolver was closed was sent under the
    /// rules the start replaces: it is dropped when the resolver opens, never forwarded.
    #[tokio::test]
    async fn a_query_queued_before_restore_is_never_forwarded() {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        let seen = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let heard = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut buf).await {
                heard.lock().unwrap().push(buf[..n].to_vec());
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80;
                resp.extend_from_slice(b"upstream");
                let _ = up.send_to(&resp, from).await;
            }
        });
        let gw = Ipv4Addr::new(127, 0, 0, 1);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = sock.local_addr().unwrap();
        let guest = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Queued while nothing reads and the resolver is closed, as a guest's query is while
        // the daemon replaces the tables.
        let queued = query("queued.example.com", 1);
        guest.send_to(&queued, at).await.unwrap();
        r.restore();
        tokio::spawn(r.clone().serve(gw, sock));
        // A guest retries: the first copies may land before the loop has opened, and are
        // dropped like the queued one.
        let later = query("later.example.com", 1);
        let mut buf = [0u8; 512];
        let reply = async {
            loop {
                guest.send_to(&later, at).await.unwrap();
                let wait = guest.recv_from(&mut buf);
                if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(100), wait).await
                {
                    return n;
                }
            }
        };
        let n = tokio::time::timeout(Duration::from_secs(5), reply)
            .await
            .expect("a query sent after restore is answered");
        assert!(buf[..n].ends_with(b"upstream"));
        let seen = seen.lock().unwrap();
        assert!(
            !seen.is_empty() && seen.iter().all(|q| *q == later),
            "{seen:?}"
        );
    }
}
