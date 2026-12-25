//! The gateway's DNS: answers `<name>.internal` for the namespace whose gateway the query came in
//! on, and forwards everything else upstream as raw packets, but only for a source registered
//! as open. A source whose egress policy keeps it inside gets internal answers only (ADR 0015),
//! and one that is not registered gets none: it is dropped, so the resolver fails closed until
//! the daemon has registered the machines. Forwards in flight are bounded per machine, per gateway
//! and in total; a query above a bound is dropped (ADR 0197). Packets are decoded and encoded by
//! hickory-proto (ADR 0033); the names and the policy are ours.

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;

/// How a machine's queries are answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Forwarded upstream.
    Open,
    /// Answered from the namespace's names alone.
    Inside,
}

/// The forwards allowed in flight at once. Each holds one socket.
#[derive(Clone, Copy)]
struct Limits {
    source: usize,
    gateway: usize,
    total: usize,
}

const LIMITS: Limits = Limits {
    source: 128,
    gateway: 256,
    total: 1024,
};

#[derive(Default)]
struct InFlight {
    sources: HashMap<Ipv4Addr, usize>,
    gateways: HashMap<Ipv4Addr, usize>,
    total: usize,
}

/// One forward's place among those in flight, given back when dropped.
struct Slot {
    in_flight: Arc<Mutex<InFlight>>,
    gateway: Ipv4Addr,
    source: Ipv4Addr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        fn release(counts: &mut HashMap<Ipv4Addr, usize>, key: Ipv4Addr) {
            if let Some(n) = counts.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    counts.remove(&key);
                }
            }
        }
        let mut f = self.in_flight.lock().unwrap();
        release(&mut f.sources, self.source);
        release(&mut f.gateways, self.gateway);
        f.total -= 1;
    }
}

#[derive(Clone)]
pub struct Resolver {
    upstream: Arc<Vec<SocketAddr>>,
    /// gateway → name (lowercase, no trailing dot) → address
    names: Arc<RwLock<HashMap<Ipv4Addr, HashMap<String, Ipv4Addr>>>>,
    /// gateway → the registered sources; one that is not here is dropped
    sources: Arc<RwLock<HashMap<Ipv4Addr, HashMap<Ipv4Addr, Source>>>>,
    listeners: Arc<RwLock<HashMap<Ipv4Addr, tokio::task::JoinHandle<()>>>>,
    limits: Limits,
    in_flight: Arc<Mutex<InFlight>>,
    dropped: Arc<AtomicU64>,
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
            sources: Default::default(),
            listeners: Default::default(),
            limits: LIMITS,
            in_flight: Default::default(),
            dropped: Default::default(),
        }
    }

    /// The queries dropped at a forward limit since the resolver was made.
    pub fn forwards_dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    /// Replaces the names served on a gateway.
    pub fn set(&self, gateway: Ipv4Addr, names: HashMap<String, Ipv4Addr>) {
        let names = names
            .into_iter()
            .map(|(k, v)| (k.to_lowercase().trim_end_matches('.').to_string(), v))
            .collect();
        self.names.write().unwrap().insert(gateway, names);
    }

    /// Registers `source` on `gateway` as `how`, or drops it with `None`.
    pub fn source(&self, gateway: Ipv4Addr, source: Ipv4Addr, how: Option<Source>) {
        let mut all = self.sources.write().unwrap();
        let set = all.entry(gateway).or_default();
        match how {
            Some(how) => {
                set.insert(source, how);
            }
            None => {
                set.remove(&source);
                if set.is_empty() {
                    all.remove(&gateway);
                }
            }
        }
    }

    /// How `source` on `gateway` is answered; `None` if it is not registered.
    pub fn source_of(&self, gateway: Ipv4Addr, source: Ipv4Addr) -> Option<Source> {
        self.sources
            .read()
            .unwrap()
            .get(&gateway)
            .and_then(|s| s.get(&source).copied())
    }

    pub fn unset(&self, gateway: Ipv4Addr) {
        self.names.write().unwrap().remove(&gateway);
        self.sources.write().unwrap().remove(&gateway);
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

    async fn serve(self, gateway: Ipv4Addr, sock: UdpSocket) {
        let sock = Arc::new(sock);
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            let q = buf[..n].to_vec();
            let me = self.clone();
            let sock = sock.clone();
            tokio::spawn(async move {
                let std::net::IpAddr::V4(source) = from.ip() else {
                    return;
                };
                if let Some(resp) = me.answer(gateway, source, &q).await {
                    let _ = sock.send_to(&resp, from).await;
                }
            });
        }
    }

    /// A source outside the gateway's own /24 machine range (.2 to .254) is dropped: another
    /// namespace never reads this one's names or reaches its upstream. Within it,
    /// `<name>.internal` is answered for every source. Any other name is answered NXDOMAIN
    /// for a source kept inside, never forwarded: not REFUSED, which glibc and Go fail at
    /// once on but musl ignores and waits out its timeout (5 s; res_msend.c: "ignore all
    /// other codes such as refusal"), while NXDOMAIN is final for all three. It is forwarded
    /// for an open source only. A source that is not registered is dropped, with no answer, so
    /// that a machine the daemon has not registered yet (a start, an activation) retries
    /// rather than caches a negative answer. A forward above a limit is dropped the same way.
    async fn answer(&self, gateway: Ipv4Addr, source: Ipv4Addr, q: &[u8]) -> Option<Vec<u8>> {
        let octets = source.octets();
        if octets[..3] != gateway.octets()[..3] || !(2..=254).contains(&octets[3]) {
            return None;
        }
        let query = parse_query(q)?;
        let name = query_name(&query);
        let how = self.source_of(gateway, source);
        if how == Some(Source::Inside) || name.ends_with(".internal") {
            let ip = self
                .names
                .read()
                .unwrap()
                .get(&gateway)
                .and_then(|m| m.get(&name).copied());
            return build_answer(&query, ip);
        }
        if how != Some(Source::Open) {
            return None;
        }
        let _slot = self.admit(gateway, source)?;
        self.forward(q).await
    }

    /// A place for one more forward from `source` on `gateway`, or a counted drop.
    fn admit(&self, gateway: Ipv4Addr, source: Ipv4Addr) -> Option<Slot> {
        let mut f = self.in_flight.lock().unwrap();
        if f.total >= self.limits.total
            || f.sources
                .get(&source)
                .is_some_and(|n| *n >= self.limits.source)
            || f.gateways
                .get(&gateway)
                .is_some_and(|n| *n >= self.limits.gateway)
        {
            self.dropped.fetch_add(1, Relaxed);
            return None;
        }
        *f.sources.entry(source).or_default() += 1;
        *f.gateways.entry(gateway).or_default() += 1;
        f.total += 1;
        Some(Slot {
            in_flight: self.in_flight.clone(),
            gateway,
            source,
        })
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
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;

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

    /// The upstream is a socket that answers every query with the same reply and counts them,
    /// so a forward is seen for what it is.
    async fn counting_upstream() -> (Resolver, Arc<std::sync::atomic::AtomicUsize>) {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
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
        (r, count)
    }

    const GW: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 1);

    #[tokio::test]
    async fn a_source_kept_inside_gets_internal_answers_only() {
        let (r, forwarded) = counting_upstream().await;
        let (kept, open) = (Ipv4Addr::new(10, 64, 1, 3), Ipv4Addr::new(10, 64, 1, 4));
        let db = Ipv4Addr::new(10, 64, 1, 2);
        r.set(GW, HashMap::from([("db.internal".to_string(), db)]));
        r.source(GW, kept, Some(Source::Inside));
        r.source(GW, open, Some(Source::Open));
        let outside = query("example.com", 1);
        let from_open = r.answer(GW, open, &outside).await.unwrap();
        assert!(
            from_open.ends_with(b"upstream"),
            "an open source is forwarded"
        );
        let from_kept = r.answer(GW, kept, &outside).await.unwrap();
        assert_eq!(from_kept[3] & 0x0F, 3, "NXDOMAIN");
        assert!(!from_kept.ends_with(b"upstream"));
        let inside = r.answer(GW, kept, &query("db.internal", 1)).await.unwrap();
        assert_eq!(&inside[inside.len() - 4..], &db.octets());
        // Only on its own gateway: another gateway has not registered it.
        let other_gw = Ipv4Addr::new(10, 64, 2, 1);
        assert!(r.answer(other_gw, kept, &outside).await.is_none());
        // Until it is registered otherwise, or dropped.
        r.source(GW, kept, Some(Source::Open));
        assert!(r
            .answer(GW, kept, &outside)
            .await
            .unwrap()
            .ends_with(b"upstream"));
        r.source(GW, kept, None);
        assert!(r.answer(GW, kept, &outside).await.is_none());
        r.source(GW, open, None);
        assert!(r.sources.read().unwrap().is_empty());
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A daemon that starts serves every gateway before it has registered the machines, and
    /// guests keep running through a handover: a source the resolver does not know, whatever
    /// the old tables held for it, is never forwarded. Internal names are still answered.
    #[tokio::test]
    async fn an_unregistered_source_is_never_forwarded() {
        let (r, forwarded) = counting_upstream().await;
        let db = Ipv4Addr::new(10, 64, 1, 2);
        r.set(GW, HashMap::from([("db.internal".to_string(), db)]));
        let unknown = Ipv4Addr::new(10, 64, 1, 9);
        assert!(r
            .answer(GW, unknown, &query("example.com", 1))
            .await
            .is_none());
        let inside = r
            .answer(GW, unknown, &query("db.internal", 1))
            .await
            .unwrap();
        assert_eq!(&inside[inside.len() - 4..], &db.octets());
        let missing = r
            .answer(GW, unknown, &query("no.internal", 1))
            .await
            .unwrap();
        assert_eq!(missing[3] & 0x0F, 3, "NXDOMAIN");
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Only a machine of the gateway's own /24 is answered: another namespace's address, the
    /// network, the gateway's own address and the broadcast are dropped whatever they ask, and
    /// nothing is forwarded for them.
    #[tokio::test]
    async fn a_gateway_rejects_foreign_and_non_machine_sources() {
        let (r, forwarded) = counting_upstream().await;
        let first = GW;
        let second = Ipv4Addr::new(10, 64, 2, 1);
        for gateway in [first, second] {
            let mut ip = gateway.octets();
            ip[3] = 2;
            r.set(
                gateway,
                HashMap::from([("db.internal".to_string(), Ipv4Addr::from(ip))]),
            );
            for (host, how) in [(3, Source::Inside), (4, Source::Open), (254, Source::Open)] {
                ip[3] = host;
                r.source(gateway, Ipv4Addr::from(ip), Some(how));
            }
        }
        // A registration on the wrong gateway does not make a foreign source local.
        r.source(first, Ipv4Addr::new(10, 64, 2, 9), Some(Source::Open));
        let outside = query("example.com", 1);
        let inside = query("db.internal", 1);
        for (gateway, source) in [
            (first, Ipv4Addr::new(10, 64, 2, 3)),
            (first, Ipv4Addr::new(10, 64, 2, 4)),
            (first, Ipv4Addr::new(10, 64, 2, 9)),
            (second, Ipv4Addr::new(10, 64, 1, 3)),
            (second, Ipv4Addr::new(10, 64, 1, 4)),
            (first, Ipv4Addr::new(10, 64, 1, 0)),
            (first, Ipv4Addr::new(10, 64, 1, 1)),
            (first, Ipv4Addr::new(10, 64, 1, 255)),
            (first, Ipv4Addr::UNSPECIFIED),
            (first, Ipv4Addr::LOCALHOST),
        ] {
            for question in [&outside, &inside] {
                assert!(
                    r.answer(gateway, source, question).await.is_none(),
                    "gateway {gateway} answered source {source}"
                );
            }
        }
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
        for gateway in [first, second] {
            let mut ip = gateway.octets();
            for host in [4, 254] {
                ip[3] = host;
                assert!(r
                    .answer(gateway, Ipv4Addr::from(ip), &outside)
                    .await
                    .unwrap()
                    .ends_with(b"upstream"));
            }
            ip[3] = 3;
            let kept = r
                .answer(gateway, Ipv4Addr::from(ip), &outside)
                .await
                .unwrap();
            assert_eq!(kept[3] & 0x0F, 3, "NXDOMAIN");
            let internal = r
                .answer(gateway, Ipv4Addr::from(ip), &inside)
                .await
                .unwrap();
            ip[3] = 2;
            assert_eq!(&internal[internal.len() - 4..], &ip);
        }
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    /// The queries an upstream holds, each with where to answer it.
    type Held = mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>;

    /// An upstream that answers `example.com` at once and holds every other query for the test.
    async fn holding_upstream() -> (Resolver, Arc<UdpSocket>, Held) {
        let up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let r = Resolver::new(&[up.local_addr().unwrap().to_string()]);
        let (tx, held) = mpsc::unbounded_channel();
        let sock = up.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if query_name(&parse_query(&buf[..n]).unwrap()) == "example.com" {
                    let _ = sock.send_to(&buf[..n], from).await;
                } else {
                    let _ = tx.send((buf[..n].to_vec(), from));
                }
            }
        });
        (r, up, held)
    }

    type Lookups = Vec<JoinHandle<Option<Vec<u8>>>>;

    /// Starts `n` lookups from `source` of a name the upstream holds.
    fn lookups(r: &Resolver, gateway: Ipv4Addr, source: Ipv4Addr, n: usize) -> Lookups {
        r.source(gateway, source, Some(Source::Open));
        (0..n)
            .map(|_| {
                let r = r.clone();
                tokio::spawn(async move {
                    r.answer(gateway, source, &query("held.example.com", 1))
                        .await
                })
            })
            .collect()
    }

    async fn arrived(held: &mut Held, n: usize) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut got = Vec::new();
        for _ in 0..n {
            let q = tokio::time::timeout(Duration::from_secs(3), held.recv())
                .await
                .expect("a forward reaches the upstream");
            got.push(q.unwrap());
        }
        got
    }

    /// Puts a machine's whole limit in flight, a few at a time so that the upstream's receive
    /// buffer loses none.
    async fn fill(
        r: &Resolver,
        held: &mut Held,
        source: Ipv4Addr,
    ) -> (Lookups, Vec<(Vec<u8>, SocketAddr)>) {
        let (mut started, mut queries) = (Vec::new(), Vec::new());
        while started.len() < LIMITS.source {
            let n = 32.min(LIMITS.source - started.len());
            started.extend(lookups(r, GW, source, n));
            queries.extend(arrived(held, n).await);
        }
        (started, queries)
    }

    /// The sockets this process holds connected to `upstream`, on loopback.
    #[cfg(target_os = "linux")]
    fn open_to(upstream: &UdpSocket) -> usize {
        let remote = format!("0100007F:{:04X}", upstream.local_addr().unwrap().port());
        std::fs::read_to_string("/proc/self/net/udp")
            .unwrap()
            .lines()
            .filter(|l| l.split_whitespace().nth(2) == Some(remote.as_str()))
            .count()
    }

    #[tokio::test]
    async fn a_machine_at_its_limit_does_not_stop_anothers_lookups() {
        let (r, _upstream, mut held) = holding_upstream().await;
        let busy = Ipv4Addr::new(10, 64, 1, 2);
        let other = Ipv4Addr::new(10, 64, 1, 3);
        let (waiting, _) = fill(&r, &mut held, busy).await;
        for _ in 0..50 {
            assert!(r.answer(GW, busy, &query("example.com", 1)).await.is_none());
        }
        assert_eq!(r.forwards_dropped(), 50);
        r.source(GW, other, Some(Source::Open));
        assert!(r
            .answer(GW, other, &query("example.com", 1))
            .await
            .is_some());
        assert_eq!(r.forwards_dropped(), 50);
        waiting.iter().for_each(JoinHandle::abort);
    }

    /// With an upstream that never answers, each limit holds, so the open sockets do too, and
    /// a forward that gives up makes room again.
    #[tokio::test]
    async fn forwards_and_their_sockets_stay_bounded() {
        let (mut r, _upstream, mut held) = holding_upstream().await;
        r.limits = Limits {
            source: 2,
            gateway: 3,
            total: 4,
        };
        let first = Ipv4Addr::new(10, 64, 1, 2);
        let second = Ipv4Addr::new(10, 64, 2, 1);
        let mut waiting = lookups(&r, GW, first, 5);
        arrived(&mut held, 2).await; // the machine's limit
        waiting.extend(lookups(&r, GW, Ipv4Addr::new(10, 64, 1, 3), 5));
        arrived(&mut held, 1).await; // the gateway's
        waiting.extend(lookups(&r, second, Ipv4Addr::new(10, 64, 2, 2), 5));
        arrived(&mut held, 1).await; // the total
        tokio::time::timeout(Duration::from_secs(3), async {
            while r.forwards_dropped() < 11 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("what is above a limit is dropped");
        assert_eq!(r.in_flight.lock().unwrap().total, 4);
        #[cfg(target_os = "linux")]
        assert_eq!(open_to(&_upstream), 4);
        for lookup in waiting {
            assert!(lookup.await.unwrap().is_none());
        }
        assert_eq!(r.forwards_dropped(), 11);
        #[cfg(target_os = "linux")]
        assert_eq!(open_to(&_upstream), 0);
        {
            let f = r.in_flight.lock().unwrap();
            assert!(f.total == 0 && f.sources.is_empty() && f.gateways.is_empty());
        }
        assert!(r
            .answer(GW, first, &query("example.com", 1))
            .await
            .is_some());
    }

    /// Two machines of a namespace, each with as many lookups in flight as its limit: the
    /// upstream answers only once it holds them all, and every one gets its answer.
    #[tokio::test]
    async fn parallel_lookups_within_the_limits_lose_nothing() {
        let (r, upstream, mut held) = holding_upstream().await;
        let (mut waiting, mut queries) = (Vec::new(), Vec::new());
        for host in [2, 3] {
            let (w, q) = fill(&r, &mut held, Ipv4Addr::new(10, 64, 1, host)).await;
            waiting.extend(w);
            queries.extend(q);
        }
        for (q, from) in queries {
            upstream.send_to(&q, from).await.unwrap();
        }
        for lookup in waiting {
            assert!(lookup.await.unwrap().is_some());
        }
        assert_eq!(r.forwards_dropped(), 0);
    }

    /// A query that reached the socket under the old tables, from a source the new ones omit,
    /// is judged by the registration when it is handled: it is dropped, however long it was
    /// queued; a source registered open meanwhile is forwarded.
    #[tokio::test]
    async fn a_queued_query_is_judged_by_its_source_when_handled() {
        let (r, forwarded) = counting_upstream().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = sock.local_addr().unwrap();
        // The gateway's own /24 on loopback: the socket at .1, the guest a machine at .2.
        let gw = Ipv4Addr::LOCALHOST;
        let guest = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let guest_ip = Ipv4Addr::new(127, 0, 0, 2);
        let queued = query("queued.example.com", 1);
        guest.send_to(&queued, at).await.unwrap();
        tokio::spawn(r.clone().serve(gw, sock));
        let mut buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), guest.recv_from(&mut buf))
                .await
                .is_err(),
            "no answer for an unregistered source"
        );
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
        r.source(gw, guest_ip, Some(Source::Open));
        guest.send_to(&queued, at).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), guest.recv_from(&mut buf))
            .await
            .expect("an open source is answered")
            .unwrap();
        assert!(buf[..n].ends_with(b"upstream"));
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
