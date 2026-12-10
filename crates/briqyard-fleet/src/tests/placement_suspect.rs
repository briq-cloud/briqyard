//! A host the fleet could not reach is a suspect (ADR 0169): a new namespace prefers another
//! host, and a call to it fails fast instead of waiting on a connection that is gone.

use super::placement_admission::{admit, both, cfg, put_host};
use super::*;
use std::time::{Duration as Wait, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A host that accepts connections and never answers: what a host behind a cut network looks
/// like once its connection is open. With `answer_first`, it answers the first request of each
/// connection and then goes silent, as a pooled keep-alive connection does once its peer is gone.
pub(super) async fn silent_host(answer_first: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut answered = !answer_first;
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                    if !answered && seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        answered = true;
                        let reply = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
                        if conn.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                        seen.clear();
                    }
                }
            });
        }
    });
    url
}

/// A host that answers every request with `{}` after `delay`: a far host on a cold connection.
pub(super) async fn slow_host(delay: Wait) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {
                    tokio::time::sleep(delay).await;
                    let reply = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
                    if conn.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

/// An address nothing listens on: a connection to it is refused at once.
pub(super) async fn refused_host() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

pub(super) fn config() -> config::Config {
    let mut c = cfg();
    c.placement.busy_read_ms = 100;
    c.placement.suspect_read_ms = 100;
    c
}

/// `h1` (the emptier) and `h2` in `bhs`, both last heard of five seconds ago, so an admission
/// reads the host it picks.
pub(super) fn two_hosts(f: &Fleet) {
    put_host(f, "h1", "bhs", 10_000, 1_000);
    put_host(f, "h2", "bhs", 10_000, 5_000);
    let mut reg = f.st.reg.lock().unwrap();
    for id in ["h1", "h2"] {
        reg.hosts.get_mut(id).unwrap().last_seen = Utc::now() - chrono::Duration::seconds(5);
    }
}
pub(super) fn at(f: &Fleet, id: &str, url: String) {
    f.st.reg.lock().unwrap().hosts.get_mut(id).unwrap().url = url;
}
pub(super) fn suspect(f: &Fleet, id: &str) -> bool {
    f.st.reg.lock().unwrap().hosts[id].suspect
}

#[tokio::test]
async fn a_host_that_does_not_answer_the_liveness_read_is_passed_over() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(false).await);
    let started = Instant::now();
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    let took = started.elapsed();
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h2", "{b}");
    assert!(suspect(&f, "h1"));
    assert!(!suspect(&f, "h2"));
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("h2"));
    assert!(
        took >= Wait::from_millis(100) && took < Wait::from_millis(900),
        "bounded by placement.suspect_read_ms: {took:?}"
    );
}

#[tokio::test]
async fn a_host_that_answers_with_any_status_is_not_a_suspect() {
    for (status, body) in [
        (StatusCode::UNAUTHORIZED, json!({"code": "unauthorized"})),
        (StatusCode::SERVICE_UNAVAILABLE, json!({"code": "internal"})),
    ] {
        let (f, ds) = fleet_with_daemons(1).await;
        ds[0]
            .stub
            .status_reply
            .lock()
            .unwrap()
            .replace((status, body));
        f.st.reg
            .lock()
            .unwrap()
            .hosts
            .get_mut("d1")
            .unwrap()
            .last_seen = Utc::now() - chrono::Duration::seconds(5);
        let (s, b) = admit(&f, "ns", "r1", both(&["fsn"])).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(
            f.st.busy_reads.lock().unwrap().len(),
            1,
            "read for {status}"
        );
        assert!(!suspect(&f, "d1"), "{status} is an answer");
    }
}

#[tokio::test]
async fn the_liveness_read_is_given_its_own_bound() {
    // A far host on a cold connection answers after the busy read's bound and within the
    // liveness read's.
    let mut c = config();
    c.placement.busy_read_ms = 100;
    c.placement.suspect_read_ms = 1500;
    let f = fleet(c);
    two_hosts(&f);
    at(&f, "h1", slow_host(Wait::from_millis(400)).await);
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h1", "{b}");
    assert!(!suspect(&f, "h1"));
}

#[tokio::test]
async fn suspect_transitions_are_counted_by_cause() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", refused_host().await);
    admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert!(suspect(&f, "h1"));
    // Marking it again is not a transition.
    f.st.reg.lock().unwrap().mark_suspect("h1", "read");
    let heartbeat = f.st.reg.lock().unwrap().hosts["h1"].clone();
    f.st.reg.lock().unwrap().heartbeat(heartbeat, Utc::now());
    let (_, _, m) = call(&f.st, "GET", "/metrics", "api", None).await;
    for series in [
        r#"briqyard_fleet_host_suspect_transitions_total{to="suspect",cause="read"} 1"#,
        r#"briqyard_fleet_host_suspect_transitions_total{to="clear",cause="heartbeat"} 1"#,
    ] {
        assert!(m.contains(series), "{series}\n{m}");
    }
}

#[tokio::test]
async fn a_host_that_refuses_the_liveness_read_is_passed_over() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", refused_host().await);
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h2", "{b}");
    assert!(suspect(&f, "h1"));
}

#[tokio::test]
async fn every_host_suspect_still_places() {
    let f = fleet(config());
    two_hosts(&f);
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.mark_suspect("h1", "read");
        reg.mark_suspect("h2", "read");
    }
    at(&f, "h1", silent_host(false).await);
    at(&f, "h2", silent_host(false).await);
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["region"], "bhs");
    assert_eq!(b["host"], "h1", "the share decides again: {b}");
}

#[tokio::test]
async fn a_suspect_is_placed_in_when_the_other_host_is_full() {
    let f = fleet(config());
    two_hosts(&f);
    super::placement_admission::fill(&f, "h2");
    f.st.reg.lock().unwrap().mark_suspect("h1", "read");
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h1");
}

#[tokio::test]
async fn a_namespace_already_pinned_is_not_read_for_and_stays() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(false).await);
    f.st.reg.lock().unwrap().pin("ns", "h1");
    let started = Instant::now();
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h1", "{b}");
    assert!(
        started.elapsed() < Wait::from_millis(100),
        "no read: {:?}",
        started.elapsed()
    );
    assert!(f.st.busy_reads.lock().unwrap().is_empty());
    assert!(!suspect(&f, "h1"));
}

#[tokio::test]
async fn a_host_heard_within_the_second_is_not_read() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(false).await);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h1")
        .unwrap()
        .last_seen = Utc::now();
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h1", "{b}");
    assert!(f.st.busy_reads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_burst_reads_a_host_once_a_second() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(false).await);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h2")
        .unwrap()
        .last_seen = Utc::now();
    for i in 0..3 {
        let (s, _) = admit(&f, &format!("ns{i}"), "r1", both(&["bhs"])).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(f.st.busy_reads.lock().unwrap().len(), 1);
}

/// The time a liveness read adds to the admission of a new namespace on a live host.
#[tokio::test]
async fn the_liveness_read_of_a_live_host_adds_little() {
    let (f, _daemons) = fleet_with_daemons(1).await;
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("d1")
        .unwrap()
        .capacity
        .memory_mb = 1_000_000;
    let mut with = Wait::ZERO;
    let mut without = Wait::ZERO;
    const N: u32 = 5;
    for i in 0..N {
        for (read, total) in [(true, &mut with), (false, &mut without)] {
            f.st.busy_reads.lock().unwrap().clear();
            f.st.reg
                .lock()
                .unwrap()
                .hosts
                .get_mut("d1")
                .unwrap()
                .last_seen = Utc::now() - chrono::Duration::seconds(if read { 5 } else { 0 });
            let started = Instant::now();
            let (s, b) = admit(&f, &format!("ns{i}{read}"), "r", both(&["fsn"])).await;
            *total += started.elapsed();
            assert_eq!(s, StatusCode::OK, "{b}");
            assert_eq!(f.st.busy_reads.lock().unwrap().len(), usize::from(read));
        }
    }
    eprintln!(
        "admission: {:?} with a liveness read, {:?} without (mean of {N})",
        with / N,
        without / N
    );
    assert!(with / N < Wait::from_millis(100), "{:?}", with / N);
}

fn index_machine(f: &Fleet, host: &str) {
    f.st.reg
        .lock()
        .unwrap()
        .machines
        .insert("m1".into(), host.into());
}
async fn get_machine(f: &Fleet) -> (StatusCode, Value) {
    let (s, _, text) = call(&f.st, "GET", "/v1/machines/m1", "api", None).await;
    (s, json(&text))
}
use serde_json::{json, Value};

#[tokio::test]
async fn a_forward_that_cannot_connect_marks_the_host_suspect() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", refused_host().await);
    index_machine(&f, "h1");
    let (s, b) = get_machine(&f).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(b["code"], "host_unreachable");
    assert!(suspect(&f, "h1"));
}

#[tokio::test]
async fn a_forward_with_no_answer_in_its_bound_fails_fast_and_marks_the_host_suspect() {
    let mut f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(false).await);
    index_machine(&f, "h1");
    Arc::get_mut(&mut f.st).unwrap().answer_timeout = Wait::from_millis(200);
    let started = Instant::now();
    let (s, b) = get_machine(&f).await;
    let took = started.elapsed();
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(b["code"], "host_unreachable");
    assert!(
        b["error"].as_str().unwrap().contains("no answer within"),
        "{b}"
    );
    assert!(took < Wait::from_secs(2), "{took:?}");
    assert!(suspect(&f, "h1"));
}

#[tokio::test]
async fn a_dead_pooled_connection_fails_within_the_bound_and_an_answer_clears_the_suspicion() {
    let mut f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", silent_host(true).await);
    index_machine(&f, "h1");
    Arc::get_mut(&mut f.st).unwrap().answer_timeout = Wait::from_millis(200);
    f.st.reg.lock().unwrap().mark_suspect("h1", "read");
    // The first call is answered on a connection the pool then keeps.
    let (s, b) = get_machine(&f).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!suspect(&f, "h1"), "an answer clears the suspicion");
    // The second reuses it; its host no longer answers on it.
    let started = Instant::now();
    let (s, b) = get_machine(&f).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(b["code"], "host_unreachable");
    assert!(started.elapsed() < Wait::from_secs(2));
    assert!(suspect(&f, "h1"));
}

#[test]
fn only_a_read_and_a_wait_are_given_a_short_time_to_start_answering() {
    use crate::forward::answer_bound as bound;
    let prompt = Wait::from_secs(30);
    let long = Wait::from_secs(900);
    let post = Method::POST;
    // A read every supported daemon answers from memory.
    assert_eq!(bound(prompt, &Method::GET, "/v1/machines/m1"), prompt);
    assert_eq!(bound(prompt, &Method::GET, "/v1/status"), prompt);
    // A wait declares its own deadline, and gets a margin.
    let wait = |q: &str| bound(prompt, &post, &format!("/v1/machines/m1/wait{q}"));
    assert_eq!(wait("?for=ready&timeout=120"), Wait::from_secs(180));
    assert_eq!(wait("?for=ready"), Wait::from_secs(120));
    // What may run long keeps the long bound: a create (it blocks for the pull and the boot on a
    // host older than ADR 0048), an exec (it first wakes the machine), the rest.
    for (m, p) in [
        (Method::POST, "/v1/machines"),
        (Method::POST, "/v1/machines/m1/exec"),
        (Method::GET, "/v1/machines/m1/files/content?path=/a"),
        (Method::GET, "/v1/machines/m1/logs"),
        (Method::POST, "/v1/machines/m1/stop"),
        (Method::POST, "/v1/machines/m1/snapshots"),
        (Method::POST, "/v1/machines/m1/backups"),
        (Method::PUT, "/v1/machines/m1/files"),
        (Method::DELETE, "/v1/machines/m1"),
    ] {
        assert_eq!(bound(prompt, &m, p), long, "{m} {p}");
    }
}

/// A host that reads a request and drops the connection without answering: what a connection
/// the host's side of which is gone looks like.
async fn dropping_host() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf).await;
            });
        }
    });
    url
}

async fn create_on(f: &Fleet, host: &str) -> (StatusCode, Value) {
    let host = f.st.reg.lock().unwrap().hosts[host].clone();
    let body = serde_json::to_vec(&create_body("ns", "sandbox", 256)).unwrap();
    let resp = crate::forward::forward(
        &f.st,
        &host,
        Method::POST,
        "/v1/machines",
        &HeaderMap::new(),
        Bytes::from(body),
    )
    .await;
    let (parts, body) = resp.into_parts();
    let data = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    (parts.status, json(&String::from_utf8_lossy(&data)))
}

#[tokio::test]
async fn a_create_that_takes_longer_than_a_read_is_given_is_answered_and_the_host_is_no_suspect() {
    let mut f = fleet(config());
    two_hosts(&f);
    // A host older than ADR 0048 answers a create when the machine runs.
    at(&f, "h1", slow_host(Wait::from_secs(1)).await);
    Arc::get_mut(&mut f.st).unwrap().answer_timeout = Wait::from_millis(200);
    let (s, b) = create_on(&f, "h1").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!suspect(&f, "h1"));
}

#[tokio::test]
async fn a_create_on_a_dead_connection_fails_fast_and_marks_the_host_suspect() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", dropping_host().await);
    let started = Instant::now();
    let (s, b) = create_on(&f, "h1").await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(b["code"], "host_unreachable");
    assert!(started.elapsed() < Wait::from_secs(2));
    assert!(suspect(&f, "h1"));
}

/// A host that accepts connections and never reads them: its window closes once its buffers fill.
async fn deaf_host() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = listener.accept().await {
            held.push(conn);
        }
    });
    url
}

/// An upload that never ends, in 1 MiB chunks.
fn endless_upload() -> reqwest::Body {
    use futures::StreamExt as _;
    let chunk = Bytes::from(vec![0u8; 1 << 20]);
    reqwest::Body::wrap_stream(futures::stream::repeat(chunk).map(Ok::<_, std::io::Error>))
}

#[tokio::test]
async fn a_stream_survives_a_peer_that_stops_reading_and_a_control_call_does_not() {
    let control = crate::control_client_builder().build().unwrap();
    let stream = crate::client_builder().build().unwrap();
    let (a, b) = (deaf_host().await, deaf_host().await);
    let control_send = tokio::spawn(async move {
        let started = Instant::now();
        let sent = control.put(a).body(endless_upload()).send().await;
        (sent.err(), started.elapsed())
    });
    let stream_send = tokio::time::timeout(
        Wait::from_secs(15),
        stream.put(b).body(endless_upload()).send(),
    )
    .await;
    assert!(
        stream_send.is_err(),
        "the stream is still waiting on its peer after 15 s"
    );
    let (failed, took) = control_send.await.unwrap();
    let e = failed.expect("written data unacknowledged for 10 s ends it");
    assert!(took < Wait::from_secs(14), "{took:?}");
    // reqwest calls that a timeout; it is the host's fault all the same, and marks it.
    assert!(e.is_timeout() || e.is_request(), "{e:?}");
    assert!(crate::forward::host_fault(&e), "{e:?}");
    let f = fleet(config());
    two_hosts(&f);
    let host = f.st.reg.lock().unwrap().hosts["h1"].clone();
    crate::forward::note_reached(&f.st, &host, Some(&Err(e)));
    assert!(suspect(&f, "h1"));
}

#[tokio::test]
async fn only_what_the_host_did_is_its_fault() {
    use crate::forward::host_fault;
    let client = crate::control_client_builder().build().unwrap();
    // A host that refuses the connection.
    let e = client.get(refused_host().await).send().await.unwrap_err();
    assert!(host_fault(&e), "{e:?}");
    // A caller whose upload failed under a healthy host.
    let body = reqwest::Body::wrap_stream(futures::stream::once(async {
        Err::<Bytes, _>(std::io::Error::other("the caller went away"))
    }));
    let e = client
        .put(slow_host(Wait::ZERO).await)
        .body(body)
        .send()
        .await
        .unwrap_err();
    assert!(!host_fault(&e), "{e:?}");
    // A call cut by the fleet's own cap on it.
    let e = client
        .get(silent_host(false).await)
        .timeout(Wait::from_millis(100))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_timeout() && !host_fault(&e), "{e:?}");
}
