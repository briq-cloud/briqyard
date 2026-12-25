//! Endpoint connections and the machine they reach (ADR 0196). Linux only: the machines'
//! addresses are on loopback, so that a program can answer at them.

use super::*;
use crate::ingress::Ingress;
use std::io::ErrorKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

const RANGE: &str = "127.64.0.0/22";

/// A program at a machine's address: it echoes what it reads, and says how each of its
/// connections ended (`None`: closed in order).
async fn program(ip: &str, port: u16) -> (u16, UnboundedReceiver<Option<ErrorKind>>) {
    let ip: Ipv4Addr = ip.parse().unwrap();
    let listener = TcpListener::bind((ip, port)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ended, ends) = unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let ended = ended.clone();
            tokio::spawn(async move {
                let mut buf = [0; 1024];
                let end = loop {
                    match conn.read(&mut buf).await {
                        Ok(0) => break None,
                        Ok(n) => {
                            if let Err(err) = conn.write_all(&buf[..n]).await {
                                break Some(err.kind());
                            }
                        }
                        Err(err) => break Some(err.kind()),
                    }
                };
                let _ = ended.send(end);
            });
        }
    });
    (port, ends)
}

async fn round_trip(conn: &mut TcpStream, bytes: &[u8]) {
    conn.write_all(bytes).await.unwrap();
    let mut got = vec![0; bytes.len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut got))
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(got, bytes);
}

async fn assert_closed(conn: &mut TcpStream) {
    let read = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut [0; 1]))
        .await
        .expect("still open");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

fn endpoint(h: &Harness, machine: &str, port: u16, protocol: &str) -> api::Endpoint {
    let req = api::CreateEndpointRequest {
        port,
        protocol: protocol.into(),
        ..Default::default()
    };
    h.m.create_endpoint(machine, req).unwrap()
}

/// The ingress with its listeners open for the endpoints there are.
async fn ingress(h: &Harness) -> Ingress {
    let ing = Ingress::new(
        h.m.clone(),
        "127.0.0.1",
        &h.m.inner.cfg.ingress.http,
        Duration::from_secs(5),
        std::sync::Arc::new(briqyard_api::listeners::Listeners::none()),
    );
    ing.start().await.unwrap();
    ing
}

async fn open_tcp(ep: &api::Endpoint) -> TcpStream {
    let mut conn = TcpStream::connect(("127.0.0.1", ep.host_port.unwrap()))
        .await
        .unwrap();
    round_trip(&mut conn, b"ping").await;
    conn
}

/// A request to an HTTP endpoint, `headers` added; the program echoes its head.
async fn open_http(http: &str, ep: &api::Endpoint, headers: &str) -> TcpStream {
    let mut conn = TcpStream::connect(http).await.unwrap();
    let head = format!("GET / HTTP/1.1\r\nHost: {}\r\n{headers}\r\n", ep.host);
    round_trip(&mut conn, head.as_bytes()).await;
    conn
}

const UPGRADE: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\n";

/// How many connections the ingress serves at this instant.
async fn served(ing: &Ingress) -> usize {
    ing.drain(tokio::time::Instant::now()).await
}

#[tokio::test]
async fn a_destroy_closes_the_machines_connections_and_no_others() {
    let h = harness_config(|c| {
        c.network.range = RANGE.into();
        c.ingress.tcp_ports = "39300-39349".into();
        c.ingress.http = "127.0.0.1:39399".into();
    })
    .await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let b = h.m.create_made(h.request("b")).await.unwrap();
    let (a_port, mut a_ends) = program(&a.ip, 0).await;
    let (b_port, mut b_ends) = program(&b.ip, 0).await;
    let a_tcp = endpoint(&h, &a.id, a_port, "tcp");
    let a_http = endpoint(&h, &a.id, a_port, "http");
    let b_tcp = endpoint(&h, &b.id, b_port, "tcp");
    let b_http = endpoint(&h, &b.id, b_port, "http");
    let ing = ingress(&h).await;
    let http = &h.m.inner.cfg.ingress.http;
    let mut gone = [
        open_tcp(&a_tcp).await,
        open_http(http, &a_http, "").await,
        open_http(http, &a_http, UPGRADE).await,
    ];
    let mut kept = [
        open_tcp(&b_tcp).await,
        open_http(http, &b_http, UPGRADE).await,
    ];

    h.m.destroy(&a.id, None).await.unwrap();
    assert_eq!(served(&ing).await, kept.len());

    for conn in &mut gone {
        assert_closed(conn).await;
        // Reset, not closed in order: nothing queued for the machine is sent again.
        assert_eq!(a_ends.recv().await, Some(Some(ErrorKind::ConnectionReset)));
    }
    for conn in &mut kept {
        round_trip(conn, b"still here").await;
    }
    assert!(b_ends.try_recv().is_err());
    open_tcp(&b_tcp).await;
    open_http(http, &b_http, "").await;
}

#[tokio::test]
async fn a_move_and_a_sleep_close_connections_and_the_next_one_reaches_the_machine() {
    let h = harness_config(|c| {
        c.network.range = RANGE.into();
        c.ingress.tcp_ports = "39350-39397".into();
        c.ingress.http = "127.0.0.1:39398".into();
    })
    .await;
    h.ready().await;
    h.namespace("t2");
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let (port, mut ends) = program(&a.ip, 0).await;
    let tcp = endpoint(&h, &a.id, port, "tcp");
    let web = endpoint(&h, &a.id, port, "http");
    let ing = ingress(&h).await;
    let http = &h.m.inner.cfg.ingress.http;
    let mut held = [
        open_tcp(&tcp).await,
        open_http(http, &web, "").await,
        open_http(http, &web, UPGRADE).await,
    ];

    let moved = h.m.move_machine(&a.id, "t2", None).await.unwrap();
    assert_eq!(served(&ing).await, 0);
    for conn in &mut held {
        assert_closed(conn).await;
        assert_eq!(ends.recv().await, Some(Some(ErrorKind::ConnectionReset)));
    }

    let (_, mut ends) = program(&moved.machine.ip, port).await;
    let mut conn = open_tcp(&tcp).await;
    h.m.entry(&a.id).unwrap().rec.lock().unwrap().last_used_at =
        Some(Utc::now() - chrono::Duration::hours(1));
    h.m.tick().await;
    assert_eq!(h.m.get(&a.id).unwrap().stopped_reason, stop::IDLE);
    assert_eq!(served(&ing).await, 0);
    assert_closed(&mut conn).await;
    assert_eq!(ends.recv().await, Some(Some(ErrorKind::ConnectionReset)));

    open_tcp(&tcp).await;
    assert_eq!(h.m.get(&a.id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn published_endpoints_reconnect_after_a_move_and_a_rename() {
    let h = harness_config(|c| {
        c.network.range = RANGE.into();
        c.ingress.tcp_ports = "24800-24849".into();
        c.ingress.http = "127.0.0.1:24850".into();
    })
    .await;
    h.ready().await;
    h.namespace("t2");
    let machine = h.m.create_made(h.request("a")).await.unwrap();
    let (port, mut old_ends) = program(&machine.ip, 0).await;
    let tcp = endpoint(&h, &machine.id, port, "tcp");
    let web = endpoint(&h, &machine.id, port, "http");
    let ing = ingress(&h).await;
    let http = &h.m.inner.cfg.ingress.http;
    let mut old = [open_tcp(&tcp).await, open_http(http, &web, "").await];

    let moved = h.m.move_machine(&machine.id, "t2", None).await.unwrap();
    assert!(moved.restarted);
    assert_ne!(moved.machine.ip, machine.ip);
    let (_, _ends) = program(&moved.machine.ip, port).await;
    drop(open_tcp(&tcp).await);
    drop(open_http(http, &web, "").await);
    for conn in &mut old {
        assert_closed(conn).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), old_ends.recv())
                .await
                .unwrap(),
            Some(Some(ErrorKind::ConnectionReset))
        );
    }

    let renamed = h.m.move_machine(&machine.id, "t3", None).await.unwrap();
    assert!(!renamed.restarted);
    assert_eq!(renamed.machine.ip, moved.machine.ip);
    for ep in [&tcp, &web] {
        assert_eq!(h.m.endpoint(&ep.id).unwrap().namespace, "t3");
    }
    drop(open_tcp(&tcp).await);
    drop(open_http(http, &web, "").await);
    for conn in &mut old {
        assert_closed(conn).await;
    }
    ing.stop_accepting();
}

#[tokio::test]
async fn a_dial_refuses_an_endpoint_withdrawn_while_its_machine_stays_running() {
    let h = harness_config(|c| {
        c.network.range = RANGE.into();
        c.ingress.tcp_ports = "24750-24799".into();
    })
    .await;
    h.ready().await;
    let machine = h.m.create_made(h.request("a")).await.unwrap();
    let tcp = endpoint(&h, &machine.id, 1, "tcp");
    let captured = h.m.endpoint(&tcp.id).unwrap();
    let ing = Ingress::new(
        h.m.clone(),
        "127.0.0.1",
        "",
        Duration::from_secs(5),
        std::sync::Arc::new(briqyard_api::listeners::Listeners::none()),
    );
    let dial = tokio::spawn(async move { ing.dial(&captured).await });
    let entry = h.m.entry(&machine.id).unwrap();
    eventually("dialling", || entry.connections.receiver_count() == 1).await;
    h.m.delete_endpoint(&tcp.id).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), dial)
        .await
        .expect("withdrawal did not end the pending dial")
        .unwrap();
    assert_eq!(
        result.unwrap_err().to_string(),
        "endpoint is no longer published"
    );
    assert_eq!(h.m.get(&machine.id).unwrap().state, state::RUNNING);
    assert_eq!(entry.connections.receiver_count(), 0);
}

#[tokio::test]
async fn a_connection_still_dialling_ends_with_the_move() {
    let h = harness_config(|c| {
        c.network.range = RANGE.into();
        c.ingress.tcp_ports = "39400-39449".into();
    })
    .await;
    h.ready().await;
    h.namespace("t2");
    let a = h.m.create_made(h.request("a")).await.unwrap();
    // Nothing listens on the port: the dial waits for it, and the machine runs again after
    // the move.
    let tcp = endpoint(&h, &a.id, 1, "tcp");
    let ing = ingress(&h).await;
    let mut conn = TcpStream::connect(("127.0.0.1", tcp.host_port.unwrap()))
        .await
        .unwrap();
    let e = h.m.entry(&a.id).unwrap();
    eventually("dialling", || e.connections.receiver_count() == 1).await;

    h.m.move_machine(&a.id, "t2", None).await.unwrap();
    assert_eq!(served(&ing).await, 0);
    assert_closed(&mut conn).await;
}

#[tokio::test]
async fn a_destroy_answers_only_once_every_hold_is_dropped() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let ip: Ipv4Addr = a.ip.parse().unwrap();
    assert!(h.m.hold_address(&a.id, Ipv4Addr::LOCALHOST).is_none());
    let mut held = h.m.hold_address(&a.id, ip).unwrap();
    let (m, id) = (h.m.clone(), a.id.clone());
    let destroy = tokio::spawn(async move { m.destroy(&id, None).await });

    held.changed().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!destroy.is_finished());
    drop(held);
    destroy.await.unwrap().unwrap();
    assert!(h.m.hold_address(&a.id, ip).is_none());
}

#[tokio::test]
async fn a_revoked_machine_admits_no_hold_until_it_is_plugged_in_again() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let ip: Ipv4Addr = a.ip.parse().unwrap();
    // As while an exit settles: off the network, and the record still says it runs.
    h.m.unplug(&a.id, &a.ip).await.unwrap();
    assert_eq!(h.m.get(&a.id).unwrap().state, state::RUNNING);
    assert!(h.m.hold_address(&a.id, ip).is_none());
    h.m.stop(&a.id, Duration::ZERO, false, None).await.unwrap();
    assert!(h.m.hold_address(&a.id, ip).is_none());
    h.m.start(&a.id, None).await.unwrap();
    assert!(h.m.hold_address(&a.id, ip).is_some());
}

#[tokio::test]
async fn a_refused_revocation_still_closes_the_connections() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let ip: Ipv4Addr = a.ip.parse().unwrap();
    let mut held = h.m.hold_address(&a.id, ip).unwrap();
    h.refuse_detach(true);
    let (m, id) = (h.m.clone(), a.id.clone());
    let destroy = tokio::spawn(async move { m.destroy(&id, None).await });

    tokio::time::timeout(Duration::from_secs(5), held.changed())
        .await
        .expect("not signalled")
        .unwrap();
    drop(held);
    assert!(destroy.await.unwrap().is_err());
    assert!(h.m.hold_address(&a.id, ip).is_none());
}

#[tokio::test]
async fn holds_are_signalled_before_the_network_is_revoked() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let held = h.m.hold_address(&a.id, a.ip.parse().unwrap()).unwrap();
    *h.host.pause_network.lock().unwrap() = Some(("detach", a.ip.clone()));
    let (m, id) = (h.m.clone(), a.id.clone());
    let destroy = tokio::spawn(async move { m.destroy(&id, None).await });

    tokio::time::timeout(Duration::from_secs(5), h.host.network_started.notified())
        .await
        .expect("the revocation was not reached");
    assert!(held.has_changed().unwrap());
    drop(held);
    *h.host.pause_network.lock().unwrap() = None;
    h.host.network_release.notify_one();
    destroy.await.unwrap().unwrap();
}
