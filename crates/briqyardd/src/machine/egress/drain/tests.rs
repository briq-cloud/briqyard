use super::*;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use tokio::time::advance;

const PERIOD: Duration = Duration::from_secs(5);

pub(in crate::machine::egress) enum Read {
    Data(Vec<u8>),
    Overrun,
    Disconnect,
}

#[derive(Default)]
pub(in crate::machine::egress) struct Mock {
    reads: VecDeque<(Instant, Read)>,
    repeat_until: Option<Instant>,
}

impl Mock {
    fn new(reads: impl IntoIterator<Item = (Instant, Read)>) -> Self {
        Self {
            reads: reads.into_iter().collect(),
            ..Self::default()
        }
    }

    fn busy(until: Instant) -> Self {
        let mut mock = Self::new([(Instant::now(), flow(7, 1))]);
        mock.repeat_until = Some(until);
        mock
    }
}

impl FlowIo for Mock {
    fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        let Some((_, read)) = self.reads.front().filter(|(at, _)| *at <= now) else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        if self.repeat_until.is_some_and(|until| now >= until) {
            self.reads.pop_front();
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let result = match read {
            Read::Data(data) => {
                bytes[..data.len()].copy_from_slice(data);
                Ok(data.len())
            }
            Read::Overrun => Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            Read::Disconnect => Err(io::ErrorKind::ConnectionReset.into()),
        };
        if self.repeat_until.is_none() {
            self.reads.pop_front();
        }
        result
    }

    async fn recv_ready(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.recv(bytes) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let Some((at, _)) = self.reads.front() else {
                    return std::future::pending().await;
                };
                sleep_until(*at).await;
                self.recv(bytes)
            }
            result => result,
        }
    }
}

pub(in crate::machine::egress) fn with_reads(
    reads: impl IntoIterator<Item = (Instant, Read)>,
) -> Connection<Mock> {
    with_socket(Mock::new(reads))
}

fn with_socket(mock: Mock) -> Connection<Mock> {
    let mut connection = Connection::new(|| panic!("unexpected mock reconnect"), Instant::now());
    connection.socket = Some(mock);
    connection.cut_empty = true;
    connection
}

pub(in crate::machine::egress) fn flow(tag: u32, host: u8) -> Read {
    fn attr(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let len = 4 + value.len();
        bytes.extend_from_slice(&(len as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
    }

    let mut ip = Vec::new();
    attr(&mut ip, 2, &[203, 0, 113, host]);
    let mut protocol = Vec::new();
    attr(&mut protocol, 1, &[6]);
    attr(&mut protocol, 3, &443u16.to_be_bytes());
    let mut tuple = Vec::new();
    attr(&mut tuple, 1, &ip);
    attr(&mut tuple, 2, &protocol);
    let mut bytes = vec![0u8; 20];
    bytes[4..6].copy_from_slice(&256u16.to_ne_bytes());
    bytes[16] = libc::AF_INET as u8;
    attr(&mut bytes, 1, &tuple);
    attr(&mut bytes, 8, &(0x8000_0000 | tag).to_be_bytes());
    let len = (bytes.len() as u32).to_ne_bytes();
    bytes[..4].copy_from_slice(&len);
    Read::Data(bytes)
}

#[tokio::test(start_paused = true)]
async fn early_eagain_parks_and_boundary_batches_count_once() {
    let start = Instant::now();
    let early = start + Duration::from_secs(1);
    let deadline = start + PERIOD;
    let mut connection = with_reads([(early, flow(7, 1)), (deadline, flow(8, 2))]);
    let mut seen = Vec::new();
    let boundary = connection
        .collect_window(
            deadline,
            |flow| seen.push((flow.tag, Instant::now())),
            |_| {},
        )
        .await;
    assert_eq!(seen, [(7, early), (8, deadline)]);
    assert_eq!(boundary.reading, SocketReading::Exact);
    assert_eq!(boundary.overruns, 0);
    let next = connection
        .collect_window(deadline + PERIOD, |_| panic!("datagram read twice"), |_| {})
        .await;
    assert_eq!(next.reading, SocketReading::Exact);
}

#[tokio::test(start_paused = true)]
async fn continuous_readiness_yields_and_late_wake_closes_once() {
    let start = Instant::now();
    let deadline = start + PERIOD;
    let mut connection = with_socket(Mock::busy(deadline));
    let reads = AtomicUsize::new(0);
    let mut active = pin!(connection.collect_window(
        deadline,
        |_| {
            reads.fetch_add(1, Ordering::Relaxed);
        },
        |_| {},
    ));
    poll_fn(|cx| {
        assert!(active.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(reads.load(Ordering::Relaxed), READS_PER_BATCH);
    advance(PERIOD * 3).await;
    let late = active.await;
    assert_eq!(late.reading, SocketReading::Exact);
    assert_eq!(reads.load(Ordering::Relaxed), READS_PER_BATCH);
    assert_eq!(Instant::now(), start + PERIOD * 3);
}

#[tokio::test(start_paused = true)]
async fn timeout_discards_backlog_until_eagain_without_enobufs() {
    let mut connection = with_socket(Mock::busy(Instant::now() + PERIOD));
    let mut seen = Vec::new();
    let first = {
        let mut draining =
            pin!(connection.collect_window(Instant::now(), |flow| seen.push(flow.tag), |_| {},));
        poll_fn(|cx| {
            assert!(draining.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        advance(DRAIN_TIMEOUT).await;
        draining.await
    };
    assert_eq!(first.reading, SocketReading::LowerBound);
    assert_eq!(first.overruns, 0);
    assert_eq!(seen, vec![7; READS_PER_BATCH]);

    let start = Instant::now();
    connection.socket = Some(Mock::new([
        (start, flow(7, 1)),
        (start + PERIOD, flow(7, 2)),
    ]));
    let discard = |_| panic!("discarded backlog reached a window");
    let second = connection
        .collect_window(start + PERIOD, discard, |_| {})
        .await;
    assert_eq!(second.reading, SocketReading::None);
    let third = connection
        .collect_window(start + PERIOD * 2, discard, |_| {})
        .await;
    assert_eq!(third.reading, SocketReading::Exact);
}

#[tokio::test(start_paused = true)]
async fn overrun_is_a_lower_bound_and_quiet_windows_are_exact() {
    let start = Instant::now();
    let mut connection = with_reads([(start, Read::Overrun), (start, flow(7, 1))]);
    let mut seen = Vec::new();
    let first = connection
        .collect_window(start + PERIOD, |flow| seen.push(flow.tag), |_| {})
        .await;
    assert_eq!(seen, [7]);
    assert_eq!(first.reading, SocketReading::LowerBound);
    assert_eq!(first.overruns, 1);
    let quiet = connection
        .collect_window(start + PERIOD * 2, |_| panic!("unexpected flow"), |_| {})
        .await;
    assert_eq!(quiet.reading, SocketReading::Exact);
    assert_eq!(quiet.overruns, 0);
}

#[tokio::test(start_paused = true)]
async fn disconnect_and_rejoin_leave_partial_window_without_evidence() {
    let start = Instant::now();
    let mut connection = with_reads([(start, Read::Overrun), (start, Read::Disconnect)]);
    connection.join = || Ok(Mock::new([(Instant::now(), flow(7, 1))]));
    let mut status = Vec::new();
    let discard = |_| panic!("partial reconnect window delivered a flow");
    let partial = connection
        .collect_window(start + PERIOD, discard, |up| {
            status.push((up, Instant::now()))
        })
        .await;
    assert_eq!(partial.reading, SocketReading::None);
    assert_eq!(partial.overruns, 1);
    assert_eq!(
        status,
        [(false, start), (true, start + Duration::from_secs(1))]
    );
    let quiet = connection
        .collect_window(start + PERIOD * 2, discard, |_| {})
        .await;
    assert_eq!(quiet.reading, SocketReading::Exact);
}
