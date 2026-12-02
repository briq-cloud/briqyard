//! Conntrack socket membership and the window-boundary drain rule (ADR 0161).

use super::super::super::netw::conntrack::events::{self, NewFlow, Socket};
#[cfg(test)]
use std::collections::VecDeque;
use std::io;
use std::time::Duration;
use tokio::time::Instant;

const BUFFER: usize = 64 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) trait FlowIo: Send {
    fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
}

impl FlowIo for Socket {
    fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        Socket::recv(self, bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SocketReading {
    Exact,
    LowerBound,
    None,
}

#[derive(Debug)]
pub(super) struct Boundary {
    pub(super) reading: SocketReading,
    pub(super) overruns: u64,
}

type Join = fn() -> io::Result<Box<dyn FlowIo>>;

fn join_host() -> io::Result<Box<dyn FlowIo>> {
    Ok(Box::new(Socket::join()?))
}

pub(super) struct Connection {
    join: Join,
    socket: Option<Box<dyn FlowIo>>,
    whole_window: bool,
    discarding: bool,
    retry_at: Instant,
    retry_delay: Duration,
}

impl Connection {
    pub(super) fn host(now: Instant) -> Self {
        Self::new(join_host, now)
    }

    fn new(join: Join, now: Instant) -> Self {
        Self {
            join,
            socket: None,
            whole_window: false,
            discarding: false,
            retry_at: now,
            retry_delay: Duration::from_secs(1),
        }
    }

    #[cfg(test)]
    fn with_socket(socket: impl FlowIo + 'static, now: Instant) -> Self {
        let mut connection = Self::new(join_host, now);
        connection.socket = Some(Box::new(socket));
        connection.whole_window = true;
        connection
    }

    pub(super) fn up(&self) -> bool {
        self.socket.is_some()
    }

    fn failed(&mut self, now: Instant) {
        self.socket = None;
        self.whole_window = false;
        self.discarding = false;
        self.retry_at = now + self.retry_delay;
        self.retry_delay = (self.retry_delay * 2).min(Duration::from_secs(30));
    }

    pub(super) async fn reconnect(&mut self, now: Instant) -> u64 {
        if self.socket.is_some() || now < self.retry_at {
            return 0;
        }
        match (self.join)() {
            Ok(socket) => {
                self.socket = Some(socket);
                self.retry_delay = Duration::from_secs(1);
                let deadline = Instant::now() + DRAIN_TIMEOUT;
                let mut discard = |_: NewFlow| {};
                match self.drain(&mut discard, deadline).await {
                    Ok((Drained::Empty, overruns)) => {
                        self.whole_window = true;
                        self.discarding = false;
                        overruns
                    }
                    Ok((Drained::Timeout, overruns)) => {
                        self.whole_window = false;
                        self.discarding = true;
                        overruns
                    }
                    Err(error) => {
                        tracing::warn!(err = %error, "egress conntrack drain failed after reconnect");
                        self.failed(Instant::now());
                        0
                    }
                }
            }
            Err(error) => {
                tracing::warn!(err = %error, "egress conntrack subscription failed");
                self.failed(now);
                0
            }
        }
    }

    pub(super) async fn close_window(
        &mut self,
        on_flow: &mut (dyn FnMut(NewFlow) + Send),
    ) -> Boundary {
        let whole = self.whole_window;
        let discarding = self.discarding;
        if self.socket.is_none() {
            return Boundary {
                reading: SocketReading::None,
                overruns: 0,
            };
        }
        let mut discard = |_: NewFlow| {};
        let sink: &mut (dyn FnMut(NewFlow) + Send) =
            if discarding { &mut discard } else { on_flow };
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        let drained = self.drain(sink, deadline).await;
        let (reading, overruns) = match drained {
            Ok((outcome, overruns)) => {
                let reading = if discarding || !whole {
                    SocketReading::None
                } else if overruns > 0 || outcome == Drained::Timeout {
                    SocketReading::LowerBound
                } else {
                    SocketReading::Exact
                };
                if outcome == Drained::Timeout {
                    self.discarding = true;
                    self.whole_window = false;
                } else {
                    // Only this EAGAIN starts fresh evidence. A backlog drained during a
                    // discard window never leaks into that or a later window.
                    self.discarding = false;
                    self.whole_window = true;
                }
                (reading, overruns)
            }
            Err(error) => {
                tracing::warn!(err = %error, "egress conntrack window drain failed");
                self.failed(Instant::now());
                (SocketReading::None, 0)
            }
        };
        Boundary { reading, overruns }
    }

    async fn drain(
        &mut self,
        on_flow: &mut (dyn FnMut(NewFlow) + Send),
        deadline: Instant,
    ) -> io::Result<(Drained, u64)> {
        let mut overruns = 0;
        let mut reads = 0usize;
        let mut bytes = [0u8; BUFFER];
        loop {
            if Instant::now() >= deadline {
                return Ok((Drained::Timeout, overruns));
            }
            let result = self.socket.as_mut().expect("joined").recv(&mut bytes);
            match result {
                Ok(read) => {
                    let flows = events::parse_datagram(&bytes[..read])
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                    for flow in flows {
                        on_flow(flow);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((Drained::Empty, overruns));
                }
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    overruns += 1;
                }
                Err(error) => return Err(error),
            }
            reads += 1;
            if reads == 32 {
                reads = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drained {
    Empty,
    Timeout,
}

#[cfg(test)]
mod tests {
    use super::*;

    enum Read {
        Data(Vec<u8>),
        Empty,
        Overrun,
    }

    struct Mock {
        reads: VecDeque<Read>,
        repeat_data: bool,
    }

    impl Mock {
        fn new(reads: impl IntoIterator<Item = Read>) -> Self {
            Self {
                reads: reads.into_iter().collect(),
                repeat_data: false,
            }
        }

        fn busy(data: Vec<u8>) -> Self {
            Self {
                reads: VecDeque::from([Read::Data(data)]),
                repeat_data: true,
            }
        }
    }

    impl FlowIo for Mock {
        fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            match self.reads.front_mut() {
                Some(Read::Data(data)) => {
                    let read = data.len();
                    bytes[..read].copy_from_slice(data);
                    if !self.repeat_data {
                        self.reads.pop_front();
                    }
                    Ok(read)
                }
                Some(Read::Empty) => {
                    self.reads.pop_front();
                    Err(io::ErrorKind::WouldBlock.into())
                }
                Some(Read::Overrun) => {
                    self.reads.pop_front();
                    Err(io::Error::from_raw_os_error(libc::ENOBUFS))
                }
                None => Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }

    fn event() -> Vec<u8> {
        let mut bytes = vec![0u8; 20];
        bytes[0..4].copy_from_slice(&20u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&256u16.to_ne_bytes());
        bytes[16] = libc::AF_INET as u8;
        bytes
    }

    #[tokio::test]
    async fn timeout_discards_backlog_until_eagain_without_enobufs() {
        let mut connection = Connection::with_socket(Mock::busy(event()), Instant::now());
        let mut discard = |_| {};
        let first = connection.close_window(&mut discard).await;
        assert_eq!(first.reading, SocketReading::LowerBound);
        assert_eq!(first.overruns, 0);

        connection.socket = Some(Box::new(Mock::new([Read::Data(event()), Read::Empty])));
        connection.discarding = true;
        connection.whole_window = false;
        let second = connection.close_window(&mut discard).await;
        assert_eq!(second.reading, SocketReading::None);
        assert!(connection.whole_window);

        connection.socket = Some(Box::new(Mock::new([Read::Empty])));
        let third = connection.close_window(&mut discard).await;
        assert_eq!(third.reading, SocketReading::Exact);
    }

    #[tokio::test]
    async fn overrun_is_a_lower_bound_and_quiet_windows_are_exact() {
        let mut connection = Connection::with_socket(
            Mock::new([Read::Overrun, Read::Data(event()), Read::Empty]),
            Instant::now(),
        );
        let mut discard = |_| {};
        let first = connection.close_window(&mut discard).await;
        assert_eq!(first.reading, SocketReading::LowerBound);
        assert_eq!(first.overruns, 1);
        connection.socket = Some(Box::new(Mock::new([Read::Empty])));
        assert_eq!(
            connection.close_window(&mut discard).await.reading,
            SocketReading::Exact
        );
    }
}
