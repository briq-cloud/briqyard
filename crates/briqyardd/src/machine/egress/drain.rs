//! Conntrack socket membership and incremental collection (ADR 0161).

use crate::netw::conntrack::events::{self, NewFlow, Socket};
use std::future::Future;
use std::io;
use std::pin::pin;
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

const BUFFER: usize = 64 * 1024;
const READS_PER_BATCH: usize = 32;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) trait FlowIo: Send {
    fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
    fn recv_ready(&mut self, bytes: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

impl FlowIo for Socket {
    fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        Socket::recv(self, bytes)
    }

    async fn recv_ready(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        Socket::recv_ready(self, bytes).await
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

pub(super) struct Connection<I = Socket> {
    join: fn() -> io::Result<I>,
    socket: Option<I>,
    cut_empty: bool,
    retry_at: Instant,
    retry_delay: Duration,
}

impl Connection<Socket> {
    pub(super) fn host(now: Instant) -> Self {
        Self::new(Socket::join, now)
    }
}

impl<I: FlowIo> Connection<I> {
    fn new(join: fn() -> io::Result<I>, now: Instant) -> Self {
        Self {
            join,
            socket: None,
            cut_empty: false,
            retry_at: now,
            retry_delay: Duration::from_secs(1),
        }
    }

    fn failed(&mut self, now: Instant) {
        self.socket = None;
        self.retry_at = now + self.retry_delay;
        self.retry_delay = (self.retry_delay * 2).min(Duration::from_secs(30));
    }

    fn reconnect(&mut self, now: Instant) -> bool {
        match (self.join)() {
            Ok(socket) => {
                self.socket = Some(socket);
                self.retry_delay = Duration::from_secs(1);
                true
            }
            Err(error) => {
                tracing::warn!(err = %error, "egress conntrack subscription failed");
                self.failed(now);
                false
            }
        }
    }

    pub(super) async fn initialize(&mut self, mut on_up: impl FnMut(bool) + Send) -> u64 {
        on_up(self.reconnect(Instant::now()));
        self.collect_window(Instant::now(), |_| {}, on_up)
            .await
            .overruns
    }

    pub(super) async fn collect_window(
        &mut self,
        deadline: Instant,
        mut on_flow: impl FnMut(NewFlow) + Send,
        mut on_up: impl FnMut(bool) + Send,
    ) -> Boundary {
        let mut whole_window = self.cut_empty;
        self.cut_empty = false;
        let mut overruns = 0;
        let mut reads = 0;
        let mut drain_until = None;
        let mut timer = pin!(sleep_until(deadline));
        let mut bytes = [0u8; BUFFER];
        loop {
            let now = Instant::now();
            if now >= deadline {
                let end = *drain_until.get_or_insert_with(|| now + DRAIN_TIMEOUT);
                if now >= end {
                    break;
                }
            }
            let Some(socket) = self.socket.as_mut() else {
                if drain_until.is_some() {
                    break;
                }
                sleep_until(self.retry_at.min(deadline)).await;
                let now = Instant::now();
                if now < deadline && self.reconnect(now) {
                    on_up(true);
                }
                continue;
            };
            let result = if drain_until.is_some() {
                socket.recv(&mut bytes)
            } else {
                tokio::select! {
                    biased;
                    _ = &mut timer => continue,
                    result = socket.recv_ready(&mut bytes) => result,
                }
            };
            let result = match result {
                Ok(read) if whole_window => events::parse_datagram(&bytes[..read])
                    .map(|flows| flows.into_iter().for_each(&mut on_flow))
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
                Ok(_) => Ok(()),
                Err(error)
                    if drain_until.is_some() && error.kind() == io::ErrorKind::WouldBlock =>
                {
                    self.cut_empty = true;
                    break;
                }
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    overruns += 1;
                    Ok(())
                }
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::warn!(err = %error, "egress conntrack receive failed");
                self.failed(Instant::now());
                on_up(false);
                whole_window = false;
            }
            reads += 1;
            if reads == READS_PER_BATCH {
                reads = 0;
                tokio::task::yield_now().await;
            }
        }
        Boundary {
            overruns,
            reading: if !whole_window {
                SocketReading::None
            } else if !self.cut_empty || overruns > 0 {
                SocketReading::LowerBound
            } else {
                SocketReading::Exact
            },
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
