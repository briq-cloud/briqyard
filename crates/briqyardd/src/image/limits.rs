//! What bounds one pull and build (ADR 0200): its bytes, its time, and whether anyone still
//! waits for it.

use std::io::{self, Read};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

/// The most a build may take from its turn to the end of its last layer: a mirror's first
/// pull copies the image before answering (up to 10 minutes), and the 20 minutes left hold
/// several GiB on a slow link.
const DEADLINE: Duration = Duration::from_secs(30 * 60);
/// The most a registry may take to name a tag's digest, asked before the pull's turn.
const RESOLVE_DEADLINE: Duration = Duration::from_secs(2 * 60);
/// The most layers of an image; Docker's builder stops at 127.
pub(super) const MAX_LAYERS: usize = 512;
/// The most bytes of an image's config, which is held in memory.
pub(super) const MAX_CONFIG_BYTES: u64 = 8 << 20;
/// What an inode costs besides its bytes, counted for each entry and each directory made.
pub(super) const ENTRY_BYTES: u64 = 4096;
/// The most an archive may spend on one entry's headers, long names included: the archive
/// reader holds them in memory.
const HEADER_BYTES: u64 = 1 << 20;

#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    /// The most one layer may download: the root disk's size.
    pub layer_bytes: u64,
    /// The most an image's layers may download, and may unpack to, all together: twice the
    /// root disk, so that an image that rewrites each of its files once still builds.
    pub total_bytes: u64,
    pub deadline: Duration,
    pub resolve: Duration,
}

impl Limits {
    pub fn for_root(root_gb: u32) -> Self {
        let root = u64::from(root_gb) << 30;
        Self {
            layer_bytes: root,
            total_bytes: 2 * root,
            deadline: DEADLINE,
            resolve: RESOLVE_DEADLINE,
        }
    }
}

/// What a build may still unpack, and whether it was told to stop: the extraction runs on a
/// thread of its own, which nothing else ends.
pub(super) struct Budget {
    limit: u64,
    used: AtomicU64,
    /// What the entry being looked for may still read; `u64::MAX` between two looks.
    headers: AtomicU64,
    pub stop: CancellationToken,
}

impl Budget {
    pub fn new(limit: u64, stop: CancellationToken) -> Self {
        Self {
            limit,
            used: AtomicU64::new(0),
            headers: AtomicU64::new(u64::MAX),
            stop,
        }
    }

    pub fn charge(&self, bytes: u64) -> io::Result<()> {
        if self.stop.is_cancelled() {
            return Err(io::Error::other("the build was stopped"));
        }
        if self
            .used
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes)
            > self.limit
        {
            return Err(io::Error::other("the image is too large"));
        }
        Ok(())
    }

    pub fn exceeded(&self) -> bool {
        self.used.load(Ordering::Relaxed) > self.limit
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Starts the reading of one entry's headers, after `skipped` bytes of the entry before
    /// that are read past unused.
    pub fn headers_begin(&self, skipped: u64) {
        let left = HEADER_BYTES.saturating_add(skipped);
        self.headers.store(left, Ordering::Relaxed);
    }

    pub fn headers_end(&self) {
        self.headers.store(u64::MAX, Ordering::Relaxed);
    }
}

/// A layer's decompressed stream, every byte charged to the budget.
pub(super) struct Metered<'a, R> {
    pub inner: R,
    pub budget: &'a Budget,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.budget.charge(n as u64)?;
        let headers = &self.budget.headers;
        let left = headers.load(Ordering::Relaxed);
        if left != u64::MAX {
            let Some(left) = left.checked_sub(n as u64) else {
                return Err(io::Error::other("an entry's headers are too large"));
            };
            headers.store(left, Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// A writer that refuses to write more than `left` bytes.
pub(super) struct Capped<W> {
    pub inner: W,
    left: u64,
    /// A write was refused: the error the copy ends with is the cap's.
    pub over: bool,
}

impl<W> Capped<W> {
    pub fn new(inner: W, left: u64) -> Self {
        Self {
            inner,
            left,
            over: false,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Capped<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.len() as u64 > self.left {
            self.over = true;
            return Poll::Ready(Err(io::Error::other("too large")));
        }
        let written = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = written {
            self.left -= n as u64;
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
