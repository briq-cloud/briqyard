//! Firecracker: one process per machine, configured over its Unix socket API with a small
//! HTTP/1.1 client of our own (the requests are tiny and the socket is local).

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use briqyard_api::{self as api, guest};
use serde::Serialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::watch;

mod balloon;
mod balloon_metrics;
mod client;
mod clone;
mod cpu_config;
mod incarnation;
mod memory;
mod process;
mod process_proof;
mod recovery;
#[cfg(target_os = "linux")]
mod resuspend;
#[cfg(any(target_os = "linux", test))]
mod retirement;
mod settlement;
#[cfg(test)]
mod tests;
mod vmm;

/// Where a tracked Diff is written, in the machine's directory, until it is published.
pub(crate) const DIFF_SCRATCH: &str = ".resuspend-diff";

pub use balloon::*;
pub use balloon_metrics::*;
pub use client::*;
pub use clone::*;
pub use cpu_config::*;
pub use incarnation::*;
pub use memory::{enforce as enforce_memory, MemoryProtection};
pub use process::*;
#[doc(hidden)]
pub use recovery::RecoveryMachine;
pub use recovery::Startup;
pub use vmm::*;
