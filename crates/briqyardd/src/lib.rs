//! The daemon's modules, a library so that the fuzz targets (`fuzz/`, ADR 0033) reach what
//! parses bytes from guests, registries and the public; `main.rs` is the daemon.

pub mod api;
pub mod assignment_compatibility;
pub mod conditions;
pub mod config;
pub mod console;
pub mod events;
#[cfg(target_os = "linux")]
pub mod execution_custody;
pub mod fc;
pub mod guestc;
pub mod heartbeat;
mod host_cpu;
pub mod host_health;
mod host_process;
pub mod image;
pub mod ingress;
pub mod machine;
pub mod metrics;
pub mod netw;
pub mod poolkey;
mod profile;
pub mod session;
pub mod store;
pub mod tls;
pub mod usage;
pub mod zfs;

use briqyard_objstore as objstore;

/// A test binary ends with its parent, and in bounded time (briqyard-testing).
#[cfg(test)]
#[ctor::ctor(unsafe)]
fn exit_with_parent() {
    briqyard_testing::exit_with_parent();
}
