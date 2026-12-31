//! Physical VMM reservation, separate from guest memory and namespace quotas.

use serde::{Deserialize, Serialize};

pub const VMM_OVERHEAD_MB: u32 = 256;

/// The existing per-VMM hard ceiling, also reserved against physical host capacity.
pub fn vmm_memory_mb(guest_mb: u32) -> Option<u32> {
    guest_mb.checked_add(VMM_OVERHEAD_MB)
}

/// The ceiling of a `nested` guest's VMM with room for the page tables the host keeps for the
/// guest's own hypervisor, about a tenth of guest memory (ADR 0213). This release launches none
/// with it; a daemon accepts it on a VMM it adopts.
pub fn nested_vmm_memory_mb(guest_mb: u32) -> Option<u32> {
    vmm_memory_mb(guest_mb)?.checked_add(guest_mb.div_ceil(10))
}

/// The ceiling of any other guest's VMM with room that grows with guest memory, for what the
/// host's kernel keeps of its disks' cached pages (ADR 0215). No release launches with it; a
/// daemon accepts it on a VMM it adopts.
pub fn larger_vmm_memory_mb(guest_mb: u32) -> Option<u32> {
    vmm_memory_mb(guest_mb)?.checked_add(guest_mb.div_ceil(64))
}

/// The ceilings, besides [`vmm_memory_mb`], that a daemon finds healthy on a VMM it adopts:
/// those a later release may launch, so that going back from it degrades nothing (ADR 0213).
/// One is listed here, for its kind of machine, a release before anything launches with it.
pub fn also_accepted_vmm_mb(guest_mb: u32, nested: bool) -> Vec<u32> {
    let ceiling = if nested {
        nested_vmm_memory_mb(guest_mb)
    } else {
        larger_vmm_memory_mb(guest_mb)
    };
    ceiling.into_iter().collect()
}

/// Host accounting semantics. Absence on the wire denotes a legacy host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPolicy {
    pub version: u32,
    pub vmm_overhead_mb: u32,
}

impl MemoryPolicy {
    pub const CURRENT: Self = Self {
        version: 1,
        vmm_overhead_mb: VMM_OVERHEAD_MB,
    };

    /// Unknown policies cannot safely reserve a host's next allocation.
    pub fn reservation(self, guest_mb: u32) -> Option<u32> {
        (self == Self::CURRENT)
            .then(|| vmm_memory_mb(guest_mb))
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_ceiling_is_checked_and_policy_is_explicit() {
        assert_eq!(vmm_memory_mb(128), Some(384));
        assert_eq!(vmm_memory_mb(u32::MAX), None);
        assert_eq!(nested_vmm_memory_mb(128), Some(128 + 256 + 13));
        assert_eq!(nested_vmm_memory_mb(16_384), Some(18_279));
        assert_eq!(nested_vmm_memory_mb(262_144), Some(288_615));
        assert_eq!(nested_vmm_memory_mb(u32::MAX - 256), None);
        assert_eq!(also_accepted_vmm_mb(16_384, true), [18_279]);
        assert_eq!(also_accepted_vmm_mb(16_384, false), [16_896]);
        assert_eq!(also_accepted_vmm_mb(128, false), [128 + 256 + 2]);
        assert!(also_accepted_vmm_mb(u32::MAX - 256, true).is_empty());
        assert!(also_accepted_vmm_mb(u32::MAX - 256, false).is_empty());
        assert_eq!(MemoryPolicy::CURRENT.reservation(2048), Some(2304));
        assert_eq!(
            MemoryPolicy {
                version: 2,
                ..MemoryPolicy::CURRENT
            }
            .reservation(128),
            None
        );
        assert_eq!(
            MemoryPolicy {
                vmm_overhead_mb: 0,
                ..MemoryPolicy::CURRENT
            }
            .reservation(128),
            None
        );
    }
}
