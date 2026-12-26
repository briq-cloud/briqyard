//! The CPU template every x86_64 guest boots with: no virtualization extensions (ADR 0087),
//! no paravirtual spinlock wake-ups (ADR 0206).

use serde_json::{json, Value};

/// The SVM feature identification leaf (AMD).
const SVM_LEAF: u32 = 0x8000_000A;

/// KVM's paravirtual feature leaf; EAX bit 7 is `KVM_FEATURE_PV_UNHALT`.
const KVM_FEATURES_LEAF: u32 = 0x4000_0001;

/// A Firecracker bitmap, most significant bit first: `x` keeps a bit, `0` clears it.
fn clear(bit: u32) -> String {
    let bits: String = (0..32)
        .rev()
        .map(|i| if i == bit { '0' } else { 'x' })
        .collect();
    format!("0b{bits}")
}

fn registers(leaf: u32, registers: &[(&str, String)]) -> Value {
    json!({
        "leaf": format!("{leaf:#x}"),
        "subleaf": "0x0",
        "flags": 0,
        "modifiers": registers
            .iter()
            .map(|(register, bitmap)| json!({"register": register, "bitmap": bitmap}))
            .collect::<Vec<_>>(),
    })
}

/// No `KVM_FEATURE_PV_UNHALT`: a guest that sees it halts a vCPU that waits for a spinlock, and
/// KVM can lose the wake-up (ADR 0206).
fn no_pv_unhalt() -> Value {
    registers(KVM_FEATURES_LEAF, &[("eax", clear(7))])
}

/// The template of the release before, without ADR 0206.
///
/// VMX (leaf 1, ECX bit 5) and SVM (leaf 0x80000001, ECX bit 2) cleared; the SVM feature
/// leaf zeroed when the host has it. Firecracker refuses a modifier for a leaf that KVM does
/// not list, and KVM lists an extended leaf only up to the host's own limit, so a host
/// without leaf 0x8000000A (every Intel CPU) gets no modifier for it.
fn extensions(host_max_extended_leaf: u32) -> Vec<Value> {
    let mut leaves = vec![
        registers(0x1, &[("ecx", clear(5))]),
        registers(0x8000_0001, &[("ecx", clear(2))]),
    ];
    if host_max_extended_leaf >= SVM_LEAF {
        let zero = format!("0b{}", "0".repeat(32));
        leaves.push(registers(
            SVM_LEAF,
            &["eax", "ebx", "ecx", "edx"].map(|r| (r, zero.clone())),
        ));
    }
    leaves
}

pub fn template(host_max_extended_leaf: u32) -> Value {
    let mut leaves = extensions(host_max_extended_leaf);
    leaves.push(no_pv_unhalt());
    json!({"cpuid_modifiers": leaves})
}

/// The templates of a host.
pub struct Templates {
    /// What its guests boot with.
    pub guest: Value,
    /// The same with the virtualization extensions, for a `nested` class (ADR 0088).
    pub nested: Value,
    /// What its guests booted with before ADR 0206, never sent: a suspended machine that has it
    /// still resumes.
    pub previous: Value,
}

impl Templates {
    fn new(host_max_extended_leaf: u32) -> Self {
        Self {
            guest: template(host_max_extended_leaf),
            nested: json!({"cpuid_modifiers": [no_pv_unhalt()]}),
            previous: json!({"cpuid_modifiers": extensions(host_max_extended_leaf)}),
        }
    }

    pub fn of(&self, virtualization: bool) -> &Value {
        if virtualization {
            &self.nested
        } else {
            &self.guest
        }
    }
}

/// This host's templates; none on aarch64, where a guest has neither EL2 nor KVM's x86 features.
#[cfg(target_arch = "x86_64")]
pub fn host_templates() -> Option<Templates> {
    // `__cpuid` is unsafe up to Rust 1.86 (the crate's minimum is 1.85) and safe after.
    // SAFETY: CPUID is available on every x86_64 CPU.
    #[allow(unused_unsafe)]
    let max = unsafe { std::arch::x86_64::__cpuid(0x8000_0000) }.eax;
    Some(Templates::new(max))
}

#[cfg(not(target_arch = "x86_64"))]
pub fn host_templates() -> Option<Templates> {
    None
}

/// The identity of a template: the SHA-256 of the JSON as sent, `none` without one.
pub fn digest(template: Option<&Value>) -> String {
    use sha2::{Digest, Sha256};
    match template {
        Some(t) => hex::encode(Sha256::digest(t.to_string().as_bytes())),
        None => "none".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(t: &Value) -> Vec<(String, Vec<(String, String)>)> {
        t["cpuid_modifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                (
                    l["leaf"].as_str().unwrap().to_string(),
                    l["modifiers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|m| {
                            (
                                m["register"].as_str().unwrap().to_string(),
                                m["bitmap"].as_str().unwrap().to_string(),
                            )
                        })
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn clears_vmx_svm_and_pv_unhalt_and_nothing_else() {
        let l = leaves(&template(0x8000_0008));
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].0, "0x1");
        // Bit 5 of 32, counted from the most significant: position 26.
        assert_eq!(
            l[0].1,
            [("ecx".into(), "0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx".into())]
        );
        assert_eq!(l[1].0, "0x80000001");
        assert_eq!(
            l[1].1,
            [("ecx".into(), "0bxxxxxxxxxxxxxxxxxxxxxxxxxxxxx0xx".into())]
        );
        assert_eq!(l[2].0, "0x40000001");
        assert_eq!(
            l[2].1,
            [("eax".into(), "0bxxxxxxxxxxxxxxxxxxxxxxxx0xxxxxxx".into())]
        );
        for (_, regs) in &l {
            for (_, bitmap) in regs {
                assert_eq!(bitmap.len(), 2 + 32);
                assert_eq!(bitmap.matches('0').count(), 1 + 1);
            }
        }
    }

    #[test]
    fn svm_leaf_only_where_the_host_has_it() {
        for max in [0x8000_0008, 0x8000_0009] {
            assert_eq!(leaves(&template(max)).len(), 3, "{max:#x}");
        }
        for max in [0x8000_000A, 0x8000_0021, 0x8000_0026] {
            let l = leaves(&template(max));
            assert_eq!(l.len(), 4, "{max:#x}");
            assert_eq!(l[2].0, "0x8000000a");
            let registers: Vec<_> = l[2].1.iter().map(|(r, _)| r.as_str()).collect();
            assert_eq!(registers, ["eax", "ebx", "ecx", "edx"]);
            assert!(l[2]
                .1
                .iter()
                .all(|(_, b)| b == &format!("0b{}", "0".repeat(32))));
        }
    }

    /// The digest a machine suspended by the release before has in its record. It is of the JSON
    /// as that release sent it: a change of a byte would boot those machines cold.
    #[test]
    fn the_previous_template_is_the_one_that_was_sent() {
        for (max, sent) in [
            (
                0x8000_0008,
                "d69003714bb4822ebf6c2d2a6a4805a73e1049bd5dd2d3baae4c874484cba52e",
            ),
            (
                0x8000_0028,
                "0c6fc970608973ca15d2807f540b1cd0c8cd6398effa74364ddb51b543d73831",
            ),
        ] {
            assert_eq!(
                digest(Some(&Templates::new(max).previous)),
                sent,
                "{max:#x}"
            );
        }
    }

    #[test]
    fn a_nested_guest_keeps_the_extensions_and_loses_only_pv_unhalt() {
        let t = Templates::new(0x8000_0028);
        let nested = leaves(t.of(true));
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].0, "0x40000001");
        assert_eq!(leaves(t.of(false)).last(), nested.last());
    }

    #[test]
    fn digest_follows_the_template() {
        let a = template(0x8000_0008);
        let b = template(0x8000_000A);
        assert_eq!(digest(None), "none");
        assert_eq!(digest(Some(&a)), digest(Some(&template(0x8000_0008))));
        assert_ne!(digest(Some(&a)), digest(Some(&b)));
        assert_eq!(digest(Some(&a)).len(), 64);
    }
}
