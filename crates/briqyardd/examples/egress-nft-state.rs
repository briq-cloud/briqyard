#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::Context;
    use briqyardd::netw::nft::{attachment, Ruleset};

    nix::errno::Errno::result(unsafe { libc::unshare(libc::CLONE_NEWNET) })
        .context("create disposable network namespace")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let ip = "10.64.1.2";
            let other_ip = "10.64.1.3";
            let untagged_ip = "10.64.1.4";
            let bridge = "by1";
            let tap = "btnew";
            let old_mark = 0x8000_0029u64;
            let new_mark = 0x8000_002au64;
            let other_mark = 0x8000_002bu64;
            let untagged_old_mark = 0x8000_002cu64;
            Ruleset {
                egress: "uplink".into(),
                range: "10.64.0.0/16".into(),
                allowed_clients: vec![],
                ports: vec!["7420".into()],
                host_ports: vec![],
                pins: vec![],
                members: vec![],
                policies: vec![],
                counted: vec![],
                egress_tags: vec![
                    (ip.into(), 41),
                    (other_ip.into(), 43),
                    (untagged_ip.into(), 44),
                ],
                gated: vec![],
            }
            .apply()
            .await
            .context("load production nft rules")?;
            expect_map(&[
                (ip, old_mark),
                (other_ip, other_mark),
                (untagged_ip, untagged_old_mark),
            ])?;
            expect_counters(&[old_mark, other_mark, untagged_old_mark])?;
            attachment("delete", tap, bridge, ip, None, Some(42))
                .await
                .context("revoke the stale binding")?;
            expect_map(&[(other_ip, other_mark), (untagged_ip, untagged_old_mark)])?;
            expect_counters(&[old_mark, other_mark, untagged_old_mark])?;
            attachment("delete", tap, bridge, ip, None, Some(42))
                .await
                .context("revoke the already-absent binding")?;
            attachment("add", tap, bridge, ip, None, Some(42))
                .await
                .context("bind the reused address")?;
            expect_map(&[
                (ip, new_mark),
                (other_ip, other_mark),
                (untagged_ip, untagged_old_mark),
            ])?;
            expect_counters(&[old_mark, new_mark, other_mark, untagged_old_mark])?;
            attachment("delete", "btuntagged", bridge, untagged_ip, None, None)
                .await
                .context("revoke a stale binding before an untagged attachment")?;
            attachment("add", "btuntagged", bridge, untagged_ip, None, None)
                .await
                .context("bind without an egress tag")?;
            expect_map(&[(ip, new_mark), (other_ip, other_mark)])?;
            expect_counters(&[old_mark, new_mark, other_mark, untagged_old_mark])?;
            attachment("delete", tap, bridge, ip, None, Some(42))
                .await
                .context("revoke the new owner")?;
            expect_map(&[(other_ip, other_mark)])?;
            expect_counters(&[old_mark, other_mark, untagged_old_mark])
        })
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("this fixture requires Linux");
}

#[cfg(target_os = "linux")]
fn read_elements(kind: &str, name: &str) -> anyhow::Result<Vec<serde_json::Value>> {
    use anyhow::{ensure, Context};
    let output = std::process::Command::new("nft")
        .args(["-j", "list", kind, "inet", "briqyard", name])
        .output()
        .with_context(|| format!("read nft {kind} {name}"))?;
    ensure!(
        output.status.success(),
        "nft list {kind} {name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let collection = json["nftables"]
        .as_array()
        .context("missing nftables array")?
        .iter()
        .find_map(|item| item.get(kind))
        .context("missing nft collection")?;
    match collection.get("elem") {
        Some(elements) => Ok(elements
            .as_array()
            .context("invalid element array")?
            .clone()),
        None => Ok(Vec::new()),
    }
}

#[cfg(target_os = "linux")]
fn expect_map(expected: &[(&str, u64)]) -> anyhow::Result<()> {
    let mut actual: Vec<(String, u64)> = serde_json::from_value(serde_json::Value::Array(
        read_elements("map", "egress_tags")?,
    ))?;
    actual.sort_unstable();
    anyhow::ensure!(
        actual
            .iter()
            .map(|(ip, mark)| (ip.as_str(), *mark))
            .eq(expected.iter().copied()),
        "egress_tags: expected {expected:?}, got {actual:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn expect_counters(expected: &[u64]) -> anyhow::Result<()> {
    use anyhow::Context;
    for name in ["egress_new_flows", "egress_packets"] {
        let mut actual = read_elements("set", name)?
            .into_iter()
            .map(|element| {
                element["elem"]["val"]
                    .as_u64()
                    .context("missing counter mark")
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        actual.sort_unstable();
        anyhow::ensure!(
            actual == expected,
            "{name}: expected {expected:?}, got {actual:?}"
        );
    }
    Ok(())
}
