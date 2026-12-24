use super::*;
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
};

fn control(directory: &Path, name: &str, contents: &str) {
    let path = directory.join(name);
    fs::write(&path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

struct Fixture {
    temp: tempfile::TempDir,
    path: std::path::PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("firecracker/m-owned");
        fs::create_dir_all(&path).unwrap();
        for directory in [temp.path(), path.parent().unwrap(), path.as_path()] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
            for name in ["cgroup.procs", "cgroup.threads"] {
                control(directory, name, "");
            }
        }
        control(&path, "cgroup.events", "populated 0\nfrozen 0\n");
        Self { temp, path }
    }
    fn held(&self) -> Leaf {
        Leaf::open(self.temp.path(), "m_owned").unwrap().unwrap()
    }
}

#[test]
fn refuses_live_frozen_or_ambiguous_control_evidence() {
    for (control, text) in [
        ("cgroup.procs", "42\n"),
        ("cgroup.events", "populated 1\nfrozen 0\n"),
        ("cgroup.events", "populated 0\nfrozen 1\n"),
        ("cgroup.events", "populated 0\n"),
        ("cgroup.events", "populated 0\npopulated 0\nfrozen 0\n"),
    ] {
        let f = Fixture::new();
        fs::write(f.path.join(control), text).unwrap();
        assert!(f.held().remove("m_owned").is_err());
        assert!(f.path.is_dir());
    }
}

#[test]
fn child_directories_and_symlinks_are_never_removed() {
    let f = Fixture::new();
    fs::create_dir(f.path.join("child")).unwrap();
    assert!(f.held().remove("m_owned").is_err());
    fs::remove_dir(f.path.join("child")).unwrap();
    symlink(f.temp.path(), f.path.join("foreign")).unwrap();
    assert!(f.held().remove("m_owned").is_err());
    assert!(f.path.join("foreign").symlink_metadata().is_ok());
}

#[test]
fn held_inode_and_parent_cannot_be_replaced() {
    for parent in [false, true] {
        let f = Fixture::new();
        let held = f.held();
        let old = if parent {
            f.path.parent().unwrap()
        } else {
            &f.path
        };
        fs::rename(old, f.temp.path().join("old")).unwrap();
        fs::create_dir_all(&f.path).unwrap();
        assert!(held.remove("m_owned").is_err());
        assert!(f.path.is_dir());
    }
}

#[test]
fn symlinked_ancestry_and_original_id_collisions_refuse() {
    let f = Fixture::new();
    assert!(f.held().remove("m-owned").is_err());
    for id in ["m-owned", "m_owned_more", "../m_owned", "m/owned", ""] {
        assert!(Leaf::open(f.temp.path(), id).is_err());
    }
    fs::rename(f.path.parent().unwrap(), f.temp.path().join("other")).unwrap();
    symlink(
        f.temp.path().join("other"),
        f.temp.path().join("firecracker"),
    )
    .unwrap();
    assert!(Leaf::open(f.temp.path(), "m_owned").is_err());
}

#[test]
fn nonrecursive_kernel_removal_failure_retains_everything() {
    let f = Fixture::new();
    // Ordinary fixture files deliberately do not simulate virtual cgroup controls:
    // the real rmdir must fail rather than unlinking them to make the test pass.
    assert!(f.held().remove("m_owned").is_err());
    assert!(f.path.join("cgroup.events").is_file());
    assert!(f.path.join("cgroup.procs").is_file());
}

#[test]
fn empty_checked_leaf_passes_policy_before_kernel_rmdir() {
    let f = Fixture::new();
    f.held().check("m_owned").unwrap();
}

#[test]
fn final_counter_snapshot_requires_cpu_memory_and_local_oom_evidence() {
    let f = Fixture::new();
    for (name, text) in [
        ("cpu.stat", "usage_usec 730\n"),
        ("memory.current", "42\n"),
        (
            "memory.events.local",
            "oom 3\noom_kill 2\noom_group_kill 1\n",
        ),
    ] {
        fs::write(f.path.join(name), text).unwrap();
    }
    let usage = f.held().final_usage("m_owned").unwrap();
    assert_eq!(usage.cpu_usec, 730);
    assert_eq!(usage.memory_bytes, 42);
    for (name, text) in [
        ("cpu.stat", "usage_usec 730\nusage_usec 730\n"),
        ("memory.current", "unavailable"),
        ("memory.events.local", "oom 3\noom_kill 2\n"),
    ] {
        let original = fs::read(f.path.join(name)).unwrap();
        fs::write(f.path.join(name), text).unwrap();
        assert!(f.held().final_usage("m_owned").is_err());
        assert!(f.path.is_dir());
        fs::write(f.path.join(name), original).unwrap();
    }
}

#[test]
fn absent_leaf_still_requires_valid_existing_ancestor_membership() {
    let f = Fixture::new();
    // Only this owned ordinary-directory fixture is removed; no kernel cgroup is used.
    fs::remove_dir_all(&f.path).unwrap();
    fs::set_permissions(
        f.temp.path().join("cgroup.procs"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(Leaf::open(f.temp.path(), "m_owned").is_err());
    fs::set_permissions(
        f.temp.path().join("cgroup.procs"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    fs::remove_file(f.path.parent().unwrap().join("cgroup.threads")).unwrap();
    assert!(Leaf::open(f.temp.path(), "m_owned").is_err());
    control(f.path.parent().unwrap(), "cgroup.threads", "");
    assert!(Leaf::open(f.temp.path(), "m_owned").unwrap().is_none());
}

#[test]
fn empty_leaf_refuses_ancestor_membership_drift_after_capture() {
    let f = Fixture::new();
    let held = f.held();
    fs::set_permissions(
        f.temp.path().join("cgroup.procs"),
        fs::Permissions::from_mode(0o662),
    )
    .unwrap();
    assert!(held.remove("m_owned").is_err());
    assert!(f.path.is_dir());
    fs::set_permissions(
        f.temp.path().join("cgroup.procs"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let held = f.held();
    let parent = f.path.parent().unwrap();
    fs::rename(parent.join("cgroup.threads"), parent.join("old_threads")).unwrap();
    symlink(parent.join("old_threads"), parent.join("cgroup.threads")).unwrap();
    assert!(held.remove("m_owned").is_err());
    assert!(f.path.is_dir());
}

#[test]
fn identity_follows_the_directory_not_its_name() {
    let f = Fixture::new();
    let first = f.held().identity().unwrap();
    assert_eq!(first, f.held().identity().unwrap());
    // The same name over another directory is another group.
    let other = f.temp.path().join("firecracker/m-other");
    fs::create_dir(&other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["cgroup.procs", "cgroup.threads"] {
        control(&other, name, "");
    }
    control(&other, "cgroup.events", "populated 0\nfrozen 0\n");
    let held = f.held();
    fs::rename(&f.path, f.temp.path().join("old")).unwrap();
    fs::rename(&other, &f.path).unwrap();
    assert_ne!(first, f.held().identity().unwrap());
    assert_eq!(first, held.identity().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn a_leaf_says_who_is_in_it_and_whether_it_is_on_the_way_out() {
    let f = Fixture::new();
    let set = |procs: &str, events: &str| {
        control(&f.path, "cgroup.procs", procs);
        control(&f.path, "cgroup.events", events);
    };
    let occupant = || f.held().occupant("m_owned").ok();
    assert_eq!(occupant(), Some(Occupant::Nobody), "an empty, settled leaf");
    set("", "populated 1\nfrozen 0\n");
    assert_eq!(
        occupant(),
        Some(Occupant::Exiting),
        "populated, no member left"
    );
    set("", "populated 1\nfrozen 1\n");
    assert_eq!(occupant(), None, "a frozen leaf");
    let me = std::process::id();
    set(&format!("{me}\n"), "populated 1\nfrozen 0\n");
    assert_eq!(occupant(), Some(Occupant::Running(me)));
    set(&format!("{me}\n1\n"), "populated 1\nfrozen 0\n");
    assert_eq!(occupant(), None, "a second member");
    // Not reaped, so its `stat` stays with the exiting flag on.
    let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
    let stat = || std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !stat().contains(") Z ") && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    set(&format!("{}\n", child.id()), "populated 1\nfrozen 0\n");
    let exiting = occupant();
    child.wait().unwrap();
    assert_eq!(exiting, Some(Occupant::Exiting), "a member that has exited");
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_an_exit_ends_when_the_process_is_gone_or_at_the_deadline() {
    let began = tokio::time::Instant::now();
    let deadline = began + std::time::Duration::from_secs(10);
    let mut looks = 0;
    let look = || {
        looks += 1;
        Ok::<_, &str>((looks >= 3).then_some("empty"))
    };
    assert_eq!(look_until_gone(deadline, look).await, Ok(Some("empty")));
    // A refusal stands: a later look that would pass is not taken.
    let mut looks = 0;
    let look = || {
        looks += 1;
        if looks == 1 {
            Err("two members")
        } else {
            Ok(Some("one member"))
        }
    };
    assert_eq!(look_until_gone(deadline, look).await, Err("two members"));
    assert!(tokio::time::Instant::now() < deadline);
    let stuck = || Ok::<Option<()>, &str>(None);
    assert_eq!(look_until_gone(deadline, stuck).await, Ok(None));
    assert!(tokio::time::Instant::now() >= deadline);
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_leaf_left_populated_by_an_exiting_vmm_is_looked_at_until_it_is_empty() {
    let f = Fixture::new();
    control(&f.path, "cgroup.events", "populated 1\nfrozen 0\n");
    let leaf = f.held();
    let look = || {
        leaf.occupant("m_owned")
            .map(|o| (o != Occupant::Exiting).then_some(o))
            .map_err(|e| e.kind())
    };
    let gone = async {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        control(&f.path, "cgroup.events", "populated 0\nfrozen 0\n");
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let (seen, ()) = tokio::join!(look_until_gone(deadline, look), gone);
    assert_eq!(seen, Ok(Some(Occupant::Nobody)));
}
