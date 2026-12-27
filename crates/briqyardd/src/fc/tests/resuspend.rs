use super::*;
use crate::fc::resuspend::DiffEpoch;
use std::os::unix::fs::MetadataExt;

const BAD: &str = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";

fn restored(dir: &Path, api: &Path) -> (Firecracker, Vm, PathBuf) {
    let (_, exited) = watch::channel(false);
    let (_, exit) = watch::channel(None);
    let memory = dir.join("snap.mem");
    let retained = dir.join("retained.mem");
    std::fs::write(&memory, b"retained memory").unwrap();
    std::fs::hard_link(&memory, &retained).unwrap();
    let owner = std::fs::metadata(&memory).unwrap();
    let epoch = DiffEpoch::open(&memory, owner.uid(), owner.gid()).unwrap();
    std::fs::remove_file(memory).unwrap();
    let vm = Vm {
        identity: None,
        pid: 42,
        api: api.into(),
        vsock: dir.join("vsock.sock"),
        dir: dir.into(),
        chroot: None,
        resumed: true,
        boot_identity: None,
        incarnation: None,
        exited,
        exit,
        vmm_oom: Default::default(),
        diff_epoch: Some(epoch),
    };
    let vmm = Firecracker {
        launches: Default::default(),
        orphans: Default::default(),
        startup: Default::default(),
        binary: PathBuf::new(),
        jailer: PathBuf::new(),
        pci: false,
        block_queues: None,
        console_max: 0,
        version: String::new(),
        identity: BootIdentity::ambiguous(LEGACY_PROFILE),
        classes: Default::default(),
        cpu_templates: None,
        resuspend_diff: false,
    };
    (vmm, vm, retained)
}

#[tokio::test]
async fn failed_scratch_keeps_the_durable_full_path_and_the_restore_inode() {
    let (dir, path) = socket();
    let server = serve(&path, vec![NO_CONTENT, NO_CONTENT]);
    let (vmm, vm, retained) = restored(dir.path(), &path);
    let occupied = dir.path().join(".resuspend-diff");
    std::fs::create_dir(&occupied).unwrap();
    std::fs::write(occupied.join("mem"), b"stale scratch").unwrap();
    std::fs::write(dir.path().join("snap.mem"), b"a partial pair").unwrap();
    vmm.suspend_snapshot(&vm).await.unwrap();
    assert_eq!(std::fs::read(retained).unwrap(), b"retained memory");
    assert_eq!(
        std::fs::read(occupied.join("mem")).unwrap(),
        b"stale scratch"
    );
    let seen = server.await.unwrap();
    assert_eq!(body(&seen[0])["state"], "Paused");
    assert_eq!(body(&seen[1])["snapshot_type"], "Full");
    assert_eq!(
        body(&seen[1])["mem_file_path"],
        vm.inside("snap.mem").to_str().unwrap()
    );
    assert_eq!(body(&seen[1])["sync_snapshot_files"], true);
    assert!(!dir.path().join("snap.mem").exists());
    assert!(vm.diff_epoch.unwrap().take().is_none());
}

#[tokio::test]
async fn a_tracked_suspend_that_cannot_be_written_leaves_the_resume_to_its_caller() {
    let (dir, path) = socket();
    let server = serve(&path, vec![NO_CONTENT, BAD, NO_CONTENT]);
    let (vmm, vm, retained) = restored(dir.path(), &path);
    std::fs::create_dir(dir.path().join(".resuspend-diff")).unwrap();
    vmm.suspend_snapshot(&vm).await.unwrap_err();
    // The test's own request is the third: a resume by the capture would have taken its place.
    let _ = Client::new(&path).info().await;
    let seen = server.await.unwrap();
    assert!(seen[2].starts_with("GET / "), "{}", seen[2]);
    assert_eq!(body(&seen[1])["snapshot_type"], "Full");
    assert_eq!(std::fs::read(retained).unwrap(), b"retained memory");
}

#[tokio::test]
async fn any_full_attempt_consumes_the_epoch_even_if_pause_fails() {
    for response in [BAD, NO_CONTENT] {
        let (dir, path) = socket();
        let responses = if response == BAD {
            vec![BAD, NO_CONTENT, NO_CONTENT]
        } else {
            vec![NO_CONTENT; 5]
        };
        let server = serve(&path, responses);
        let (vmm, vm, retained) = restored(dir.path(), &path);
        let other_handle = vm.clone();
        assert_eq!(
            vmm.snapshot(&other_handle, false).await.is_err(),
            response == BAD
        );
        assert!(vm.diff_epoch.as_ref().unwrap().take().is_none());
        if response == NO_CONTENT {
            vmm.resume(&vm).await.unwrap();
        }
        vmm.suspend_snapshot(&vm).await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(body(seen.last().unwrap())["snapshot_type"], "Full");
        assert_eq!(body(seen.last().unwrap())["sync_snapshot_files"], true);
        assert_eq!(std::fs::read(retained).unwrap(), b"retained memory");
    }
}

#[tokio::test]
async fn restore_only_opts_in_to_dirty_tracking_when_requested() {
    for tracked in [false, true] {
        let (_dir, path) = socket();
        let server = serve(&path, vec![NO_CONTENT]);
        Client::new(&path)
            .snapshot_load_tracking(
                Path::new("/snap.state"),
                Path::new("/snap.mem"),
                "eth0",
                "tm1",
                tracked,
            )
            .await
            .unwrap();
        let seen = server.await.unwrap();
        let load = body(&seen[0]);
        assert_eq!(load["resume_vm"], true);
        assert_eq!(load["mem_backend"]["backend_type"], "File");
        if tracked {
            assert_eq!(load["track_dirty_pages"], true);
        } else {
            assert!(load.get("track_dirty_pages").is_none());
        }
    }
}

#[test]
fn a_replaced_restore_path_does_not_match_the_pinned_base() {
    let (dir, path) = socket();
    let (_vmm, vm, retained) = restored(dir.path(), &path);
    let epoch = vm.diff_epoch.unwrap();
    let memory = dir.path().join("snap.mem");
    std::fs::hard_link(&retained, &memory).unwrap();
    assert!(epoch.still_names_base(&memory));
    std::fs::remove_file(&memory).unwrap();
    std::fs::write(&memory, b"retained memory").unwrap();
    assert!(!epoch.still_names_base(&memory));
}
