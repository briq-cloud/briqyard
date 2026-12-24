use super::*;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::sync::Mutex;

const SCRATCH: &str = ".resuspend-diff";
const STATE: &str = ".resuspend-diff/state";
const MEMORY: &str = ".resuspend-diff/mem";

pub(crate) struct DiffEpoch {
    base: Mutex<Option<File>>,
    uid: u32,
    gid: u32,
}

impl DiffEpoch {
    pub(super) fn open(path: &Path, uid: u32, gid: u32) -> Result<Arc<Self>> {
        let base = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .context("open restore memory base")?;
        let attrs = base.metadata()?;
        anyhow::ensure!(
            attrs.is_file() && attrs.len() != 0,
            "invalid restore memory file"
        );
        Ok(Arc::new(Self {
            base: Mutex::new(Some(base)),
            uid,
            gid,
        }))
    }

    pub(super) fn take(&self) -> Option<File> {
        self.base.lock().unwrap().take()
    }

    pub(super) fn available(&self) -> bool {
        self.base.lock().unwrap().is_some()
    }

    pub(super) fn still_names_base(&self, path: &Path) -> bool {
        let base = self.base.lock().unwrap();
        let Some(pinned) = base.as_ref().and_then(|fd| fd.metadata().ok()) else {
            return false;
        };
        fs::symlink_metadata(path).is_ok_and(|current| {
            current.is_file()
                && (current.dev(), current.ino(), current.len())
                    == (pinned.dev(), pinned.ino(), pinned.len())
        })
    }

    pub(super) async fn capture(&self, vm: &Vm, base: &File, c: &Client) -> Result<()> {
        use crate::profile::suspend_cut;
        let machine = vm.dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let dir = vm.outside(SCRATCH);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .context("create Diff scratch directory")?;
        let _scratch = Scratch(dir.clone());
        let scratch = File::open(dir)?;
        let out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(vm.outside(MEMORY))?;
        let source = base.try_clone()?;
        // Up to a second on a large guest: not on an async worker.
        let out = tokio::task::spawn_blocking(move || {
            rustix::fs::ioctl_ficlone(&out, &source).map(|()| out)
        })
        .await?
        .context("reflink restore memory")?;
        let uid = rustix::fs::Uid::from_raw(self.uid);
        let gid = rustix::fs::Gid::from_raw(self.gid);
        rustix::fs::fchown(&out, Some(uid), Some(gid))?;
        rustix::fs::fchown(&scratch, Some(uid), Some(gid))?;
        suspend_cut(machine, "cloned");
        c.snapshot_create_diff(&vm.inside(STATE), &vm.inside(MEMORY), machine)
            .await
            .context("write durable Diff")?;
        suspend_cut(machine, "diff_synced");
        let pinned = out.metadata()?;
        let merged = fs::symlink_metadata(vm.outside(MEMORY))?;
        anyhow::ensure!(
            merged.is_file()
                && (merged.dev(), merged.ino()) == (pinned.dev(), pinned.ino())
                && merged.len() == base.metadata()?.len(),
            "Diff did not leave a complete reflinked memory file"
        );

        let state = vm.outside("snap.state");
        let memory = vm.outside("snap.mem");
        let parent = File::open(state.parent().context("snapshot parent")?)?;
        fs::rename(vm.outside(STATE), &state).context("publish Diff state")?;
        suspend_cut(machine, "state_renamed");
        fs::rename(vm.outside(MEMORY), &memory).context("publish merged memory")?;
        suspend_cut(machine, "memory_renamed");
        scratch.sync_all().context("sync Diff scratch directory")?;
        parent
            .sync_all()
            .context("sync published snapshot directory")?;
        suspend_cut(machine, "pair_synced");
        Ok(())
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
