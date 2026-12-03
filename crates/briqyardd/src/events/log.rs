use super::*;

pub(super) struct Log {
    pub(super) dir: PathBuf,
    /// The last seq given.
    pub(super) seq: u64,
    /// The files, by hour, with the first and last seqs and the number of lines each holds.
    pub(super) files: BTreeMap<String, File>,
    /// The last seq of the newest file retention removed (at start, the seq before the oldest
    /// file kept): a cursor before it misses lines; one at or past it misses none, even on a
    /// seq no line carries.
    pub(super) pruned: u64,
    /// The last seq whose line is on disk: a cursor a read hands out never goes past it, so a
    /// seq that was spent without a line, and given out again after a restart, is above every
    /// cursor a reader holds.
    pub(super) written: u64,
    #[cfg(test)]
    pub(super) dir_sync_fails: bool,
    /// The newest file, open for appending.
    pub(super) open: Option<(String, std::fs::File)>,
    /// Events logged since the daemon started, by type and reason, folded ones included:
    /// `/metrics`.
    pub(super) emitted: BTreeMap<(&'static str, &'static str), u64>,
    /// The repeats folded since an event's line, by namespace, machine and reason.
    pub(super) series: BTreeMap<Key, Series>,
    /// Raised egress signals, in memory for this daemon only (ADR 0161).
    pub(super) egress_raised: BTreeMap<(String, String), EgressRaise>,
    pub(super) egress_active: BTreeMap<String, u32>,
    pub(super) egress_reset: EgressReset,
}

pub(super) enum EgressReset {
    AwaitingStart,
    Pending(Ev, DateTime<Utc>),
    Ready,
}

pub(super) struct EgressRaise {
    pub(super) tag: u32,
    pub(super) snapshot: api::RaisedEgressSignal,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct File {
    pub(super) first: u64,
    pub(super) last: u64,
    pub(super) lines: u64,
}

/// An hour's file name without its extension; names sort as their hours do.
pub(super) fn hour_key(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H").to_string()
}

pub(super) fn path(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("{key}.ndjson"))
}

/// The events of a file, in order, its torn last line (a crash in a write) left out.
pub(super) fn lines(file: std::fs::File) -> impl Iterator<Item = api::Event> {
    let mut r = std::io::BufReader::new(file);
    std::iter::from_fn(move || loop {
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(n) if n > 0 && line.ends_with('\n') => {
                if let Ok(e) = serde_json::from_str(&line) {
                    return Some(e);
                }
            }
            _ => return None,
        }
    })
}

/// Cuts what follows a file's last newline: the line a crash left half written. The next
/// append then starts a line of its own.
pub(super) fn cut_torn_tail(p: &Path) -> Result<()> {
    let data = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
    let whole = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    if whole < data.len() {
        let f = std::fs::OpenOptions::new().write(true).open(p)?;
        f.set_len(whole as u64)?;
        f.sync_data()?;
        tracing::warn!(file = %p.display(), bytes = data.len() - whole, "torn event line cut");
    }
    Ok(())
}

/// The identity of the log in `dir`: read from `log_id`, or made there when the log has none
/// (a new directory, or a host from before it). `had_events`: the directory holds a log whose
/// readers hold seqs, which a new identity tells to start again, so it is warned about.
pub(super) fn log_id(dir: &Path, had_events: bool) -> Result<String> {
    let p = dir.join("log_id");
    let read = std::fs::read_to_string(&p);
    if let Ok(text) = &read {
        let id = text.trim();
        if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(id.to_owned());
        }
    }
    if read.is_ok() || had_events {
        tracing::warn!(
            file = %p.display(),
            "event log identity missing or unreadable: a new one is made, readers of the old one start again"
        );
    }
    let id = hex::encode(rand::random::<[u8; 16]>());
    let tmp = dir.join("log_id.tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(id.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, &p).with_context(|| format!("write {}", p.display()))?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(id)
}

/// A message as kept: at most `MAX_MESSAGE` bytes, cut on a character.
pub(super) fn bounded(mut s: String) -> String {
    if s.len() > MAX_MESSAGE {
        let mut end = MAX_MESSAGE - '…'.len_utf8();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    s
}

impl Log {
    /// Appends a line and syncs it. A write that fails is taken back, so the next one starts
    /// a line of its own.
    pub(super) fn append(&mut self, e: &api::Event) -> Result<()> {
        // Never an hour before the newest file's: a clock that steps back stays in it, so
        // files sort as their seqs do.
        let newest = self.files.keys().next_back().cloned().unwrap_or_default();
        let key = hour_key(e.at).max(newest);
        if self.open.as_ref().is_none_or(|(k, _)| *k != key) {
            let p = path(&self.dir, &key);
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&p)
                .with_context(|| format!("open {}", p.display()))?;
            // The new file's name is in the directory's record before a line is, or a crash
            // takes the file and the lines acknowledged in it.
            self.sync_dir()
                .with_context(|| format!("sync {}", self.dir.display()))?;
            self.open = Some((key.clone(), f));
        }
        let (_, f) = self.open.as_mut().expect("opened above");
        let mut line = serde_json::to_vec(e)?;
        line.push(b'\n');
        let len = f.seek(std::io::SeekFrom::End(0))?;
        if let Err(err) = f.write_all(&line).and_then(|_| f.sync_data()) {
            let _ = f.set_len(len);
            return Err(err.into());
        }
        let file = self.files.entry(key).or_insert(File {
            first: e.seq,
            last: e.seq,
            lines: 0,
        });
        file.lines += 1;
        file.last = e.seq;
        self.written = self.written.max(e.seq);
        Ok(())
    }

    fn sync_dir(&self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.dir_sync_fails {
            return Err(std::io::Error::other("injected directory sync failure"));
        }
        std::fs::File::open(&self.dir).and_then(|d| d.sync_all())
    }

    pub(super) fn oldest(&self) -> u64 {
        self.files.values().next().map_or(self.seq + 1, |f| f.first)
    }

    /// Logs a line with the next seq and sends it to the watchers; its seq. A log that cannot
    /// be written is warned about and the event does not go out: it is announced to no one, but
    /// the seq is spent, so the version of what changed still moves with it.
    pub(super) fn line(
        &mut self,
        tx: &broadcast::Sender<api::Event>,
        ev: Ev,
        at: DateTime<Utc>,
        count: u64,
        first_at: Option<DateTime<Utc>>,
    ) -> u64 {
        self.seq += 1;
        let e = api::Event {
            seq: self.seq,
            at,
            kind: ev.kind.into(),
            reason: ev.reason.into(),
            message: bounded(ev.message),
            machine_id: ev.machine_id,
            namespace: ev.namespace,
            host: String::new(),
            data: ev.data,
            count,
            first_at,
        };
        if let Err(err) = self.append(&e) {
            tracing::warn!(seq = e.seq, reason = e.reason, err = %err, "event not written");
            return self.seq;
        }
        // Under the lock: watchers get the events in seq order.
        let _ = tx.send(e);
        self.seq
    }

    pub(super) fn observation_line(
        &mut self,
        tx: &broadcast::Sender<api::Event>,
        ev: Ev,
        at: DateTime<Utc>,
    ) -> Option<u64> {
        let seq = self.line(tx, ev, at, 1, None);
        (self.written == seq).then_some(seq)
    }

    pub(super) fn commit_egress_reset(
        &mut self,
        tx: &broadcast::Sender<api::Event>,
    ) -> Option<u64> {
        let EgressReset::Pending(ev, at) = &self.egress_reset else {
            return None;
        };
        let seq = self.observation_line(tx, ev.clone(), *at)?;
        self.egress_raised.clear();
        self.egress_reset = EgressReset::Ready;
        *self
            .emitted
            .entry((event::NORMAL, reason::HOST_STARTED))
            .or_default() += 1;
        Some(seq)
    }

    /// Logs the folded repeats of the series `pick` selects, each series' as one line, the
    /// last seen last; the series go on. The last seq given, if any.
    pub(super) fn flush(
        &mut self,
        tx: &broadcast::Sender<api::Event>,
        pick: impl Fn(&Key, &Series) -> bool,
    ) -> Option<u64> {
        let mut folded: Vec<_> = self
            .series
            .iter_mut()
            .filter(|(k, s)| pick(k, s))
            .filter_map(|(_, s)| s.folded.take())
            .collect();
        folded.sort_by_key(|f| f.at);
        let mut last = None;
        for f in folded {
            last = Some(self.line(tx, f.last, f.at, f.count, Some(f.first_at)));
        }
        last
    }
}

/// Whether the events after `since` are all still in the log: `0` always is; `pruned` is the
/// last seq retention removed, `oldest` the first kept.
pub(super) fn check_since(since: u64, pruned: u64, oldest: u64, last: u64) -> Result<(), Gone> {
    if since > last {
        return Err(Gone {
            oldest,
            message: format!(
                "since {since} is past the last event, {last}: this host's log began again; read from 0"
            ),
        });
    }
    if since > 0 && since < pruned {
        return Err(Gone {
            oldest,
            message: format!(
                "since {since}: the events after it are gone; the oldest kept is {oldest}"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::testutil::*;
    use briqyard_api::reason;

    #[test]
    fn a_torn_last_line_is_cut_and_the_next_one_is_whole() {
        let (dir, ev) = open();
        ev.emit(Ev::normal(reason::CREATED, "a"));
        ev.emit(Ev::normal(reason::STARTED, "b"));
        drop(ev);
        let file = ndjson_files(dir.path()).remove(0);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        f.write_all(br#"{"seq":3,"at":"2026-"#).unwrap();
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(ev.emit(Ev::normal(reason::STOPPED, "c")), Some(3));
        assert_eq!(all(&ev, 0), [1, 2, 3]);
        assert!(std::fs::read_to_string(&file).unwrap().ends_with("}\n"));
        // A file a crash left with nothing whole is removed.
        drop(ev);
        std::fs::write(dir.path().join("2999-01-01T00.ndjson"), b"{\"seq\":").unwrap();
        let ev = Events::open(dir.path()).unwrap();
        assert!(!dir.path().join("2999-01-01T00.ndjson").exists());
        assert_eq!(ev.emit(Ev::normal(reason::STOPPED, "d")), Some(4));
    }

    #[test]
    fn a_reason_filter_keeps_the_reasons_listed_and_none_keeps_every_one() {
        let (_dir, ev) = open();
        ev.emit(Ev::normal(reason::CREATED, "a"));
        ev.emit(Ev::normal(reason::STARTED, "b"));
        ev.emit(Ev::warning(reason::BOOT_FAILED, "c"));
        ev.emit(Ev::normal(reason::STOPPED, "d"));
        let by = |reasons: &[&str], since, limit| {
            let f = Filter {
                reasons: reasons.iter().map(|r| r.to_string()).collect(),
                ..Default::default()
            };
            ev.read(since, &f, limit).unwrap()
        };
        let seqs = |p: &Page| p.events.iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(&by(&[], 0, 100)), [1, 2, 3, 4]);
        assert_eq!(seqs(&by(&["started", "stopped"], 0, 100)), [2, 4]);
        assert_eq!(seqs(&by(&["boot_failed"], 0, 100)), [3]);
        assert_eq!(seqs(&by(&["boot_failed"], 3, 100)), Vec::<u64>::new());
        // A full page's cursor is its last event, a short one's the log's last seq.
        let page = by(&["started", "stopped"], 0, 1);
        assert_eq!((seqs(&page), page.next), (vec![2], 2));
        let rest = by(&["started", "stopped"], page.next, 1);
        assert_eq!((seqs(&rest), rest.next), (vec![4], 4));
        let none = by(&["destroyed"], 0, 100);
        assert_eq!((seqs(&none), none.next), (vec![], 4));
        // With the type, both must hold.
        let f = Filter {
            kind: Some("warning".into()),
            reasons: vec!["started".into(), "boot_failed".into()],
            ..Default::default()
        };
        assert_eq!(ev.read(0, &f, 100).unwrap().events.len(), 1);
    }

    #[test]
    fn egress_run_bookkeeping_tracks_only_live_runs_and_unwritten_clears() {
        let (_dir, events) = open();
        let data = serde_json::json!({"signal": "packets", "value": 12, "threshold": 10});
        events.activate_egress("m_pending", 1);
        let seq = events
            .raise_egress("m_pending", "t1", 1, "packets", data.clone())
            .unwrap();
        events.refuse_lines();
        events.clear_egress_machine("m_pending", Some(1));
        for i in 2..102 {
            let id = format!("m_{i}");
            events.activate_egress(&id, i);
            events.clear_egress_machine(&id, Some(i));
        }
        {
            let log = events.inner.log.lock().unwrap();
            assert!(log.egress_active.is_empty());
            assert_eq!(log.egress_raised.len(), 1);
        }
        events.allow_lines();
        events.retry_egress_events();
        assert!(events.inner.log.lock().unwrap().egress_raised.is_empty());
        assert!(events
            .raise_egress("m_pending", "t1", 1, "packets", data)
            .is_none());
        let page = events.read(seq, &Default::default(), 100).unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].reason, reason::EGRESS_SIGNAL_CLEARED);
    }

    #[test]
    fn a_line_not_written_is_announced_to_no_one_and_no_cursor_is_handed_past_it() {
        let (dir, ev) = open();
        ev.emit(Ev::normal(reason::CREATED, "a"));
        ev.emit(Ev::normal(reason::STARTED, "b"));
        let mut watcher = ev.inner.tx.subscribe();
        ev.refuse_lines();
        // The seq is spent, so what changed still moves its version; the line is not on disk
        // and no one is told of it.
        assert_eq!(ev.emit(Ev::normal(reason::STOPPED, "c")), Some(3));
        assert!(watcher.try_recv().is_err(), "nothing went out");
        let page = ev.read(0, &Filter::default(), 100).unwrap();
        assert_eq!((all(&ev, 0), page.next), (vec![1, 2], 2));
        // A reader that holds the cursor it was given, across a restart that gives seq 3 out
        // again for another event, receives it.
        let cursor = page.next;
        drop(ev);
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(ev.emit(Ev::normal(reason::DESTROYED, "d")), Some(3));
        let after = ev.read(cursor, &Filter::default(), 100).unwrap();
        assert_eq!(
            after
                .events
                .iter()
                .map(|e| (e.seq, e.reason.as_str()))
                .collect::<Vec<_>>(),
            [(3, "destroyed")]
        );
    }

    #[test]
    fn a_new_hours_file_is_not_written_to_before_its_directory_is_synced() {
        let (dir, ev) = open();
        ev.emit_at(Ev::normal(reason::CREATED, "a"), t("2026-10-28T10:05:00Z"));
        ev.inner.log.lock().unwrap().dir_sync_fails = true;
        // The next hour's file: its creation is not certain, so no line goes into it.
        ev.emit_at(Ev::normal(reason::STARTED, "b"), t("2026-10-28T11:05:00Z"));
        assert_eq!(all(&ev, 0), [1]);
        assert_eq!(ev.read(0, &Filter::default(), 10).unwrap().next, 1);
        // Once the directory can be synced the file is the one lines go to.
        ev.inner.log.lock().unwrap().dir_sync_fails = false;
        ev.emit_at(Ev::normal(reason::STOPPED, "c"), t("2026-10-28T11:06:00Z"));
        assert_eq!(all(&ev, 0), [1, 3]);
        drop(ev);
        assert_eq!(all(&Events::open(dir.path()).unwrap(), 0), [1, 3]);
    }

    #[test]
    fn the_cursor_of_an_empty_or_short_filtered_page_stays_at_the_last_line_written() {
        let (_dir, ev) = open();
        ev.emit(Ev::normal(reason::CREATED, "a"));
        ev.emit(Ev::normal(reason::STARTED, "b"));
        ev.refuse_lines();
        ev.emit(Ev::normal(reason::STOPPED, "c"));
        ev.emit(Ev::normal(reason::STARTED, "d"));
        let only = |reasons: &[&str], since| {
            let f = Filter {
                reasons: reasons.iter().map(|r| r.to_string()).collect(),
                ..Default::default()
            };
            ev.read(since, &f, 100).unwrap()
        };
        let short = only(&["started"], 0);
        assert_eq!((short.events.len(), short.next), (1, 2), "a short page");
        let empty = only(&["started"], 2);
        assert_eq!((empty.events.len(), empty.next), (0, 2), "an empty page");
        let none = only(&["destroyed"], 0);
        assert_eq!((none.events.len(), none.next), (0, 2), "nothing matched");
    }

    #[test]
    fn the_log_has_an_identity_that_lives_as_long_as_its_directory() {
        let (dir, ev) = open();
        let id = ev.log_id().to_owned();
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
        ev.emit(Ev::normal(reason::CREATED, "a"));
        drop(ev);
        // The same log read back is the same log.
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(ev.log_id(), id);
        assert_eq!(all(&ev, 0), [1]);
        // Another directory is another log, whatever its seq has reached.
        let (_other, fresh) = open();
        assert_ne!(fresh.log_id(), id);
        // A directory with events and no identity (a host from before it) gets one and keeps it.
        drop(ev);
        std::fs::remove_file(dir.path().join("log_id")).unwrap();
        let ev = Events::open(dir.path()).unwrap();
        let made = ev.log_id().to_owned();
        assert_ne!(made, id);
        drop(ev);
        assert_eq!(Events::open(dir.path()).unwrap().log_id(), made);
        // A file that is not an identity is made again, never trusted.
        std::fs::write(dir.path().join("log_id"), "not an id").unwrap();
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(ev.log_id().len(), 32);
        assert_eq!(
            all(&ev, 0),
            [1],
            "its events are not read as the identity's"
        );
    }

    #[test]
    fn a_clock_that_steps_back_stays_in_the_newest_file() {
        let (dir, ev) = open();
        logged_at(&ev, "2026-10-20T15:00:00Z", 1);
        logged_at(&ev, "2026-10-20T14:00:00Z", 1);
        let names: Vec<String> = ndjson_files(dir.path())
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["2026-10-20T15.ndjson"]);
        assert_eq!(all(&ev, 0), [1, 2]);
    }

    #[test]
    fn a_message_is_bounded_on_a_character() {
        let (_dir, ev) = open();
        let long = "é".repeat(2000);
        ev.emit(Ev::warning(reason::BOOT_FAILED, long));
        let m = &ev.read(0, &Filter::default(), 1).unwrap().events[0].message;
        assert!(m.len() <= MAX_MESSAGE, "{}", m.len());
        assert!(m.ends_with('…'));
        assert_eq!(bounded("short".into()), "short");
    }
}
