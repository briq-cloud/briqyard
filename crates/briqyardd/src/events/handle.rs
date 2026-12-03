use super::*;

impl Events {
    /// Reads back what a previous daemon logged: the files and the last seq, a torn last line
    /// cut and a file left with nothing removed.
    pub fn open(dir: &Path) -> Result<Self> {
        let mut keys: Vec<String> = std::fs::read_dir(dir)
            .with_context(|| format!("read {}", dir.display()))?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_suffix(".ndjson").map(String::from)
            })
            .collect();
        keys.sort();
        let mut seq = 0;
        let mut files = BTreeMap::new();
        for key in keys.iter().rev() {
            let p = path(dir, key);
            let newest = files.is_empty() && seq == 0;
            if newest {
                cut_torn_tail(&p)?;
            }
            let file = std::fs::File::open(&p).with_context(|| format!("read {}", p.display()))?;
            let mut events = lines(file);
            let Some(first) = events.next() else {
                std::fs::remove_file(&p).with_context(|| format!("remove {}", p.display()))?;
                continue;
            };
            // Retention counts lines, not seqs: a folded flip takes a seq with no line.
            let (mut last, mut lines) = (first.seq, 1);
            for e in events {
                (last, lines) = (e.seq, lines + 1);
            }
            if newest {
                seq = last;
            }
            let file = File {
                first: first.seq,
                last,
                lines,
            };
            files.insert(key.clone(), file);
        }
        let pruned = files.values().next().map_or(0, |f: &File| f.first - 1);
        let (tx, _) = broadcast::channel(WATCH_BUFFER);
        Ok(Self {
            inner: Arc::new(Shared {
                log_id: log_id(dir, !files.is_empty())?,
                log: Mutex::new(Log {
                    dir: dir.to_path_buf(),
                    seq,
                    written: seq,
                    #[cfg(test)]
                    dir_sync_fails: false,
                    files,
                    pruned,
                    open: None,
                    emitted: BTreeMap::new(),
                    series: BTreeMap::new(),
                    egress_raised: BTreeMap::new(),
                    egress_active: BTreeMap::new(),
                    egress_reset: if seq == 0 {
                        EgressReset::Ready
                    } else {
                        EgressReset::AwaitingStart
                    },
                }),
                tx,
                closing: watch::channel(false).0,
            }),
        })
    }

    /// The identity of this log (ADR 0161), the same for as long as its directory lives.
    pub fn log_id(&self) -> &str {
        &self.inner.log_id
    }

    /// The disk refuses the lines that follow: the newest file can no longer be written.
    #[cfg(test)]
    pub(crate) fn refuse_lines(&self) {
        let mut log = self.inner.log.lock().unwrap();
        let key = log
            .files
            .keys()
            .next_back()
            .cloned()
            .expect("a line was written");
        let readonly = std::fs::File::open(path(&log.dir, &key)).unwrap();
        log.open = Some((key, readonly));
    }

    #[cfg(test)]
    pub(crate) fn allow_lines(&self) {
        self.inner.log.lock().unwrap().open = None;
    }

    /// The seq goes on from at least `seq`: a machine's record carries the seq of its last
    /// event, so a log cut short never hands out a version again.
    pub fn floor(&self, seq: u64) {
        let mut log = self.inner.log.lock().unwrap();
        log.seq = log.seq.max(seq);
    }

    /// Logs an event and sends it to the watchers; its seq, the machine's version when it is
    /// about one. A repeat of a `FOLDED` reason within `FOLD_MINUTES` of its line is folded,
    /// no line: a flip still takes a seq (the machine changed), a use or a refusal none. Any
    /// other line about a machine logs the machine's folded repeats first, so the last line
    /// about it says what it is now.
    pub fn emit(&self, ev: Ev) -> Option<u64> {
        self.emit_at(ev, Utc::now())
    }

    /// Reserve a version, commit its record, then announce it. Failed commits burn
    /// the version without announcing success, including an uncertain directory sync.
    /// The callback must not emit events or acquire machine locks.
    pub(crate) fn commit_then_emit<T>(
        &self,
        ev: Ev,
        commit: impl FnOnce(u64) -> Result<T>,
    ) -> Result<T> {
        anyhow::ensure!(!FOLDED.contains(&ev.reason), "committed events cannot fold");
        let tx = &self.inner.tx;
        let mut log = self.inner.log.lock().unwrap();
        if !ev.machine_id.is_empty() {
            log.flush(tx, |key, _| key.1 == ev.machine_id);
        }
        let seq = log.seq.checked_add(1).context("event sequence exhausted")?;
        let committed = match commit(seq) {
            Ok(value) => value,
            Err(error) => {
                log.seq = seq;
                return Err(error);
            }
        };
        *log.emitted.entry((ev.kind, ev.reason)).or_default() += 1;
        log.line(tx, ev, Utc::now(), 1, None);
        Ok(committed)
    }

    pub(super) fn emit_at(&self, ev: Ev, now: DateTime<Utc>) -> Option<u64> {
        let tx = &self.inner.tx;
        let mut log = self.inner.log.lock().unwrap();
        if ev.reason == reason::HOST_STARTED {
            log.egress_reset = EgressReset::Pending(ev, now);
            return log.commit_egress_reset(&self.inner.tx);
        }
        *log.emitted.entry((ev.kind, ev.reason)).or_default() += 1;
        let key: Key = (ev.namespace.clone(), ev.machine_id.clone(), ev.reason);
        let folds = !(key.0.is_empty() && key.1.is_empty()) && FOLDED.contains(&key.2);
        let flip = FLIPS.contains(&key.2);
        if let Some(s) = log.series.get_mut(&key).filter(|s| !s.due(now)) {
            s.fold(ev, now);
            if !flip {
                return None;
            }
            // No line by design: the machine's record carries this seq, and a cursor never
            // goes past a line, so a seq with none leaves `written` where it is.
            log.seq += 1;
            return Some(log.seq);
        }
        match folds && !flip {
            true => log.flush(tx, |k, _| *k == key),
            false if !key.1.is_empty() => log.flush(tx, |k, _| k.1 == key.1),
            false => None,
        };
        if folds {
            let opened = Series {
                opened: now,
                folded: None,
            };
            log.series.insert(key, opened);
        }
        Some(log.line(tx, ev, now, 1, None))
    }

    /// Ends the series whose window is over, as of `now`, and logs what they folded: a use's
    /// or a refusal's here; the machines whose flips are due are named, for `flush_machine`
    /// under their lock, since those lines move their version.
    pub fn flush_due(&self, now: DateTime<Utc>) -> Vec<String> {
        let mut log = self.inner.log.lock().unwrap();
        log.series
            .retain(|_, s| !(s.due(now) && s.folded.is_none()));
        let uses: Vec<Key> = log
            .series
            .iter()
            .filter(|(k, s)| s.due(now) && !FLIPS.contains(&k.2))
            .map(|(k, _)| k.clone())
            .collect();
        log.flush(&self.inner.tx, |k, _| uses.contains(k));
        log.series.retain(|k, _| !uses.contains(k));
        let mut machines: Vec<String> = log
            .series
            .iter()
            .filter(|(_, s)| s.due(now))
            .map(|(k, _)| k.1.clone())
            .collect();
        machines.dedup();
        machines
    }

    /// Logs what a machine's flips folded, the last seen last, and its uses whose window is
    /// over, and ends the series whose window is over: the last seq given, its version. The
    /// caller holds the machine's record. Every flip series is logged, due or not, so the last
    /// line says what the machine is.
    pub fn flush_machine(&self, machine: &str, now: DateTime<Utc>) -> Option<u64> {
        let mut log = self.inner.log.lock().unwrap();
        let pick = |k: &Key, s: &Series| k.1 == machine && (FLIPS.contains(&k.2) || s.due(now));
        let last = log.flush(&self.inner.tx, pick);
        log.series.retain(|k, s| k.1 != machine || !s.due(now));
        last
    }

    /// One cut of the log and every egress signal still raised at it (ADR 0161).
    pub fn egress_signals(&self) -> Option<api::EgressSignals> {
        let log = self.inner.log.lock().unwrap();
        matches!(log.egress_reset, EgressReset::Ready).then(|| api::EgressSignals {
            log_id: self.log_id().to_owned(),
            seq: log.written,
            raised: log
                .egress_raised
                .values()
                .map(|raised| raised.snapshot.clone())
                .collect(),
        })
    }

    pub(crate) fn activate_egress(&self, machine: &str, tag: u32) {
        self.inner
            .log
            .lock()
            .unwrap()
            .egress_active
            .insert(machine.into(), tag);
    }

    /// Raises once, returning the raise event's seq. Neither this nor a clear moves the
    /// machine's version: these are observations like `session_opened`, not machine changes.
    pub fn raise_egress(
        &self,
        machine: &str,
        namespace: &str,
        tag: u32,
        signal: &str,
        data: serde_json::Value,
    ) -> Option<u64> {
        let mut log = self.inner.log.lock().unwrap();
        let key = (machine.to_string(), signal.to_string());
        if !matches!(log.egress_reset, EgressReset::Ready)
            || log.egress_raised.contains_key(&key)
            || log.egress_active.get(machine) != Some(&tag)
        {
            return None;
        }
        log.flush(&self.inner.tx, |key, _| key.1 == machine);
        let value = data["value"].clone();
        let threshold = data["threshold"].clone();
        let ev = Ev::warning(
            reason::EGRESS_SIGNAL,
            format!("egress {signal} {value} over threshold {threshold}"),
        )
        .of(machine, namespace)
        .data(data.clone());
        let at = Utc::now();
        let seq = log.observation_line(&self.inner.tx, ev, at)?;
        *log.emitted
            .entry((event::WARNING, reason::EGRESS_SIGNAL))
            .or_default() += 1;
        log.egress_raised.insert(
            key,
            log::EgressRaise {
                tag,
                snapshot: api::RaisedEgressSignal {
                    machine_id: machine.into(),
                    namespace: namespace.into(),
                    signal: signal.into(),
                    raised_seq: seq,
                    raised_at: at,
                    data,
                },
            },
        );
        Some(seq)
    }

    /// Clears the exact raise the detector saw; a different raise of the same measure stays.
    pub fn clear_egress(&self, machine: &str, signal: &str, raised_seq: u64) -> bool {
        let mut log = self.inner.log.lock().unwrap();
        let key = (machine.to_string(), signal.to_string());
        self.clear_egress_locked(&mut log, &key, raised_seq)
    }

    fn clear_egress_locked(&self, log: &mut Log, key: &(String, String), raised_seq: u64) -> bool {
        let Some(raised) = log.egress_raised.get(key) else {
            return false;
        };
        if raised.snapshot.raised_seq != raised_seq {
            return false;
        }
        let (machine, signal) = key;
        let ev = Ev::normal(
            reason::EGRESS_SIGNAL_CLEARED,
            format!("egress {signal} signal cleared"),
        )
        .of(machine, &raised.snapshot.namespace)
        .data(serde_json::json!({"signal": signal, "raised_seq": raised_seq}));
        log.flush(&self.inner.tx, |key, _| key.1 == *machine);
        if log
            .observation_line(&self.inner.tx, ev, Utc::now())
            .is_none()
        {
            return false;
        }
        *log.emitted
            .entry((event::NORMAL, reason::EGRESS_SIGNAL_CLEARED))
            .or_default() += 1;
        log.egress_raised.remove(key);
        true
    }

    /// A stop clears every measure of the machine, each naming the raise it ends.
    pub fn clear_egress_machine(&self, machine: &str, retired_tag: Option<u32>) {
        let Some(tag) = retired_tag else {
            return;
        };
        let mut log = self.inner.log.lock().unwrap();
        if log.egress_active.get(machine) == Some(&tag) {
            log.egress_active.remove(machine);
        }
        self.clear_retired_egress(&mut log, Some(machine));
    }

    pub(crate) fn retry_egress_events(&self) {
        let mut log = self.inner.log.lock().unwrap();
        log.commit_egress_reset(&self.inner.tx);
        self.clear_retired_egress(&mut log, None);
    }

    fn clear_retired_egress(&self, log: &mut Log, machine: Option<&str>) {
        let retired: Vec<_> = log
            .egress_raised
            .iter()
            .filter(|((id, _), raised)| {
                machine.is_none_or(|machine| id == machine)
                    && log.egress_active.get(id) != Some(&raised.tag)
            })
            .map(|(key, raised)| (key.clone(), raised.snapshot.raised_seq))
            .collect();
        for (key, seq) in retired {
            self.clear_egress_locked(log, &key, seq);
        }
    }

    /// How many events were logged since the daemon started, by type and reason.
    pub fn emitted(&self) -> BTreeMap<(&'static str, &'static str), u64> {
        self.inner.log.lock().unwrap().emitted.clone()
    }

    /// Up to `limit` events after `since` that the filter keeps (blocking: it reads files).
    pub fn read(&self, since: u64, f: &Filter, limit: usize) -> Result<Page> {
        let (dir, files, last, durable, pruned) = {
            let log = self.inner.log.lock().unwrap();
            (
                log.dir.clone(),
                log.files.clone(),
                log.seq,
                log.written,
                log.pruned,
            )
        };
        let oldest = files.values().next().map_or(last + 1, |f| f.first);
        check_since(since, pruned, oldest, last)?;
        let files: Vec<(String, File)> = files.into_iter().collect();
        // From the last file that starts at or before the first event wanted.
        let from = files
            .iter()
            .rposition(|(_, f)| f.first <= since + 1)
            .unwrap_or(0);
        let mut events = Vec::new();
        for (key, _) in &files[from..] {
            let file = match std::fs::File::open(path(&dir, key)) {
                Ok(f) => f,
                // Removed by retention since the list was taken.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let (pruned, oldest) = {
                        let log = self.inner.log.lock().unwrap();
                        (log.pruned, log.oldest())
                    };
                    check_since(since, pruned, oldest, last)?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            for e in lines(file) {
                if e.seq <= since {
                    continue;
                }
                if e.seq > last {
                    break;
                }
                let seq = e.seq;
                if f.matches(&e) {
                    events.push(e);
                    if events.len() == limit {
                        return Ok(Page { events, next: seq });
                    }
                }
            }
        }
        // Never past the last line on disk: a seq spent without one can be given out again.
        Ok(Page {
            events,
            next: last.min(durable),
        })
    }

    /// Removes whole hours older than `keep_days`, then the oldest hours while more than `max`
    /// lines are kept; the newest file always stays, so the last seq is never lost.
    pub fn prune(&self, now: DateTime<Utc>, keep_days: u32, max: u64) -> Result<usize> {
        let cut = hour_key(now - Duration::days(keep_days as i64));
        let mut log = self.inner.log.lock().unwrap();
        let mut removed = 0;
        while log.files.len() > 1 {
            let key = log.files.keys().next().cloned().unwrap();
            let kept: u64 = log.files.values().map(|f| f.lines).sum();
            if key >= cut && kept <= max {
                break;
            }
            let p = path(&log.dir, &key);
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("remove {}", p.display())),
            }
            if let Some(f) = log.files.remove(&key) {
                log.pruned = f.last;
            }
            removed += 1;
        }
        Ok(removed)
    }

    /// Logs every folded repeat, then ends every watch: the daemon is going down. A machine's
    /// version stays its last flip's seq, which no line carries: a writer that read the
    /// summary gets one 409.
    pub fn close(&self) {
        let mut log = self.inner.log.lock().unwrap();
        log.flush(&self.inner.tx, |_, _| true);
        log.series.clear();
        drop(log);
        self.inner.closing.send_replace(true);
    }

    /// Each event from now on, as watchers get them, and whether the daemon is going down:
    /// what a stream that is not an event watch (a logs follow) ends on.
    pub fn subscribe(&self) -> (broadcast::Receiver<api::Event>, watch::Receiver<bool>) {
        (self.inner.tx.subscribe(), self.inner.closing.subscribe())
    }

    /// A watch from `since`: checked and its first page read now, so a cursor the log cannot
    /// answer is refused before any line goes out; then the lines, one per event (the page,
    /// the pages after it, then each new event), a bookmark every `HEARTBEAT` of quiet, and a
    /// last error line when the watcher fell behind or the daemon goes down. Ends when `tx` is
    /// dropped.
    pub async fn watch(&self, since: u64, f: Filter, tx: mpsc::Sender<String>) -> Result<()> {
        // Subscribed before the first read: an event logged in between is in one or both,
        // and the seq tells which were sent.
        let rx = self.inner.tx.subscribe();
        let page = self.read_blocking(since, f.clone()).await?;
        let me = self.clone();
        tokio::spawn(async move { me.stream(rx, page, f, tx).await });
        Ok(())
    }

    pub(super) async fn read_blocking(&self, since: u64, f: Filter) -> Result<Page> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.read(since, &f, api::events_limit(None))).await?
    }

    pub(super) async fn stream(
        &self,
        mut rx: broadcast::Receiver<api::Event>,
        mut page: Page,
        f: Filter,
        tx: mpsc::Sender<String>,
    ) {
        let mut closing = self.inner.closing.subscribe();
        let line = |e: &api::Event| serde_json::to_string(e).unwrap_or_default() + "\n";
        let mut cursor;
        loop {
            let full = page.events.len() == api::events_limit(None);
            for e in &page.events {
                if !send(&tx, &mut closing, line(e)).await {
                    return;
                }
            }
            cursor = page.next;
            if !full {
                break;
            }
            page = match self.read_blocking(cursor, f.clone()).await {
                Ok(p) => p,
                Err(err) => {
                    send(&tx, &mut closing, last_line("gone", &format!("{err:#}"))).await;
                    return;
                }
            };
        }
        let start = tokio::time::Instant::now() + HEARTBEAT;
        let mut beat = tokio::time::interval_at(start, HEARTBEAT);
        loop {
            // The line to send, and whether it is the last.
            let (out, last) = tokio::select! {
                r = rx.recv() => match r {
                    Ok(e) if e.seq <= cursor => continue,
                    Ok(e) => {
                        cursor = e.seq;
                        if !f.matches(&e) {
                            continue;
                        }
                        (line(&e), false)
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        let why = format!(
                            "the watch fell {n} events behind the log: watch again from since={cursor}"
                        );
                        (last_line("lagged", &why), true)
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                // Every event up to `cursor` was looked at: a watch again from it misses nothing.
                _ = beat.tick() => (bookmark(cursor), false),
                _ = closing.wait_for(|c| *c) => {
                    // Only if there is room: a daemon going down waits for no reader.
                    let why = format!("the daemon is going down: watch again from since={cursor}");
                    let _ = tx.try_send(last_line("shutdown", &why));
                    return;
                }
            };
            if !send(&tx, &mut closing, out).await || last {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::testutil::*;
    use briqyard_api::reason;

    #[test]
    fn committed_events_wait_for_success_and_never_reuse_a_failed_version() {
        let (_dir, ev) = open();
        let (mut rx, _) = ev.subscribe();
        let mut failed_version = 0;
        let event = || Ev::normal(reason::UPDATED, "target accepted").of("m_1", "t1");
        let failed: Result<()> = ev.commit_then_emit(event(), |seq| {
            failed_version = seq;
            anyhow::bail!("record sync failed")
        });
        assert!(failed.is_err());
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        let committed_version = ev
            .commit_then_emit(event(), |seq| {
                assert!(seq > failed_version);
                assert!(matches!(
                    rx.try_recv(),
                    Err(broadcast::error::TryRecvError::Empty)
                ));
                Ok(seq)
            })
            .unwrap();
        assert_eq!(rx.try_recv().unwrap().seq, committed_version);
        assert_eq!(ev.read(0, &Filter::default(), 10).unwrap().events.len(), 1);
    }

    #[test]
    fn seqs_go_on_across_a_restart_and_from_the_records() {
        let (dir, ev) = open();
        assert_eq!(ev.emit(Ev::normal(reason::HOST_STARTED, "up")), Some(1));
        let seq = ev.emit(
            Ev::warning(reason::EXITED, "exited with code 7")
                .of("m_1", "t1")
                .data(serde_json::json!({"code": 7})),
        );
        assert_eq!(seq, Some(2));
        drop(ev);
        // A new daemon goes on from the log.
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(
            ev.emit(Ev::normal(reason::HOST_STARTED, "up again")),
            Some(3)
        );
        // Counted from this daemon's start, by type and reason.
        ev.emit(Ev::warning(reason::EXITED, "exited with code 1"));
        ev.emit(Ev::warning(reason::EXITED, "exited with code 2"));
        assert_eq!(
            ev.emitted().into_iter().collect::<Vec<_>>(),
            vec![(("normal", "host_started"), 1), (("warning", "exited"), 2)]
        );
        let p = ev.read(0, &Filter::default(), 10).unwrap();
        let e = &p.events[1];
        assert_eq!(
            (e.kind.as_str(), e.reason.as_str(), e.machine_id.as_str()),
            ("warning", "exited", "m_1")
        );
        assert_eq!(e.data, Some(serde_json::json!({"code": 7})));
        // A record that carries a later version than the log (its last lines lost) moves
        // the seq past it: a version is never handed out twice.
        ev.floor(40);
        ev.floor(10);
        assert_eq!(ev.emit(Ev::normal(reason::CREATED, "")), Some(41));
        // The files are the daemon's alone.
        use std::os::unix::fs::PermissionsExt;
        for f in ndjson_files(dir.path())
            .into_iter()
            .chain([dir.path().join("log_id")])
        {
            assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn a_read_pages_from_its_cursor_and_filters() {
        let (_dir, ev) = open();
        ev.emit(Ev::normal(reason::HOST_STARTED, "up"));
        ev.emit(Ev::normal(reason::CREATED, "").of("m_a", "t1"));
        ev.emit(Ev::normal(reason::CREATED, "").of("m_b", "t2"));
        ev.emit(Ev::warning(reason::BOOT_FAILED, "").of("m_a", "t1"));
        ev.emit(Ev::normal(reason::DESTROYED, "").of("m_a", "t1"));
        assert_eq!(all(&ev, 0), [1, 2, 3, 4, 5]);
        assert_eq!(all(&ev, 3), [4, 5]);
        // A full page's cursor is its last event; the rest come from there.
        let p = ev.read(0, &Filter::default(), 2).unwrap();
        assert_eq!((p.events.len(), p.next), (2, 2));
        // A page the filter left short reads to the end: its cursor is the last seq, so a
        // poller never reads the same lines again.
        let mine = Filter {
            machine: Some("m_a".into()),
            ..Default::default()
        };
        let p = ev.read(0, &mine, 10).unwrap();
        let seqs: Vec<u64> = p.events.iter().map(|e| e.seq).collect();
        assert_eq!((seqs, p.next), (vec![2, 4, 5], 5));
        let warnings = Filter {
            namespace: Some("t1".into()),
            kind: Some("warning".into()),
            ..Default::default()
        };
        assert_eq!(ev.read(0, &warnings, 10).unwrap().events[0].seq, 4);
        assert_eq!(
            ev.read(5, &mine, 10).unwrap(),
            Page {
                events: vec![],
                next: 5
            }
        );
        // Past the last seq: the log began again, which the reader must learn.
        let err = ev.read(9, &Filter::default(), 10).unwrap_err();
        let gone = err.downcast_ref::<Gone>().expect("gone");
        assert_eq!(gone.oldest, 1);
        assert!(
            gone.message.contains("past the last event, 5"),
            "{}",
            gone.message
        );
    }

    #[test]
    fn retention_removes_old_hours_and_keeps_the_count_but_never_the_newest() {
        let (dir, ev) = open();
        logged_at(&ev, "2026-10-01T10:00:00Z", 3);
        logged_at(&ev, "2026-10-19T10:00:00Z", 3);
        logged_at(&ev, "2026-10-20T10:00:00Z", 3);
        // Seven days: the first hour goes.
        let now = t("2026-10-20T12:00:00Z");
        assert_eq!(ev.prune(now, 7, 100).unwrap(), 1);
        assert_eq!(all(&ev, 0), [4, 5, 6, 7, 8, 9]);
        // A cursor before the oldest kept is gone; one just before it is whole.
        let err = ev.read(2, &Filter::default(), 10).unwrap_err();
        assert_eq!(err.downcast_ref::<Gone>().map(|g| g.oldest), Some(4));
        assert_eq!(all(&ev, 3), [4, 5, 6, 7, 8, 9]);
        // More than the cap: whole hours, oldest first.
        assert_eq!(ev.prune(now, 7, 4).unwrap(), 1);
        assert_eq!(all(&ev, 0), [7, 8, 9]);
        // The newest file stays, however old and however many: the last seq is in it.
        assert_eq!(ev.prune(t("2027-01-01T00:00:00Z"), 7, 1).unwrap(), 0);
        assert_eq!(ndjson_files(dir.path()).len(), 1);
        drop(ev);
        let ev = Events::open(dir.path()).unwrap();
        assert_eq!(ev.emit(Ev::normal(reason::CREATED, "")), Some(10));
    }

    /// The next line of a watch, within a second.
    async fn next(rx: &mut mpsc::Receiver<String>) -> serde_json::Value {
        let line = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("a line in time")
            .expect("the watch is open");
        assert!(line.ends_with('\n'), "{line:?}");
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn a_watch_sends_what_follows_its_cursor_then_each_new_event() {
        let (_dir, ev) = open();
        for i in 0..3 {
            ev.emit(Ev::normal(reason::CREATED, format!("{i}")).of("m_a", "t1"));
        }
        ev.emit(Ev::normal(reason::CREATED, "").of("m_b", "t2"));
        let (tx, mut rx) = mpsc::channel(16);
        let f = Filter {
            namespace: Some("t1".into()),
            ..Default::default()
        };
        ev.watch(1, f, tx).await.unwrap();
        assert_eq!(next(&mut rx).await["seq"], 2);
        assert_eq!(next(&mut rx).await["seq"], 3);
        // Live: t1's, not t2's.
        ev.emit(Ev::normal(reason::STOPPED, "").of("m_b", "t2"));
        ev.emit(Ev::normal(reason::STOPPED, "").of("m_a", "t1"));
        let e = next(&mut rx).await;
        assert_eq!(
            (e["seq"].as_u64(), e["reason"].as_str()),
            (Some(6), Some("stopped"))
        );
        // A cursor the log cannot answer is refused before any line.
        let (tx, _rx) = mpsc::channel(16);
        let err = ev.watch(99, Filter::default(), tx).await.unwrap_err();
        assert!(err.downcast_ref::<Gone>().is_some(), "{err:#}");
        // The daemon going down ends it with a last line saying so.
        ev.close();
        let e = next(&mut rx).await;
        assert_eq!(e["code"], "shutdown");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn a_watch_that_falls_behind_is_closed_and_never_blocks_the_log() {
        let (_dir, ev) = open();
        let (tx, mut rx) = mpsc::channel(16);
        ev.watch(0, Filter::default(), tx).await.unwrap();
        // More events than the buffer, faster than the watcher reads: every emit returns.
        for _ in 0..WATCH_BUFFER + 10 {
            ev.emit(Ev::normal(reason::CREATED, ""));
        }
        let mut last = serde_json::Value::Null;
        while let Some(line) = rx.recv().await {
            last = serde_json::from_str(&line).unwrap();
        }
        assert_eq!(last["code"], "lagged");
        assert!(last["error"]
            .as_str()
            .unwrap()
            .contains("watch again from since="));
    }

    #[test]
    fn egress_snapshots_and_retirement_share_the_log_sequence() {
        let (_dir, events) = open();
        events.activate_egress("m_a", 7);
        let data = serde_json::json!({
            "signal": "new_flows",
            "value": 12,
            "threshold": 10,
            "window_sec": 10,
            "reading": "exact",
            "sample": ["192.0.2.10:443/tcp"],
        });
        let raised = events.raise_egress("m_a", "t1", 7, "new_flows", data.clone());
        assert_eq!(raised, Some(1));
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "new_flows", data.clone()),
            None
        );
        let cut = events.egress_signals().unwrap();
        assert_eq!(cut.seq, 1);
        assert_eq!(cut.raised.len(), 1);
        assert_eq!(cut.raised[0].raised_seq, 1);
        assert_eq!(cut.raised[0].data, data);
        let page = events.read(0, &Filter::default(), 20).unwrap();
        let logged_raise = &page.events[0];
        assert_eq!(logged_raise.reason, reason::EGRESS_SIGNAL);
        assert_eq!(
            serde_json::to_value(&cut.raised[0]).unwrap(),
            serde_json::json!({
                "machine_id": "m_a",
                "namespace": "t1",
                "signal": "new_flows",
                "raised_seq": logged_raise.seq,
                "raised_at": logged_raise.at,
                "data": data,
            }),
        );
        assert!(events.clear_egress("m_a", "new_flows", 1));
        assert!(events.egress_signals().unwrap().raised.is_empty());
        assert_eq!(events.egress_signals().unwrap().seq, 2);

        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "new_flows", data.clone()),
            Some(3)
        );
        events.clear_egress_machine("m_a", Some(7));
        let stopped = events.egress_signals().unwrap();
        assert_eq!(stopped.seq, 4);
        assert!(stopped.raised.is_empty());
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "new_flows", data.clone()),
            None
        );
        events.activate_egress("m_a", 8);
        assert_eq!(
            events.raise_egress("m_a", "t1", 8, "new_flows", data),
            Some(5)
        );
        let page = events.read(0, &Filter::default(), 20).unwrap();
        assert_eq!(page.events[1].reason, reason::EGRESS_SIGNAL_CLEARED);
        assert_eq!(page.events[1].data.as_ref().unwrap()["raised_seq"], 1);
        assert_eq!(page.events[3].data.as_ref().unwrap()["raised_seq"], 3);
    }

    #[tokio::test]
    async fn a_watch_keeps_only_the_reasons_asked_in_its_backlog_and_after() {
        let (_dir, ev) = open();
        ev.emit(Ev::normal(reason::CREATED, "a"));
        ev.emit(Ev::normal(reason::STOPPED, "b"));
        let (tx, mut rx) = mpsc::channel(16);
        let f = Filter {
            reasons: vec!["stopped".into(), "destroyed".into()],
            ..Default::default()
        };
        ev.watch(0, f, tx).await.unwrap();
        ev.emit(Ev::normal(reason::STARTED, "c"));
        ev.emit(Ev::normal(reason::DESTROYED, "d"));
        for (seq, reason) in [(2, "stopped"), (4, "destroyed")] {
            let e = next(&mut rx).await;
            assert_eq!(
                (e["seq"].as_u64(), e["reason"].as_str()),
                (Some(seq), Some(reason))
            );
        }
    }

    #[test]
    fn egress_snapshot_cursor_skips_unwritten_sequences_across_restart_and_reset() {
        let (dir, events) = open();
        events.activate_egress("m_a", 7);
        let data = serde_json::json!({"signal": "packets", "value": 12, "threshold": 10});
        events.emit_at(
            Ev::normal(reason::HOST_STARTED, "up"),
            Utc::now() + chrono::Duration::hours(1),
        );
        let mut watcher = events.inner.tx.subscribe();
        events.refuse_lines();
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "packets", data.clone()),
            None
        );
        let cut = events.egress_signals().unwrap();
        assert_eq!(cut.seq, 1);
        assert!(cut.raised.is_empty());
        assert!(watcher.try_recv().is_err());

        drop(events);
        let events = Events::open(dir.path()).unwrap();
        assert!(events.egress_signals().is_none());
        assert_eq!(
            events.emit(Ev::normal(reason::HOST_STARTED, "restart")),
            Some(2)
        );
        events.activate_egress("m_a", 7);
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "packets", data.clone()),
            Some(3)
        );
        let after = events.read(cut.seq, &Filter::default(), 20).unwrap();
        let raised = events.egress_signals().unwrap();
        assert_eq!((after.events.len(), after.next), (2, 3));
        assert_eq!(after.events[0].reason, reason::HOST_STARTED);
        assert_eq!(raised.seq, after.next);
        assert_eq!(raised.raised[0].raised_seq, after.events[1].seq);
        assert_eq!(raised.raised[0].raised_at, after.events[1].at);
        assert_eq!(raised.log_id, cut.log_id);

        drop(events);
        let events = Events::open(dir.path()).unwrap();
        events.activate_egress("m_a", 7);
        let mut watcher = events.inner.tx.subscribe();
        events.refuse_lines();
        assert_eq!(
            events.emit(Ev::normal(reason::HOST_STARTED, "up again")),
            None
        );
        assert!(events.egress_signals().is_none());
        assert_eq!(events.log_id(), raised.log_id);
        assert!(events
            .raise_egress("m_a", "t1", 7, "packets", data.clone())
            .is_none());
        let unchanged = events.read(raised.seq, &Filter::default(), 20).unwrap();
        assert_eq!((unchanged.events.len(), unchanged.next), (0, raised.seq));
        assert!(watcher.try_recv().is_err());
        events.allow_lines();
        events.retry_egress_events();
        events.retry_egress_events();
        let restarted = events.egress_signals().unwrap();
        assert_eq!((restarted.log_id, restarted.seq), (raised.log_id, 5));
        assert!(restarted.raised.is_empty());
        let after = events.read(raised.seq, &Filter::default(), 20).unwrap();
        assert_eq!((after.events.len(), after.next), (1, restarted.seq));
        assert_eq!(after.events[0].reason, reason::HOST_STARTED);
        assert_eq!(watcher.try_recv().unwrap(), after.events[0]);
        assert!(watcher.try_recv().is_err());
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "packets", data.clone()),
            Some(6)
        );

        let (_other_dir, reset) = open();
        reset.activate_egress("m_a", 7);
        assert_eq!(reset.raise_egress("m_a", "t1", 7, "packets", data), Some(1));
        let reset = reset.egress_signals().unwrap();
        assert_ne!(reset.log_id, cut.log_id);
        assert_eq!(reset.seq, cut.seq);
    }

    #[test]
    fn egress_unwritten_clear_keeps_the_raise_at_the_committed_cursor() {
        let (_dir, events) = open();
        events.activate_egress("m_a", 7);
        events.emit_at(
            Ev::normal(reason::HOST_STARTED, "up"),
            Utc::now() + chrono::Duration::hours(1),
        );
        let data = serde_json::json!({"signal": "packets", "value": 12, "threshold": 10});
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "packets", data),
            Some(2)
        );
        let cut = events.egress_signals().unwrap();
        let mut watcher = events.inner.tx.subscribe();
        events.refuse_lines();
        assert!(!events.clear_egress("m_a", "packets", 2));
        assert_eq!(events.egress_signals().unwrap(), cut);
        assert!(watcher.try_recv().is_err());
        let after = events.read(cut.seq, &Filter::default(), 20).unwrap();
        assert!(after.events.is_empty());
        assert_eq!(after.next, cut.seq);

        events.clear_egress_machine("m_a", Some(7));
        assert_eq!(events.egress_signals().unwrap(), cut);
        events.inner.log.lock().unwrap().open = None;
        events.retry_egress_events();
        events.retry_egress_events();
        let settled = events.egress_signals().unwrap();
        assert!(settled.raised.is_empty());
        let after = events.read(cut.seq, &Filter::default(), 20).unwrap();
        assert_eq!((after.events.len(), after.next, settled.seq), (1, 5, 5));
        assert_eq!(after.events[0].reason, reason::EGRESS_SIGNAL_CLEARED);
        assert_eq!(after.events[0].data.as_ref().unwrap()["raised_seq"], 2);
        let data = serde_json::json!({"signal": "packets", "value": 12, "threshold": 10});
        assert_eq!(
            events.raise_egress("m_a", "t1", 7, "packets", data.clone()),
            None
        );
        events.activate_egress("m_a", 8);
        assert_eq!(
            events.raise_egress("m_a", "t1", 8, "packets", data),
            Some(6)
        );
    }

    #[tokio::test]
    async fn a_quiet_watch_sends_a_heartbeat() {
        let (_dir, ev) = open();
        let (tx, mut rx) = mpsc::channel(16);
        ev.watch(0, Filter::default(), tx).await.unwrap();
        // One event through: the watch is past its backlog and waits on the log.
        ev.emit(Ev::normal(reason::CREATED, ""));
        assert_eq!(next(&mut rx).await["seq"], 1);
        tokio::time::pause();
        tokio::time::advance(HEARTBEAT + std::time::Duration::from_secs(1)).await;
        // A bookmark: every event up to it was looked at.
        assert_eq!(next(&mut rx).await, serde_json::json!({"bookmark": 1}));
    }
}
