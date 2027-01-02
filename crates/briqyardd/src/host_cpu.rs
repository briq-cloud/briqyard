//! The host's CPUs as the daemon reports them to a fleet and on `/v1/status` (ADR 0216): how
//! many hardware threads, how many were busy over the last minute, and their highest clock.

use briqyard_api as api;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const EVERY: Duration = Duration::from_secs(5);
const WINDOW: Duration = Duration::from_secs(60);
/// How old the newest sample may be for a figure to be given.
const STALE: Duration = Duration::from_secs(15);

/// One reading of `/proc/stat`: the ticks of its line for all CPUs, and the CPUs it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub busy: u64,
    pub total: u64,
    pub threads: u32,
}

/// Busy is neither idle nor waiting for I/O; `guest` and `guest_nice` are in `user` and `nice`
/// already. The threads are the `cpuN` lines, so they are of the same CPUs as the ticks.
pub fn parse(stat: &str) -> Option<Reading> {
    let mut lines = stat.lines();
    let mut fields = lines.next()?.split_ascii_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let ticks: Vec<u64> = fields.map(|f| f.parse().ok()).collect::<Option<_>>()?;
    let [user, nice, system, idle, iowait, rest @ ..] = ticks.as_slice() else {
        return None;
    };
    // irq, softirq and steal; an old kernel has fewer.
    let busy = user + nice + system + rest.iter().take(3).sum::<u64>();
    let per_cpu = lines
        .filter_map(|line| line.strip_prefix("cpu"))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    let threads = u32::try_from(per_cpu.count()).ok().filter(|n| *n > 0)?;
    Some(Reading {
        busy,
        total: busy + idle + iowait,
        threads,
    })
}

/// `cpuinfo_max_freq` (kHz) in MHz.
pub fn mhz(khz: &str) -> Option<u32> {
    let khz: u64 = khz.trim().parse().ok()?;
    u32::try_from(khz / 1000).ok().filter(|mhz| *mhz > 0)
}

/// Samples what `read` gives of `/proc/stat` for as long as the daemon runs. Each read is on a
/// thread of its own, which neither the API nor the daemon's stop waits for (a dropped runtime
/// waits for its blocking pool), so one that hangs costs the figure and nothing else. Each starts
/// `EVERY` after the last ended: a stall is not made up by readings moments apart, which say
/// nothing of the minute.
pub async fn sample(
    samples: &Mutex<Samples>,
    read: impl Fn() -> std::io::Result<String> + Send + Sync + 'static,
) {
    let read = Arc::new(read);
    loop {
        let read = read.clone();
        let (done, stat) = tokio::sync::oneshot::channel();
        // A thread that cannot be started drops `done`: no figure this time.
        let _ = std::thread::Builder::new()
            .name("cpu-stat".into())
            .spawn(move || done.send(read()));
        let reading = stat
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|stat| parse(&stat));
        samples.lock().unwrap().push(Instant::now(), reading);
        tokio::time::sleep(EVERY).await;
    }
}

#[derive(Default)]
pub struct Samples {
    readings: VecDeque<(Instant, Reading)>,
    max_mhz: Option<u32>,
}

impl Samples {
    pub fn set_max_mhz(&mut self, max_mhz: Option<u32>) {
        self.max_mhz = max_mhz;
    }

    /// A reading of `/proc/stat` taken at `at`; `None`, it could not be read, and what was
    /// sampled before is dropped.
    pub fn push(&mut self, at: Instant, reading: Option<Reading>) {
        let Some(reading) = reading else {
            self.readings.clear();
            return;
        };
        self.readings.push_back((at, reading));
        while self
            .readings
            .front()
            .is_some_and(|(first, _)| at.duration_since(*first) > WINDOW)
        {
            self.readings.pop_front();
        }
    }

    /// The figures at `now`: none before two samples, or once the newest is older than `STALE`.
    pub fn report(&self, now: Instant) -> Option<api::HostCpu> {
        let (&(_, first), &(at, last)) = (self.readings.front()?, self.readings.back()?);
        if now.duration_since(at) > STALE {
            return None;
        }
        let total = last.total.saturating_sub(first.total);
        if total == 0 {
            return None;
        }
        let busy = last.busy.saturating_sub(first.busy).min(total);
        let busy_millis = u128::from(busy) * u128::from(last.threads) * 1000 / u128::from(total);
        Some(api::HostCpu {
            threads: last.threads,
            busy_millis: u32::try_from(busy_millis).unwrap_or(u32::MAX),
            max_mhz: self.max_mhz,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reading of a host with 8 CPUs.
    fn of(busy: u64, total: u64) -> Option<Reading> {
        Some(Reading {
            busy,
            total,
            threads: 8,
        })
    }

    #[test]
    fn the_aggregate_line_counts_guest_time_once_and_iowait_as_idle() {
        let stat = "cpu  100 20 30 800 50 5 6 7 40 10\ncpu0 1 1 1 1 1 1 1 1 1 1\n\
                    cpu12 1 1 1 1 1 1 1 1 1 1\nintr 5\ncpufreq 1\n";
        let read = |busy, total, threads| {
            Some(Reading {
                busy,
                total,
                threads,
            })
        };
        assert_eq!(parse(stat), read(168, 1018, 2));
        assert_eq!(parse("cpu 1 2 3 4 5\ncpu0 1 2 3 4 5\n"), read(6, 15, 1));
        for bad in [
            "",
            "cpu 1 2 3 4 5\n",
            "cpu0 1 2 3 4 5\n",
            "cpu 1 2 3\ncpu0 1\n",
            "cpu 1 2 x 4 5\ncpu0 1\n",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(mhz("4200000\n"), Some(4200));
        assert_eq!((mhz("0"), mhz("fast")), (None, None));
    }

    #[test]
    fn busy_threads_are_averaged_over_the_window() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut samples = Samples::default();
        samples.set_max_mhz(Some(4200));
        samples.push(at(0), of(0, 0));
        assert_eq!(samples.report(at(0)), None, "one sample is no figure");
        samples.push(at(5), of(250, 1000));
        let cpu = samples.report(at(5)).unwrap();
        assert_eq!(
            (cpu.threads, cpu.busy_millis, cpu.max_mhz),
            (8, 2000, Some(4200))
        );
        // Idle since: the minute holds the busy start until it slides past it.
        for i in 2..=12 {
            samples.push(at(i * 5), of(250, i * 1000));
        }
        assert_eq!(samples.report(at(60)).unwrap().busy_millis, 166);
        samples.push(at(70), of(250, 14_000));
        assert_eq!(samples.report(at(70)).unwrap().busy_millis, 0);
    }

    const STAT: &str = "cpu 1 1 1 1 1\ncpu0 1 1 1 1 1\n";

    #[test]
    fn a_read_that_hangs_does_not_hold_the_runtime_when_it_is_dropped() {
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let (started, reading) = std::sync::mpsc::channel();
        let hung = Mutex::new(hung);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.spawn(async move {
            sample(&Mutex::default(), move || {
                let _ = started.send(());
                let _ = hung.lock().unwrap().recv_timeout(Duration::from_secs(5));
                Ok(STAT.into())
            })
            .await;
        });
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
        reading.recv_timeout(Duration::from_secs(2)).unwrap();
        let start = Instant::now();
        drop(runtime);
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(release);
    }

    #[tokio::test]
    async fn a_read_that_hangs_does_not_hold_the_async_thread() {
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let hung = Mutex::new(hung);
        let sampling = tokio::spawn(async move {
            sample(&Mutex::default(), move || {
                // Returns on its own in the end, so a read made on the async thread fails the
                // test instead of hanging it.
                let _ = hung.lock().unwrap().recv_timeout(Duration::from_secs(5));
                Ok(STAT.into())
            })
            .await;
        });
        let start = Instant::now();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(start.elapsed() < Duration::from_secs(2));
        sampling.abort();
        drop(release);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stall_is_not_made_up_by_readings_at_once() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || reads.load(std::sync::atomic::Ordering::SeqCst);
        let counted = reads.clone();
        let sampling = tokio::spawn(async move {
            sample(&Mutex::default(), move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(STAT.into())
            })
            .await;
        });
        // The paused clock must not run on while a read is on its thread: yield, never sleep.
        let settle = || async {
            let until = Instant::now() + Duration::from_millis(100);
            while Instant::now() < until {
                tokio::task::yield_now().await;
            }
        };
        settle().await;
        assert_eq!(count(), 1);
        // A minute and more goes by without the task running, as when the daemon is stopped.
        tokio::time::advance(Duration::from_secs(70)).await;
        settle().await;
        assert_eq!(count(), 2);
        sampling.abort();
    }

    #[test]
    fn a_stale_or_unreadable_stat_gives_no_figure() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut samples = Samples::default();
        samples.push(at(0), of(0, 0));
        samples.push(at(5), of(1, 10));
        assert!(samples.report(at(20)).is_some());
        assert_eq!(samples.report(at(21)), None);
        samples.push(at(25), None);
        assert_eq!(samples.report(at(25)), None);
        samples.push(at(30), of(2, 20));
        assert_eq!(samples.report(at(30)), None, "a new pair is needed");
    }
}
