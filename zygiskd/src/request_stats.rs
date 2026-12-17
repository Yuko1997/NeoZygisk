use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestStatsSnapshot {
    queued: u64,
    dequeued: u64,
    rejected: u64,
    wait_us_total: u64,
    wait_us_max: u64,
    header_max_us: u64,
    header_us: u64,
    header_errors: u64,
    header_count: u64,
}

impl RequestStatsSnapshot {
    fn queue_len(self) -> u64 {
        self.queued.saturating_sub(self.dequeued)
    }

    pub fn urgent_since(self, last: Self) -> bool {
        self.rejected != last.rejected
            || (self.queue_len() >= 4) != (last.queue_len() >= 4)
            || self.wait_us_max.saturating_sub(last.wait_us_max) >= 50_000
    }
}

impl std::fmt::Display for RequestStatsSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\tWorkers: {} queued={} dequeued={} queue_len={} rejected={} wait_ms={} wait_max_ms={} header_count={} header_errors={} header_us={} header_max_us={}",
            if self.rejected > 0 { "⚠️" } else { "😋" },
            self.queued,
            self.dequeued,
            self.queue_len(),
            self.rejected,
            self.wait_us_total / 1000,
            self.wait_us_max / 1000,
            self.header_count,
            self.header_errors,
            self.header_us,
            self.header_max_us
        )
    }
}

#[derive(Default)]
pub struct RequestStats {
    queued: AtomicU64,
    dequeued: AtomicU64,
    rejected: AtomicU64,
    wait_us_total: AtomicU64,
    wait_us_max: AtomicU64,
    header_max_us: AtomicU64,
    header_us: AtomicU64,
    header_errors: AtomicU64,
    header_count: AtomicU64,
}

impl RequestStats {
    pub fn snapshot(&self) -> RequestStatsSnapshot {
        RequestStatsSnapshot {
            queued: self.queued.load(Relaxed),
            dequeued: self.dequeued.load(Relaxed),
            rejected: self.rejected.load(Relaxed),
            wait_us_total: self.wait_us_total.load(Relaxed),
            wait_us_max: self.wait_us_max.load(Relaxed),
            header_max_us: self.header_max_us.load(Relaxed),
            header_us: self.header_us.load(Relaxed),
            header_errors: self.header_errors.load(Relaxed),
            header_count: self.header_count.load(Relaxed),
        }
    }

    pub fn record_header(&self, elapsed: Duration, failed: bool) {
        let us = elapsed.as_micros() as u64;
        self.header_count.fetch_add(1, Relaxed);
        self.header_us.fetch_add(us, Relaxed);
        if us > self.header_max_us.load(Relaxed) {
            self.header_max_us.fetch_max(us, Relaxed);
        }
        if failed {
            self.header_errors.fetch_add(1, Relaxed);
        }
    }

    pub fn reserve(&self) {
        self.queued.fetch_add(1, Relaxed);
    }

    pub fn reject(&self) {
        self.queued.fetch_sub(1, Relaxed);
        self.rejected.fetch_add(1, Relaxed);
    }

    pub fn record_wait(&self, elapsed: Duration) {
        let us = elapsed.as_micros() as u64;
        self.wait_us_total.fetch_add(us, Relaxed);
        if us > self.wait_us_max.load(Relaxed) {
            self.wait_us_max.fetch_max(us, Relaxed);
        }
        self.dequeued.fetch_add(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_before_converting() {
        let stats = RequestStats::default();
        for _ in 0..10_000 {
            stats.reserve();
            stats.record_wait(Duration::from_micros(500));
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.wait_us_max, 500);
        assert_eq!(
            snapshot.to_string(),
            "\tWorkers: 😋 queued=10000 dequeued=10000 queue_len=0 rejected=0 wait_ms=5000 wait_max_ms=0 header_count=0 header_errors=0 header_us=0 header_max_us=0"
        );
        stats.reserve();
        stats.reject();
        assert!(stats.snapshot().urgent_since(snapshot));
        assert_eq!(stats.snapshot().queue_len(), 0);
    }

    #[test]
    fn header_time_excludes_queue_wait() {
        let stats = RequestStats::default();
        stats.record_header(Duration::from_micros(800), false);
        stats.record_header(Duration::from_micros(2200), true);
        let current = stats.snapshot();
        assert_eq!((current.header_count, current.header_errors), (2, 1));
        assert_eq!((current.header_us, current.header_max_us), (3000, 2200));
        assert_eq!(current.wait_us_total, 0);
    }

    #[test]
    fn urgent_thresholds() {
        let last = RequestStatsSnapshot::default();
        let mut now = RequestStatsSnapshot {
            queued: 3,
            wait_us_max: 49_999,
            ..last
        };
        assert!(!now.urgent_since(last));
        now.queued = 4;
        assert!(now.urgent_since(last));
        assert!(last.urgent_since(now));
        now.queued = 0;
        now.wait_us_max += 1;
        assert!(now.urgent_since(last));
    }
}
