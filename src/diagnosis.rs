//! Bounded, in-process correlation for one trusted fleet. Feed completed
//! requests in arrival order. IDs are opaque and must remain stable and
//! unique within the window. Never mix unrelated tenants' telemetry.
use crate::egress::{Failure, FailureKind};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    PolicyDenied,
    HttpResponse,
    InsufficientEvidence,
    SharedRoute,
    SuspectHost,
    SuspectDestination,
    SuspectSandbox,
    Mixed,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Diagnosis {
    pub failure: Failure,
    pub finding: Finding,
    /// Same host, destination and failure kind, including the current event.
    pub matching_failures: usize,
    pub peer_failed: bool,
    pub peer_succeeded: bool,
    pub another_host_failed: bool,
    pub another_host_succeeded: bool,
    pub another_destination_failed: bool,
    pub another_destination_succeeded: bool,
    /// Recent events were evicted. Scope inference is suppressed.
    pub incomplete: bool,
}

impl Diagnosis {
    pub fn next_check(&self) -> &'static str {
        match self.finding {
            Finding::PolicyDenied => "Inspect the sandbox policy binding and denied rule.",
            Finding::HttpResponse => "Inspect the HTTP status and upstream request logs.",
            Finding::SuspectHost => "Compare this host's routes and socket limits with the healthy host.",
            Finding::SuspectDestination => "Check the destination service and shared path from both hosts.",
            Finding::SuspectSandbox => "Compare sandbox network settings with the successful peer.",
            Finding::SharedRoute => "Probe the same destination from another host and a second destination from this host.",
            Finding::Mixed => "Separate overlapping failures by route and time before assigning a cause.",
            Finding::InsufficientEvidence if self.incomplete => "Increase the event capacity or shorten the window.",
            Finding::InsufficientEvidence => "Collect comparable peer attempts and successful controls.",
        }
    }
}

struct Event {
    at: Instant,
    host: u64,
    destination: u64,
    sandbox: u64,
    failure: Option<FailureKind>,
}

pub struct Diagnoser {
    history: VecDeque<Event>,
    window: Duration,
    capacity: usize,
    evicted: Option<Instant>,
}

impl Diagnoser {
    /// Panics for zero capacity or a zero window.
    pub fn new(window: Duration, capacity: usize) -> Self {
        assert!(!window.is_zero() && capacity > 0);
        Self {
            history: VecDeque::new(),
            window,
            capacity,
            evicted: None,
        }
    }

    pub fn success(&mut self, host: u64, destination: u64, sandbox: u64) {
        self.record(Event {
            at: Instant::now(),
            host,
            destination,
            sandbox,
            failure: None,
        });
    }

    fn record(&mut self, event: Event) {
        while self
            .history
            .front()
            .is_some_and(|e| event.at.duration_since(e.at) >= self.window)
        {
            self.history.pop_front();
        }
        if self.history.len() == self.capacity {
            self.evicted = self.history.pop_front().map(|e| e.at);
        }
        self.history.push_back(event);
    }

    /// O(window event count) per failure, amortized O(1) per success.
    /// Keep this off the connection path. Report one outcome per attempt.
    pub fn diagnose(&mut self, host: u64, destination: u64, failure: Failure) -> Diagnosis {
        self.at(Instant::now(), host, destination, failure)
    }

    fn at(&mut self, now: Instant, host: u64, destination: u64, failure: Failure) -> Diagnosis {
        self.record(Event {
            at: now,
            host,
            destination,
            sandbox: failure.sandbox,
            failure: Some(failure.kind),
        });
        let mut d = Diagnosis {
            failure,
            finding: Finding::InsufficientEvidence,
            matching_failures: 0,
            peer_failed: false,
            peer_succeeded: false,
            another_host_failed: false,
            another_host_succeeded: false,
            another_destination_failed: false,
            another_destination_succeeded: false,
            incomplete: self
                .evicted
                .is_some_and(|t| now.duration_since(t) < self.window),
        };
        // Only use controls observed since the first matching failure.
        for e in &self.history {
            let same_host = e.host == host;
            let same_dest = e.destination == destination;
            let failed = e.failure == Some(failure.kind);
            if same_host && same_dest && failed {
                d.matching_failures += 1;
            }
            if d.matching_failures == 0 || (e.failure.is_some() && !failed) {
                continue;
            }
            match (same_host, same_dest) {
                (true, true) if e.sandbox != failure.sandbox => {
                    d.peer_failed |= failed;
                    d.peer_succeeded |= !failed;
                }
                (false, true) => {
                    d.another_host_failed |= failed;
                    d.another_host_succeeded |= !failed;
                }
                (true, false) => {
                    d.another_destination_failed |= failed;
                    d.another_destination_succeeded |= !failed;
                }
                _ => {}
            }
        }
        d.finding = match failure.kind {
            FailureKind::Policy(_) => Finding::PolicyDenied,
            FailureKind::HttpStatus(_) => Finding::HttpResponse,
            _ if d.incomplete => Finding::InsufficientEvidence,
            _ if (d.another_host_failed && d.another_destination_failed)
                || (d.peer_failed && d.peer_succeeded)
                || (d.another_host_failed && d.another_host_succeeded)
                || (d.another_destination_failed && d.another_destination_succeeded) =>
            {
                Finding::Mixed
            }
            _ if d.peer_failed && d.another_destination_failed && d.another_host_succeeded => {
                Finding::SuspectHost
            }
            _ if d.another_host_failed && d.another_destination_succeeded && !d.peer_succeeded => {
                Finding::SuspectDestination
            }
            _ if d.peer_failed => Finding::SharedRoute,
            _ if d.peer_succeeded
                && d.matching_failures >= 2
                && !d.another_host_failed
                && !d.another_destination_failed =>
            {
                Finding::SuspectSandbox
            }
            _ => Finding::InsufficientEvidence,
        };
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::Denial;
    use std::io::ErrorKind::TimedOut;
    use Finding::*;
    fn timeout(sandbox: u64) -> Failure {
        Failure {
            sandbox,
            kind: FailureKind::Connect(TimedOut),
            elapsed: Duration::from_secs(3),
            os_code: None,
        }
    }
    fn monitor() -> Diagnoser {
        Diagnoser::new(Duration::from_secs(30), 32)
    }

    #[test]
    fn scope_controls() {
        let mut m = monitor();
        assert_eq!(m.diagnose(1, 1, timeout(1)).finding, InsufficientEvidence);
        assert_eq!(m.diagnose(1, 1, timeout(1)).finding, InsufficientEvidence);
        m.success(1, 1, 2);
        assert_eq!(m.diagnose(1, 1, timeout(1)).finding, SuspectSandbox);
        assert_eq!(m.diagnose(1, 1, timeout(3)).finding, Mixed);

        let mut m = monitor();
        m.diagnose(1, 1, timeout(1));
        assert_eq!(m.diagnose(1, 1, timeout(2)).finding, SharedRoute);
        m.diagnose(1, 2, timeout(1));
        m.success(2, 1, 3);
        assert_eq!(m.diagnose(1, 1, timeout(2)).finding, SuspectHost);
        m.diagnose(2, 1, timeout(3));
        assert_eq!(m.diagnose(1, 1, timeout(1)).finding, Mixed);

        let mut m = monitor();
        m.diagnose(1, 1, timeout(1));
        m.diagnose(2, 1, timeout(3));
        m.success(1, 2, 1);
        assert_eq!(m.diagnose(1, 1, timeout(1)).finding, SuspectDestination);
    }

    #[test]
    fn distinct_causes() {
        let mut m = monitor();
        m.success(1, 1, 2);
        m.diagnose(1, 1, timeout(1));
        let mut f = timeout(2);
        f.kind = FailureKind::Resolution(TimedOut);
        assert_eq!(m.diagnose(1, 1, f).finding, InsufficientEvidence);
        f.kind = FailureKind::Policy(Denial::Address);
        assert_eq!(m.diagnose(1, 1, f).finding, PolicyDenied);
        f.kind = FailureKind::HttpStatus(503);
        assert_eq!(m.diagnose(1, 1, f).finding, HttpResponse);
        let d = m.diagnose(1, 1, timeout(1));
        assert_eq!(d.matching_failures, 2);
        assert_eq!(d.finding, InsufficientEvidence);
    }

    #[test]
    fn expiry_and_capacity() {
        let t = Instant::now();
        let w = Duration::from_secs(10);
        let mut m = Diagnoser::new(w, 2);
        m.at(t, 1, 1, timeout(1));
        m.at(t, 1, 1, timeout(2));
        let d = m.at(t, 1, 1, timeout(3));
        assert!(d.incomplete);
        assert_eq!(d.finding, InsufficientEvidence);
        assert_eq!(m.history.len(), 2);
        let d = m.at(t + w, 1, 1, timeout(4));
        assert!(!d.incomplete);
        assert_eq!(d.matching_failures, 1);
        assert_eq!(d.finding, InsufficientEvidence);
    }
}
