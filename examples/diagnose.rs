//! Replay the two instrumented connection failures from one local VM trial.
//! Host and destination are opaque IDs assigned for this single route.
use lemma::{
    diagnosis::Diagnoser,
    egress::{Failure, FailureKind},
};
use std::{io::ErrorKind, time::Duration};

fn main() {
    let mut monitor = Diagnoser::new(Duration::from_secs(10), 4096);
    for (sandbox, micros) in [(28854, 3002169), (80237, 3002122)] {
        let failure = Failure {
            sandbox,
            kind: FailureKind::Connect(ErrorKind::TimedOut),
            elapsed: Duration::from_micros(micros),
            os_code: None,
        };
        let d = monitor.diagnose(1, 1, failure);
        println!(
            "{} finding={:?} matches={}\n{}",
            d.failure,
            d.finding,
            d.matching_failures,
            d.next_check()
        );
    }
}
