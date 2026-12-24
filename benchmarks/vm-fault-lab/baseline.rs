//! Replay a single independent probe set with the existing scope diagnoser.
mod diagnosis;
mod egress;
use diagnosis::Diagnoser;
use egress::{Failure, FailureKind, UpstreamStage};
use std::io::{self, BufRead, ErrorKind};
use std::time::Duration;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut monitor = Diagnoser::new(Duration::from_secs(10), 16);
        let mut findings = Vec::new();
        for (stage, result) in line.split_whitespace().enumerate() {
            let error = match result {
                "Ok" => {
                    monitor.success(1, stage as u64, 1);
                    continue;
                }
                "TimedOut" => ErrorKind::TimedOut,
                "AddrNotAvailable" => ErrorKind::AddrNotAvailable,
                "WouldBlock" => ErrorKind::WouldBlock,
                "PermissionDenied" => ErrorKind::PermissionDenied,
                _ => ErrorKind::Other,
            };
            let kind = match stage {
                0 => FailureKind::Resolution(error),
                1 => FailureKind::Connect(error),
                2 => FailureKind::Upstream(
                    if error == ErrorKind::PermissionDenied {
                        UpstreamStage::Write
                    } else {
                        UpstreamStage::Read
                    },
                    error,
                ),
                _ => unreachable!(),
            };
            let report = monitor.diagnose(
                1,
                stage as u64,
                Failure {
                    sandbox: 1,
                    kind,
                    elapsed: Duration::ZERO,
                    os_code: None,
                },
            );
            findings.push(format!("{:?}", report.finding));
        }
        println!(
            "{}",
            if findings.is_empty() {
                "healthy".into()
            } else {
                findings.join("+")
            }
        );
    }
}
