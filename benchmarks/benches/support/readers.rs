//! Aggregate throughput of shared resolvers after priming their caches.
use super::{HName, Instant, IpAddr, Name, Query, RData, RecordType, Recursor, Resolver, Route};
use std::{sync::Barrier, thread, time::Duration};

struct Case {
    host: Name,
    query: Query,
    expected: IpAddr,
}

impl Case {
    fn check_lemma(&self, resolver: &Resolver<Route>) {
        let answer = resolver.resolve(&self.host, 1).unwrap();
        assert_eq!(answer.records.len(), 1);
        assert_eq!(answer.addresses().next(), Some(self.expected));
    }

    async fn check_hickory(&self, resolver: &Recursor<Route>) {
        // The API takes ownership of the parsed question on every call.
        let answer = resolver
            .resolve(self.query.clone(), Instant::now(), false)
            .await
            .unwrap();
        assert_eq!(answer.answers.len(), 1);
        let RData::A(a) = &answer.answers[0].data else {
            panic!("expected A")
        };
        assert_eq!(IpAddr::from(a.0), self.expected);
    }
}

fn measure(
    questions: &[Case],
    lemma: &Resolver<Route>,
    hickory: &Recursor<Route>,
    use_lemma: bool,
    calls: usize,
) -> Duration {
    let gate = Barrier::new(questions.len() + 1);
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for question in questions {
            handles.push(scope.spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    gate.wait();
                    gate.wait();
                    if use_lemma {
                        for _ in 0..calls {
                            question.check_lemma(lemma);
                        }
                    } else {
                        for _ in 0..calls {
                            question.check_hickory(hickory).await;
                        }
                    }
                    Instant::now()
                })
            }));
        }
        // Exclude thread and runtime setup, then time release to last completion.
        gate.wait();
        let start = Instant::now();
        gate.wait();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .max()
            .unwrap()
            .duration_since(start)
    })
}

pub(super) async fn run(
    new_lemma: impl Fn() -> Resolver<Route>,
    new_hickory: impl Fn() -> Recursor<Route>,
    snapshot: impl Fn() -> [usize; 4],
    zone: &str,
    quick: bool,
) {
    let mut cases = [
        (1, true),
        (2, true),
        (2, false),
        (4, true),
        (4, false),
        (8, true),
        (8, false),
    ];
    let calls = if quick { 512 } else { 131_072 };
    println!("round,workers,same_name,library,lookups,elapsed_ns");
    for round in 0..=if quick { 1 } else { 12 } {
        if round % 2 == 0 {
            cases.reverse();
        }
        for &(workers, same_name) in &cases {
            let lemma = new_lemma();
            let hickory = new_hickory();
            let mut questions = Vec::new();
            for i in 0..workers {
                let id = if same_name { 1 } else { i + 1 };
                let text = format!("host{id}.{zone}");
                let case = Case {
                    host: Name::from_ascii(&text).unwrap(),
                    query: Query::query(HName::from_ascii(&text).unwrap(), RecordType::A),
                    expected: IpAddr::from([93, 184, 0, id as u8]),
                };
                case.check_lemma(&lemma);
                case.check_hickory(&hickory).await;
                questions.push(case);
            }
            tokio::task::yield_now().await;
            for index in 0..2 {
                let use_lemma = (index + round / 2) % 2 == 0;
                let library = if use_lemma { "lemma" } else { "hickory" };
                let before = snapshot();
                let elapsed = measure(&questions, &lemma, &hickory, use_lemma, calls);
                assert_eq!(snapshot(), before, "unexpected upstream query");
                if round > 0 {
                    println!(
                        "{round},{workers},{same_name},{library},{},{}",
                        calls * workers,
                        elapsed.as_nanos()
                    );
                }
            }
        }
    }
}
