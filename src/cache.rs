use crate::Name;
use std::collections::HashMap;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;

#[path = "cache_policy.rs"]
mod policy;
use policy::{admit, lookup, Admission, Decision};

type Key = (Name, u16);
type Answer<V> = (Arc<V>, Instant);

// Waiters keep their own generation alive even if the key is evicted
// or retried before they wake.
enum Outcome<V, E> {
    Answer(Answer<V>),
    Failed(Arc<E>),
    Retry,
}

struct Flight<V, E> {
    done: Condvar,
    outcome: OnceLock<Outcome<V, E>>,
}

struct State<V, E> {
    ready: HashMap<Key, Answer<V>>,
    flights: HashMap<Key, Arc<Flight<V, E>>>,
}

pub(crate) struct Cache<V, E> {
    capacity: usize,
    state: Mutex<State<V, E>>,
    space: Condvar,
}

impl<V: Clone, E: Clone> Cache<V, E> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(State {
                ready: HashMap::new(),
                flights: HashMap::new(),
            }),
            space: Condvar::new(),
        }
    }

    pub(crate) fn get_or_resolve(
        &self,
        name: &Name,
        qtype: u16,
        deadline: Instant,
        timeout: E,
        resolve: impl FnOnce() -> Result<(V, Instant), E>,
    ) -> Result<V, E> {
        let key = (name.clone(), qtype);
        let mut state = self.state.lock().unwrap();
        let (flight, victim) = loop {
            let cached = state.ready.get(&key);
            let now = Instant::now();
            match lookup(now, deadline, cached.map(|(_, end)| *end)) {
                Decision::Timeout => return Err(timeout),
                Decision::Hit => {
                    let value = Arc::clone(&cached.unwrap().0);
                    drop(state);
                    return Ok((*value).clone());
                }
                Decision::Miss => {}
            }

            if let Some(flight) = state.flights.get(&key).cloned() {
                while flight.outcome.get().is_none() {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        return Err(timeout);
                    };
                    state = flight.done.wait_timeout(state, left).unwrap().0;
                }
                drop(state);
                let now = Instant::now();
                if now >= deadline {
                    return Err(timeout);
                }
                match flight.outcome.get().unwrap() {
                    Outcome::Answer((value, end)) if now < *end => return Ok((**value).clone()),
                    Outcome::Failed(error) => return Err((**error).clone()),
                    _ => {}
                }
                // Expired before wakeup, or the leader panicked/timed out.
                drop(flight);
                state = self.state.lock().unwrap();
                continue;
            }

            let occupied = state.ready.len() + state.flights.len();
            let victim = if cached.is_some() {
                state.ready.remove(&key)
            } else {
                match admit(self.capacity, occupied, !state.ready.is_empty()) {
                    Admission::Bypass => {
                        drop(state);
                        let result = resolve();
                        return if Instant::now() >= deadline {
                            Err(timeout)
                        } else {
                            result.map(|(value, _)| value)
                        };
                    }
                    Admission::Wait => {
                        state = self
                            .space
                            .wait_timeout(state, deadline.saturating_duration_since(Instant::now()))
                            .unwrap()
                            .0;
                        continue;
                    }
                    Admission::Insert => None,
                    Admission::Replace => {
                        let victim = state.ready.keys().next().unwrap().clone();
                        state.ready.remove(&victim)
                    }
                }
            };
            let flight = Arc::new(Flight {
                done: Condvar::new(),
                outcome: OnceLock::new(),
            });
            state.flights.insert(key.clone(), flight.clone());
            break (flight, victim);
        };
        drop(state);

        // Neither resolution nor user-defined Drop/Clone runs under the lock.
        let result = catch_unwind(AssertUnwindSafe(|| {
            drop(victim);
            resolve()
                .map(|(v, end)| (Arc::new(v), end))
                .map_err(Arc::new)
        }));
        let mut state = self.state.lock().unwrap();
        state.flights.remove(&key);
        let now = Instant::now();
        let outcome = match &result {
            Ok(Ok(answer)) if lookup(now, deadline, Some(answer.1)) == Decision::Hit => {
                state.ready.insert(key, answer.clone());
                Outcome::Answer(answer.clone())
            }
            Ok(Err(error)) if now < deadline => Outcome::Failed(error.clone()),
            _ => Outcome::Retry,
        };
        flight
            .outcome
            .set(outcome)
            .unwrap_or_else(|_| unreachable!());
        drop(state);
        flight.done.notify_all();
        self.space.notify_all();

        match result {
            Err(panic) => resume_unwind(panic),
            Ok(_) if now >= deadline => Err(timeout),
            Ok(answer) => answer.map(|(v, _)| (*v).clone()).map_err(|e| (*e).clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    type TestCache = Cache<u16, &'static str>;

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn key_freshness_and_capacity() {
        let cache = TestCache::new(2);
        let name = Name::from_ascii("EXAMPLE.").unwrap();
        let lower = Name::from_ascii("example").unwrap();
        let get = |name: &Name, ty, value, end| {
            cache.get_or_resolve(name, ty, later(), "timeout", || Ok((value, end)))
        };
        assert_eq!(get(&name, 1, 1, Instant::now()), Ok(1));
        assert_eq!(get(&name, 1, 2, later()), Ok(2));
        assert_eq!(get(&lower, 1, 3, later()), Ok(2));
        assert_eq!(get(&lower, 28, 4, later()), Ok(4));
        assert_eq!(get(&Name::ROOT, 1, 5, later()), Ok(5));
        assert_eq!(cache.state.lock().unwrap().ready.len(), 2);
        assert_eq!(
            cache.get_or_resolve(&Name::ROOT, 1, Instant::now(), "late", || panic!()),
            Err("late")
        );
    }

    #[test]
    fn zero_capacity_bypasses_storage() {
        let cache = TestCache::new(0);
        for value in 1..=2 {
            assert_eq!(
                cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || Ok((value, later()))),
                Ok(value)
            );
        }
    }

    // Wait for the map, leader and follower to hold the same flight. Taking
    // the mutex here also ensures the follower has entered its condvar wait.
    fn joined(cache: &TestCache) {
        let deadline = later();
        loop {
            let state = cache.state.lock().unwrap();
            if Arc::strong_count(&state.flights[&(Name::ROOT, 1)]) == 3 {
                return;
            }
            drop(state);
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
    }

    #[test]
    fn followers_share_success_or_error_and_retry_after_panic_or_zero_ttl() {
        for mode in ["success", "error", "panic", "zero"] {
            let cache = TestCache::new(1);
            thread::scope(|scope| {
                let (started, wait) = mpsc::channel();
                let cache = &cache;
                let leader = scope.spawn(move || {
                    cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                        started.send(()).unwrap();
                        joined(cache);
                        match mode {
                            "success" => Ok((1, later())),
                            "error" => Err("failed"),
                            "panic" => panic!("resolver panic"),
                            _ => Ok((1, Instant::now())),
                        }
                    })
                });
                wait.recv().unwrap();
                let follower =
                    cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || Ok((2, later())));
                let result = leader.join();
                match mode {
                    "success" => {
                        assert_eq!(result.unwrap(), Ok(1));
                        assert_eq!(follower, Ok(1));
                    }
                    "error" => {
                        assert_eq!(result.unwrap(), Err("failed"));
                        assert_eq!(follower, Err("failed"));
                        assert_eq!(
                            cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || Ok((
                                3,
                                later()
                            ))),
                            Ok(3)
                        );
                    }
                    "panic" => {
                        assert!(result.is_err());
                        assert_eq!(follower, Ok(2));
                    }
                    _ => {
                        assert_eq!(result.unwrap(), Ok(1));
                        assert_eq!(follower, Ok(2));
                    }
                }
            });
        }
    }

    #[test]
    fn different_keys_resolve_concurrently() {
        let cache = TestCache::new(2);
        thread::scope(|scope| {
            let (started, wait) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let cache = &cache;
            let first = scope.spawn(move || {
                cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                    started.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(4)).unwrap();
                    Ok((1, later()))
                })
            });
            wait.recv().unwrap();
            assert_eq!(
                cache.get_or_resolve(&Name::ROOT, 28, later(), "timeout", || {
                    assert_eq!(cache.state.lock().unwrap().flights.len(), 2);
                    Ok((2, later()))
                }),
                Ok(2)
            );
            release.send(()).unwrap();
            assert_eq!(first.join().unwrap(), Ok(1));
        });
    }

    #[test]
    fn deadlines_do_not_cancel_or_evict_active_leaders() {
        let cache = TestCache::new(1);
        thread::scope(|scope| {
            let (started, wait) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let cache = &cache;
            let leader = scope.spawn(move || {
                cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                    started.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(4)).unwrap();
                    Ok((1, later()))
                })
            });
            wait.recv().unwrap();
            for ty in [1, 28] {
                let end = Instant::now() + Duration::from_millis(10);
                assert_eq!(
                    cache.get_or_resolve(&Name::ROOT, ty, end, "late", || panic!()),
                    Err("late")
                );
            }
            release.send(()).unwrap();
            assert_eq!(leader.join().unwrap(), Ok(1));
            assert_eq!(
                cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || panic!()),
                Ok(1)
            );
        });
    }

    #[test]
    fn late_leader_releases_capacity_without_publishing() {
        let cache = TestCache::new(1);
        let end = Instant::now() + Duration::from_millis(5);
        assert_eq!(
            cache.get_or_resolve(&Name::ROOT, 1, end, "late", || {
                thread::sleep(Duration::from_millis(10));
                Ok((1, later()))
            }),
            Err("late")
        );
        assert_eq!(
            cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || Ok((2, later()))),
            Ok(2)
        );
    }
}
