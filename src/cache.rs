use crate::Name;
use std::collections::HashMap;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[path = "cache_policy.rs"]
mod policy;
use policy::{admit, lookup, Admission, Decision, Scope};

type Key = (Name, u16);

// One allocation serves the leader, followers and eventual cache entry.
struct Flight<V, E> {
    done: Condvar,
    outcome: OnceLock<Option<Outcome<V, E>>>,
}

struct Outcome<V, E> {
    result: Result<V, E>,
    // None is an uncached error shared only with existing followers.
    expiry: Option<Instant>,
}

impl<V, E> Flight<V, E> {
    // Called only after the flight has completed. None signals retry.
    fn completed(&self) -> Option<&Outcome<V, E>> {
        self.outcome.get().unwrap().as_ref()
    }
}

type Entry<V, E> = Arc<Flight<V, E>>;

#[path = "cache_bucket.rs"]
mod bucket;
use bucket::Bucket;

struct State<V, E> {
    ready: HashMap<Name, Bucket<Entry<V, E>>>,
    count: usize,
    flights: HashMap<Key, Entry<V, E>>,
}

impl<V, E> State<V, E> {
    fn evict(&mut self, name: &Name, ty: u16) -> Entry<V, E> {
        self.count -= 1;
        let (victim, empty) = self.ready.get_mut(name).unwrap().remove(ty);
        if empty {
            self.ready.remove(name);
        }
        victim
    }

    fn publish(
        &mut self,
        (name, ty): Key,
        scope: Scope,
        fresh: bool,
        flight: &Entry<V, E>,
        now: Instant,
    ) -> Option<Bucket<Entry<V, E>>> {
        let nx_expiry = match self.ready.get(&name) {
            Some(Bucket::Nx(entry)) => entry.completed().unwrap().expiry,
            _ => None,
        };
        let nx = nx_expiry.is_some_and(|end| now < end);
        let (clear, store) = policy::publication(scope, nx, fresh);
        let retired = if clear || (!nx && nx_expiry.is_some()) {
            self.ready.remove(&name)
        } else {
            None
        };
        if let Some(bucket) = &retired {
            self.count -= bucket.len();
        }
        if store {
            self.count += 1;
            if scope == Scope::Name {
                self.ready.insert(name, Bucket::Nx(flight.clone()));
            } else {
                use std::collections::hash_map::Entry;
                match self.ready.entry(name) {
                    Entry::Vacant(slot) => {
                        slot.insert(Bucket::Small((ty, flight.clone()), None));
                    }
                    Entry::Occupied(mut slot) => slot.get_mut().add(ty, flight.clone()),
                }
            }
        }
        retired
    }
}

pub(crate) struct Cache<V, E> {
    capacity: usize,
    nx: fn(&V) -> bool,
    failure_ttl: fn(&E) -> Duration,
    state: Mutex<State<V, E>>,
    space: Condvar,
}

impl<V: Clone, E: Clone> Cache<V, E> {
    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> Self {
        Self::with_policy(capacity, |_| false, |_| Duration::ZERO)
    }

    pub(crate) fn with_policy(
        capacity: usize,
        nx: fn(&V) -> bool,
        failure_ttl: fn(&E) -> Duration,
    ) -> Self {
        Self {
            capacity,
            nx,
            failure_ttl,
            state: Mutex::new(State {
                ready: HashMap::new(),
                count: 0,
                flights: HashMap::new(),
            }),
            space: Condvar::new(),
        }
    }

    /// Dependencies may use a completed lookup but must never wait for
    /// another flight. Two leaders can depend on each other.
    pub(crate) fn ready(&self, name: &Name, ty: u16, deadline: Instant) -> Option<Result<V, E>> {
        let state = self.state.lock().unwrap();
        let entry = state.ready.get(name)?.get(ty)?;
        let expiry = entry.completed()?.expiry;
        if lookup(Instant::now(), deadline, expiry) != Decision::Hit {
            return None;
        }
        let ready = entry.clone();
        drop(state);
        Some(ready.completed()?.result.clone())
    }

    /// Opportunistically publish a completed dependency. Never evict a
    /// live result, displace a conflicting answer or wait for capacity.
    pub(crate) fn retain_dependency(
        &self,
        name: &Name,
        ty: u16,
        value: V,
        expiry: Instant,
        deadline: Instant,
    ) {
        let scope = if (self.nx)(&value) {
            Scope::Name
        } else {
            Scope::Question
        };
        let key = (name.clone(), ty);
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if lookup(now, deadline, Some(expiry)) != Decision::Hit {
            return;
        }
        let bucket = state.ready.get(name);
        let existing = bucket.and_then(|b| b.get(ty)).map(|entry| {
            entry
                .completed()
                .unwrap()
                .expiry
                .is_some_and(|end| now < end)
        });
        let victim = match policy::dependency(
            self.capacity,
            state.count + state.flights.len(),
            state.flights.contains_key(&key),
            scope,
            bucket.map_or(0, Bucket::len),
            existing,
        ) {
            policy::Dependency::Skip => return,
            policy::Dependency::Insert => None,
            policy::Dependency::ReplaceExpired => Some(state.evict(name, ty)),
        };
        let entry = Arc::new(Flight {
            done: Condvar::new(),
            outcome: OnceLock::from(Some(Outcome {
                result: Ok(value),
                expiry: Some(expiry),
            })),
        });
        let retired = state.publish(key, scope, true, &entry, now);
        debug_assert!(retired.is_none());
        drop(state);
        drop(victim);
    }

    pub(crate) fn get_or_resolve(
        &self,
        name: &Name,
        qtype: u16,
        deadline: Instant,
        timeout: E,
        resolve: impl FnOnce() -> Result<(V, Instant), E>,
    ) -> Result<V, E> {
        let mut state = self.state.lock().unwrap();
        let (key, flight, victim) = loop {
            let cached = state.ready.get(name).and_then(|bucket| bucket.get(qtype));
            let now = Instant::now();
            let expiry = cached.and_then(|entry| entry.completed()?.expiry);
            match lookup(now, deadline, expiry) {
                Decision::Timeout => return Err(timeout),
                Decision::Hit => {
                    let entry = cached.unwrap().clone();
                    drop(state);
                    return entry.completed().unwrap().result.clone();
                }
                Decision::Miss => {}
            }

            let key = (name.clone(), qtype);
            let victim = match admit(
                state.flights.get(&key).cloned(),
                cached.is_some(),
                self.capacity,
                state.count + state.flights.len(),
                state.count != 0,
            ) {
                Admission::Join(flight) => {
                    while flight.outcome.get().is_none() {
                        let Some(left) = deadline
                            .checked_duration_since(Instant::now())
                            .filter(|d| !d.is_zero())
                        else {
                            return Err(timeout);
                        };
                        state = flight.done.wait_timeout(state, left).unwrap().0;
                    }
                    drop(state);
                    let outcome = flight.completed();
                    let expiry = outcome.map(|value| value.expiry);
                    match policy::follower(Instant::now(), deadline, expiry) {
                        Decision::Timeout => return Err(timeout),
                        Decision::Hit => return outcome.unwrap().result.clone(),
                        Decision::Miss => {}
                    }
                    drop(flight);
                    state = self.state.lock().unwrap();
                    continue;
                }

                Admission::Reclaim => Some(state.evict(name, qtype)),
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
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(timeout);
                    }
                    state = self.space.wait_timeout(state, left).unwrap().0;
                    continue;
                }
                Admission::Insert => None,
                Admission::Replace => {
                    let (owner, bucket) = state.ready.iter().next().unwrap();
                    let ty = bucket.any_type();
                    let owner = owner.clone();
                    Some(state.evict(&owner, ty))
                }
            };
            let flight = Arc::new(Flight {
                done: Condvar::new(),
                outcome: OnceLock::new(),
            });
            state.flights.insert(key.clone(), flight.clone());
            break (key, flight, victim);
        };
        drop(state);

        // Keep callbacks and user-defined Drop/Clone outside the mutex.
        let resolved = catch_unwind(AssertUnwindSafe(|| {
            drop(victim);
            match resolve() {
                Ok((value, end)) => {
                    let scope = if (self.nx)(&value) {
                        Scope::Name
                    } else {
                        Scope::Question
                    };
                    (
                        scope,
                        Outcome {
                            result: Ok(value),
                            expiry: Some(end),
                        },
                    )
                }
                Err(error) => {
                    let ttl = policy::bounded_failure_ttl((self.failure_ttl)(&error));
                    let expiry = if ttl.is_zero() {
                        None
                    } else {
                        Instant::now().checked_add(ttl)
                    };
                    (
                        Scope::Failure,
                        Outcome {
                            result: Err(error),
                            expiry,
                        },
                    )
                }
            }
        }));
        let mut state = self.state.lock().unwrap();
        state.flights.remove(&key);
        let now = Instant::now();
        let mut retired = None;
        let mut panic_payload = None;
        let outcome = match resolved {
            Ok((scope, outcome)) => {
                let fresh = outcome.expiry.is_some_and(|end| now < end);
                if policy::share_completion(now < deadline, scope, fresh) {
                    retired = state.publish(key, scope, fresh, &flight, now);
                    Some(outcome)
                } else {
                    None
                }
            }
            Err(payload) => {
                panic_payload = Some(payload);
                None
            }
        };
        flight
            .outcome
            .set(outcome)
            .unwrap_or_else(|_| unreachable!());
        drop(state);
        flight.done.notify_all();
        self.space.notify_all();
        drop(retired);

        match flight.completed() {
            Some(outcome) if now < deadline => outcome.result.clone(),
            _ => {
                if let Some(panic) = panic_payload {
                    resume_unwind(panic);
                }
                Err(timeout)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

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
        assert_eq!(cache.state.lock().unwrap().count, 2);
        assert_eq!(
            cache.get_or_resolve(&Name::ROOT, 1, Instant::now(), "late", || panic!()),
            Err("late")
        );
    }

    #[test]
    fn promotion_preserves_each_question_and_counts_each_slot() {
        let cache = TestCache::new(4);
        let name = Name::from_ascii("example.org.").unwrap();
        let lower = Name::from_ascii("EXAMPLE.ORG.").unwrap();
        let types = [28, 1, 15, 16];
        for (i, &ty) in types.iter().enumerate() {
            cache
                .get_or_resolve(&name, ty, later(), "late", || Ok((ty, later())))
                .unwrap();
            for &stored in &types[..=i] {
                assert_eq!(cache.ready(&lower, stored, later()), Some(Ok(stored)));
            }
            assert_eq!(cache.state.lock().unwrap().count, i + 1);
        }
        cache
            .get_or_resolve(&Name::ROOT, 1, later(), "late", || Ok((99, later())))
            .unwrap();
        let retained = types
            .iter()
            .filter(|&&ty| cache.ready(&name, ty, later()).is_some())
            .count();
        assert_eq!(retained, 3);
        assert_eq!(cache.state.lock().unwrap().count, 4);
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

    // Wait for the map, leader and all followers to hold the same flight. Taking
    // the mutex here also ensures each follower has entered its condvar wait.
    fn joined(cache: &TestCache, followers: usize) {
        let deadline = later();
        loop {
            let state = cache.state.lock().unwrap();
            if Arc::strong_count(&state.flights[&(Name::ROOT, 1)]) == 2 + followers {
                return;
            }
            drop(state);
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
    }

    #[test]
    fn followers_share_success_or_error_and_retry_after_panic_or_zero_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const FOLLOWERS: usize = 4;
        for mode in ["success", "error", "cached error", "panic", "zero"] {
            let cache = if mode == "cached error" {
                TestCache::with_policy(1, |_| false, |_| Duration::from_secs(60))
            } else {
                TestCache::new(1)
            };
            let calls = AtomicUsize::new(0);
            thread::scope(|scope| {
                let (started, wait) = mpsc::channel();
                let cache = &cache;
                let calls = &calls;
                let leader = scope.spawn(move || {
                    cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                        calls.fetch_add(1, Ordering::Relaxed);
                        started.send(()).unwrap();
                        joined(cache, FOLLOWERS);
                        match mode {
                            "success" => Ok((1, later())),
                            "error" | "cached error" => Err("failed"),
                            "panic" => panic!("resolver panic"),
                            "zero" => Ok((1, Instant::now())),
                            _ => unreachable!(),
                        }
                    })
                });
                wait.recv().unwrap();
                let followers: Vec<_> = (0..FOLLOWERS)
                    .map(|_| {
                        scope.spawn(move || {
                            cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                                assert_eq!(calls.fetch_add(1, Ordering::Relaxed), 1);
                                // Force every other caller to join the replacement
                                // before it publishes, ruling out ordinary cache hits.
                                joined(cache, FOLLOWERS - 1);
                                Ok((2, later()))
                            })
                        })
                    })
                    .collect();
                let result = leader.join();
                let expected = match mode {
                    "panic" => {
                        assert_eq!(
                            result.unwrap_err().downcast_ref::<&str>(),
                            Some(&"resolver panic")
                        );
                        Ok(2)
                    }
                    "error" | "cached error" => {
                        assert_eq!(result.unwrap(), Err("failed"));
                        Err("failed")
                    }
                    _ => {
                        assert_eq!(result.unwrap(), Ok(1));
                        Ok(if mode == "zero" { 2 } else { 1 })
                    }
                };
                for follower in followers {
                    assert_eq!(follower.join().unwrap(), expected);
                }
                let retry = matches!(mode, "panic" | "zero");
                assert_eq!(calls.load(Ordering::Relaxed), 1 + usize::from(retry));
                assert!(cache.state.lock().unwrap().flights.is_empty());
                let next = cache.get_or_resolve(&Name::ROOT, 1, later(), "timeout", || {
                    assert_eq!(mode, "error");
                    Ok((3, later()))
                });
                assert_eq!(next, if mode == "error" { Ok(3) } else { expected });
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

    fn configured(capacity: usize) -> TestCache {
        TestCache::with_policy(
            capacity,
            |v| *v == 0,
            |e| match *e {
                "failed" => Duration::from_secs(1),
                "short" => Duration::from_millis(10),
                _ => Duration::ZERO,
            },
        )
    }

    #[test]
    fn nx_replaces_all_types_and_failures_until_expiry() {
        let cache = configured(4);
        let name = Name::from_ascii("EXAMPLE").unwrap();
        let lower = Name::from_ascii("example.").unwrap();
        let get =
            |ty, value| cache.get_or_resolve(&name, ty, later(), "late", || Ok((value, later())));
        assert_eq!(get(1, 1), Ok(1));
        assert_eq!(get(28, 2), Ok(2));
        assert_eq!(
            cache.get_or_resolve(&name, 2, later(), "late", || Err("failed")),
            Err("failed")
        );
        assert_eq!(
            cache.get_or_resolve(&name, 15, later(), "late", || Ok((
                0,
                Instant::now() + Duration::from_millis(50)
            ))),
            Ok(0)
        );
        assert_eq!(cache.state.lock().unwrap().count, 1);
        for ty in [1, 2, 28, 16] {
            assert_eq!(
                cache.get_or_resolve(&lower, ty, later(), "late", || panic!()),
                Ok(0)
            );
        }
        thread::sleep(Duration::from_millis(55));
        assert_eq!(get(1, 3), Ok(3));
        assert_eq!(get(28, 4), Ok(4));
        assert_eq!(get(2, 5), Ok(5));
    }

    #[test]
    fn failure_policy_and_shared_capacity() {
        let cache = configured(2);
        let get = |ty, result| cache.get_or_resolve(&Name::ROOT, ty, later(), "late", || result);
        assert_eq!(get(1, Err("timeout")), Err("timeout"));
        assert_eq!(get(1, Err("short")), Err("short"));
        assert_eq!(get(1, Ok((2, later()))), Err("short"));
        thread::sleep(Duration::from_millis(15));
        assert_eq!(get(1, Ok((2, later()))), Ok(2));
        assert_eq!(get(28, Err("failed")), Err("failed"));
        assert_eq!(get(28, Ok((3, later()))), Err("failed"));
        assert_eq!(
            cache.get_or_resolve(&Name::ROOT, 2, later(), "late", || {
                let state = cache.state.lock().unwrap();
                assert_eq!((state.count, state.flights.len()), (1, 1));
                Err("failed")
            }),
            Err("failed")
        );
        assert_eq!(cache.state.lock().unwrap().count, 2);
    }

    #[test]
    fn overlapping_questions_publish_in_completion_order() {
        for result in [Ok(1), Err("failed")] {
            let cache = configured(2);
            // Deterministically complete the other flight before this one.
            let first = cache.get_or_resolve(&Name::ROOT, 1, later(), "late", || {
                assert_eq!(
                    cache.get_or_resolve(&Name::ROOT, 28, later(), "late", || Ok((0, later()))),
                    Ok(0)
                );
                result.map(|v| (v, later()))
            });
            assert_eq!(first, result);
            assert_eq!(
                cache.get_or_resolve(&Name::ROOT, 1, later(), "late", || panic!()),
                Ok(result.unwrap_or(0))
            );
            assert_eq!(
                cache.get_or_resolve(&Name::ROOT, 28, later(), "late", || Ok((2, later()))),
                Ok(if result.is_ok() { 2 } else { 0 })
            );
        }
    }

    #[test]
    fn panicking_policy_releases_slot() {
        let cache = TestCache::with_policy(
            1,
            |v| {
                assert_ne!(*v, 0);
                false
            },
            |_| Duration::ZERO,
        );
        let get = |v| cache.get_or_resolve(&Name::ROOT, 1, later(), "late", || Ok((v, later())));
        assert!(catch_unwind(|| get(0)).is_err());
        assert_eq!(get(1), Ok(1));
    }
}
