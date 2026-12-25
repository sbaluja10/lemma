# Resolution limits interface v1

Frozen implementation contract for the [19 requirements](resolution-limits.md).
The signatures below describe the component boundaries. Keep the [acceptance cases](../evals/limits/README.md) independent
of builder changes.

## Verus integration amendment

The v1 signatures below record the original builder contract. To make
WRK-02 and END-01 checkable, the owner now splits ResolutionLimits into
WorkBudget and NetworkLimits. The former owns `run` and issues a consumed
StepPermit from `step`. The latter exposes `begin` and `end` to the DNS
callback. The driver checks expiry before charging. This internal change
preserves the public transport API and acceptance traces.

## Ownership and configuration

One top-level lookup creates its deadline before any cache wait. The owner of
a cache miss creates one `ResolutionLimits` with that same deadline. Store it in
`Work` in place of the old remaining exchange count and deadline. Only borrow
it through dependencies. A coalesced waiter cannot create work for the owner.

Replace `Config::max_exchanges` with `max_work: u16`, `max_queries: u16` and
`max_retries: u8` (256, 64, 2). Preserve `timeout` and `attempt_timeout`
as Duration (8 s, 900 ms). Migrate examples, fixtures and benchmarks explicitly.
A former logical exchange can now consume multiple query units.

## Module boundaries

Signatures below omit bodies. Use crate-private visibility except for the
transport surface. Use the existing Name equality and hash semantics. Keep
clock values opaque to the counters.

```rust
// limits/work.rs
WorkBudget::new(units: u16) -> WorkBudget
WorkBudget::step(&mut self) -> Result<(), Denied>

// limits/time.rs
trait Clock {
    type Tick: Copy + Ord;
    fn now(&self) -> Self::Tick;
    fn checked_add(at: Self::Tick, by: Duration) -> Option<Self::Tick>;
    fn remaining(end: Self::Tick, now: Self::Tick) -> Duration; // saturating
}
Deadline<T>::new<C: Clock<Tick=T>>(clock: &C, timeout: Duration,
    attempt: Duration) -> Result<Deadline<T>, Denied>
Deadline<T>::end(&self) -> T
Deadline<T>::check(&self, now: T) -> Result<(), Denied>
Deadline<T>::begin<C: Clock<Tick=T>>(&self, clock: &C) -> Result<T, Denied>

// limits/retry.rs
struct RetryKey<'a> { name: &'a Name, qtype: u16, ip: IpAddr, protocol: Protocol }
RetryTable::new(max_retries: u8) -> Result<RetryTable, Denied>
RetryTable::record(&mut self, key: RetryKey<'_>) -> Result<(), Denied>

// limits/query.rs
QueryLedger::new(queries: u16, retries: RetryTable) -> QueryLedger
QueryLedger::reserve(&mut self, key: RetryKey<'_>) -> Result<(), Denied>

// limits/mod.rs — integration owner
enum Denied { Invalid, Timeout, Work, Queries, Retries }
ResolutionLimits<T>::new(work: u16, queries: u16, retries: u8,
    deadline: Deadline<T>) -> Result<ResolutionLimits<T>, Denied>
ResolutionLimits<T>::step(&mut self, now: T) -> Result<(), Denied>
ResolutionLimits<T>::end(&self) -> T
ResolutionLimits<T>::begin<'a, C: Clock<Tick=T>>(&'a mut self, clock: &'a C,
    server: SocketAddr, name: &'a Name, qtype: u16) -> Result<Attempt<'a, C>, Denied>
```

The time owner supplies SystemClock (Instant) and a deterministic test clock.
Clamp the attempt duration to the time left before addition. Sample once per
decision. Reject a zero attempt duration or invalid deadline at construction.

The retry owner stores owned keys only on first successful use. Class IN is
implicit. No eviction. At most max_queries distinct keys are reachable because
only reserve calls record. Compare before incrementing. The query owner checks
the remaining allowance, records the key, then performs the infallible debit
under one exclusive borrow. Denial changes neither counter.

## Transport surface

```rust
enum Protocol { Udp, Tcp }
enum ExchangeError { Io(io::Error), Denied(Denied) }
trait Exchange: Send + Sync {
    fn endpoint(&self, server: SocketAddr) -> SocketAddr { server }
    fn exchange(&self, attempt: &mut Attempt<'_, SystemClock>)
        -> Result<Vec<u8>, ExchangeError>;
}
Attempt<'a, C>::server(&self) -> SocketAddr
Attempt<'a, C>::question(&self) -> (&Name, u16)
Attempt<'a, C>::end(&self) -> C::Tick
Attempt<'a, C>::remaining(&self) -> Result<Duration, Denied>
Attempt<'a, C>::issue(&mut self, protocol: Protocol) -> Result<Permit<'_, C>, Denied>
Permit<'a, C>::send<R>(self, once: impl FnOnce(SocketAddr, &Name, u16,
    Protocol, Duration) -> io::Result<R>) -> Result<R, ExchangeError>
```

The integration owner exposes these types through transport, including Clock,
SystemClock and Denied. Only the resolver constructs Attempt. The optional endpoint hook maps a logical server to its physical address before accounting. A shared IP uses the same retry key across ports. Bind its endpoint,
question, clock and absolute attempt deadline at begin. The query owner implements
issue and send. Check expiry before reserve. Only successful reservation creates
a permit. It borrows the attempt exclusively and has private fields, no public
constructor, Clone or Copy. Consume it by value and recheck time immediately
before invoking the callback. Drop, expiry and I/O failure never refund a charge.

The callback initiates exactly one DNS message. Check remaining time again
before every blocking operation, including partial TCP writes and reads.
Retain the absolute end and clock for those checks. UDP retransmission, TCP
fallback and EDNS downgrade each require a new permit on the same attempt.
Custom transports must obey these rules. Rust cannot prevent arbitrary socket
calls inside a callback. Count wire messages independently in integration tests.

## Driver and failure rules

Charge once on entry to each machine iteration. Child and resume markers do
not charge again within an iteration. Every resolver back edge must cross
the next step check or have a separate documented decreasing measure.
Transport fallback stays inside the current iteration. See the [driver proof boundary](resolution-limits.md#driver-progress) for END-01.

Check time before work, and time before queries before retries. Map Invalid
to InvalidConfig and Work or Queries to Budget. Retries skips the exhausted
key. An expired attempt may advance to another server while overall time
remains. Overall expiry returns Timeout. No denial is a negative DNS answer.
A zero query allowance is checked only on issue.

## Integration order

1. Freeze these signatures and the independent cases. The integration owner
   supplies shared declarations and adapter wiring before parallel changes.
2. Four builders own work, time, retry and query respectively, with Kani
   harnesses for each. Keep composition, driver and transport wiring under
   one integration owner. Do not change acceptance cases to fit a builder.
3. Run the candidate suite, production path checks and proof review described
   in the [evaluation guide](../evals/limits/README.md) before grading evidence.
