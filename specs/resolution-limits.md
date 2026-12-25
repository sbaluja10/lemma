# Resolution limits and termination

[RES-05](recursive-resolution.md) uses separate work and query counters.
See the [evidence index](evidence.md#resolution-limits) for proof boundaries.

One resolution includes the original question, aliases, nameserver address
lookups, minimisation probes and retries. All use one set of limits.
For example, if a UDP reply is truncated, the TCP query needs another
query permit. If UDP used the last permit, stop before sending TCP.

[Frozen interfaces](limits-interfaces.md) · [Acceptance suite](../evals/limits/README.md)

## Sources and defaults

[RFC 1035 §7.1](https://www.rfc-editor.org/rfc/rfc1035#section-7.1)
requires a limit on work. It recommends a global counter, local retry
limits and smaller budgets for parallel subrequests. Lemma shares the
remaining allowance across nested lookups. No child gets a fresh budget.

[RFC 9520 §3.1](https://www.rfc-editor.org/rfc/rfc9520#section-3.1)
limits retries to two per query, server address and transport. It permits
a different transport when available and compatible with security policy.
Lemma applies the cap throughout one resolution, including fallback after
a response. The cap never requires a retry.

| Limit | Default | Valid configuration |
| --- | ---: | --- |
| Work | 256 | 0 through 65,535 |
| Outbound queries | 64 | 0 through 65,535 |
| Retries per key | 2 | 0, 1 or 2 |
| Overall timeout | 8 s | Finite nonnegative duration |
| Attempt timeout | 900 ms | Finite positive duration |

These defaults and the accounting rules are Lemma policy. Reject invalid
configuration before dispatch. Reject an unrepresentable overall deadline.
Zero retries permits one initial attempt. Zero overall time expires immediately.

## Work

A step is one iteration of the resolution state machine. It takes the
current state and one event, then returns a result or the next action.
Selecting another server, following a referral, advancing a cached probe,
starting or resuming a dependency and processing a timeout all count when
they advance the machine. Each iteration costs exactly one unit regardless
of the number of fields it updates. An internal transport fallback spends
another query permit. It spends another work unit only if the machine
starts another iteration.

- WRK-01 — Initialise the work counter once per resolution.
- WRK-02 — Debit one unit before each iteration, including iterations
  that send nothing. No resolver loop may bypass this check.
- WRK-03 — Never refund, wrap or increase the counter.
- WRK-04 — At zero, reject the next iteration with a temporary budget
  error. The last paid iteration may return a result.
- WRK-05 — Share the same counter across all dependencies. Resuming a
  parent must preserve the child's charges.

A completed cache hit before machine entry costs no work. A caller waiting
for an existing resolution keeps its own deadline and adds no allowance
to the running resolution. Existing cycle and depth checks still apply.

## Outbound queries

- QRY-01 — Require a permit for each attempted DNS message to a server.
  Bind it to this resolution, question, server address and transport.
- QRY-02 — Debit one query unit when issuing a permit. Charge even if the
  subsequent send fails. Never refund an unused permit.
- QRY-03 — Consume each permit at most once. Reject issuance at zero
  with a temporary budget error. No counter may wrap.
- QRY-04 — Require fresh permits for retransmission, [TCP fallback](dns-transport.md)
  and [retry without EDNS](edns.md). Partial TCP writes of one frame,
  TCP packet retransmissions by the OS and received packets cost no extra permits.
- QRY-05 — Across all paths, attempted DNS sends must never exceed permits
  issued, and permits issued must never exceed the initial query budget.

Zero query units still allow local work. Exhaustion is a temporary failure
when a send is required. Neither budget error establishes NXDOMAIN or NODATA.

## Retries

- RET-01 — Count permits by DNS question (case-insensitive name, type and
  class), destination IP address and transport (UDP or TCP). Ignore changes
  to message ID, source port, name case and EDNS options.
- RET-02 — Allow at most one initial permit plus the configured retries
  per key. Skip an exhausted key. Another eligible server or transport
  may still be tried under the normal selection rules.
- RET-03 — A transport change selects a different key and retains all
  previous counts and both global budgets.
- RET-04 — Retain counts across dependencies and parent resumption until
  resolution ends. Never evict a count to allow a repeat attempt.

Check the deadline, query allowance and retry allowance together before
issuing a permit. On success debit the query counter and increment the
key count as one operation. On denial change neither. An iteration already
started still costs one work unit.

## Time

- TIM-01 — Compute one absolute deadline from monotonic time at lookup
  entry plus the overall timeout. Include cache waits.
- TIM-02 — Pass the same deadline to each dependency. Never extend it
  after a timeout, retry or parent resumption.
- TIM-03 — Limit each exchange to the lesser of the remaining overall
  time and the attempt timeout. Share that exchange deadline across UDP,
  TCP and EDNS fallback. Clamp before adding to avoid overflow.
- TIM-04 — At or after the applicable deadline, authorise no new step,
  send or blocking wait. Recheck before using a permit and before each
  blocking operation. Overall expiry ends resolution with a timeout.
  Attempt expiry alone may leave time for another exchange.

This bounds authorisation at the clock check. Scheduling and OS delays
can postpone actual execution or return to the caller.

## Driver progress

In [the driver](../src/resolver.rs), a fresh question entry costs one step.
Each poll of the current delegation costs one step, including cached probe
advances and skipped duplicates. Restoring a suspended parent costs one
step. A restored address lookup proceeds directly to the next charged poll.
For example, an uncached alias with one successful query per name costs
five steps (enter, poll, enter target, poll, resume) and two query permits.

[WorkBudget::run](../src/limits/work.rs) owns the only loop that schedules
these transitions. Each pass checks expiry and obtains one single-use
permit before calling `Search::advance`. The callback can change the DNS
state and network limits. It has no reference to the work counter.

### Verus evidence for WRK-02 and END-01

The [proof entry point](../verification/verus/work.rs) imports the production
counter and loop. The verification build gives the Driver trait a ghost
history. Each call to advance adds one to that history, whatever DNS
outcome it returns. A shared reference to the expiry check cannot advance
the history. At each loop head and on return, remaining work plus the
history count equals their initial sum. Each repeat strictly decreases
the unsigned balance. This proves one debit per advance and at most W
advances even when the callback always asks to continue.

The [verification script](../scripts/verify_verus.py) also checks that
Verus rejects a missing debit, a double debit and a loop that continues
at expiry. The last mutation violates the termination measure.

The proof is direct for the generic scheduler under the callback contract.
It does not verify the concrete DNS callback, its mapping of one phase
to one advance, or the caller before and after the loop. Expiry checks,
transitions, lock acquisition, network operations and cleanup must return.
An uncooperative custom transport can still block. The Kani-only evidence
index keeps the resolver-wide entries partial.

## Termination and verification plan

- END-01 — A resolution with initial work W starts at most W iterations.
  It returns an answer or an error provided each step, external operation
  and final cleanup terminates.

Prove these invariants at entry and after every transition for arbitrary
valid configurations. Use mathematical integers for the proof counts.

```text
remaining work + iterations started = initial work
remaining queries + permits issued = initial queries
sum of per-key counts = permits issued
each key count <= 1 + configured retries <= 3
attempted DNS sends <= permits issued
overall deadline = original deadline
```

Remaining work strictly decreases on every iteration. At zero the machine
cannot start another. For loops inside one step, show a separate finite
bound or a decreasing measure. For receive loops that ignore unrelated
packets, require a progressing clock and repeated deadline checks.
Check that cache waits, lock acquisition and custom transports return or
document the assumptions they require. An opaque custom transport that
can send extra queries internally cannot inherit the wire-query guarantee.

Use Kani to check initialisation, a symbolic transition from any valid
state, refusal boundaries and arithmetic safety. Verify the production
driver and transport enforce the checks on every path. A proof of an
isolated counter cannot establish END-01 or QRY-05.

| Boundary case | Expected observation |
| --- | --- |
| One work unit, cached probe, another step required | One iteration, then budget error without a send |
| Last query permit spent on truncated UDP reply | No TCP send |
| UDP with EDNS, retry without EDNS, then TCP | Three permits, two UDP attempts and one TCP attempt |
| Fourth UDP attempt for the same key with two retries allowed | Denied even after a nested lookup or a change of DNS ID |
| Child spends the last permit | Parent cannot send on resumption |
| Clock reaches deadline after permit issue | No send, no refund |
| Repeated timeouts or cached referrals | Each new iteration reduces remaining work |

In isolated copies, remove a debit, reset a parent counter, bypass a
fallback permit, allow a fourth attempt and extend a deadline. Require
each change to fail its corresponding check.

## Shared query accounting

[RES-05](recursive-resolution.md) and QRY-05 use two independent balances.
The scheduler charges a step even on replay. The network ledger charges
one permit per DNS message, so a single exchange can spend several permits.

For an initial query allowance Q, let R be the remaining allowance and P
the number of permits issued. At entry R = Q and P = 0. Each successful
reservation decreases R by one and increases P by one. A denial changes
neither. Dropping a permit or failing a send cannot refund it. Thus
R + P = Q, with the sum taken as mathematical integers. A send needs a
single-use permit. At R = 0 the transport can still be called but cannot
obtain another permit. The last paid permit remains usable until its deadline.

### Call sites and assumptions

- [Resolver::resolve](../src/resolver.rs) creates one set of limits inside
  the cache-miss closure. A top-level hit or follower supplies no credit.
  The driver keeps the work counter. Only the network half enters
  [Work](../src/resolver/work.rs).
- Every Enter, Poll and Resume goes through `WorkBudget::run`.
  `Resolver::enter` has a shared path reference and a copied deadline.
  Local answers, dependency cache hits and rejected entries need no sends.
- In `Resolver::poll`, a known minimisation hint advances without a query.
  The inline and overflow attempt slots both feed `Dispatch::run`. Only a
  fresh slot passes the ledger to `Resolver::request`. A duplicate skips
  or replays a probe under the same authority. No transport is called.
- `request` borrows that ledger in `NetworkLimits::begin`. Both built-in
  [transports](../src/transport.rs) issue a UDP permit before binding and
  a new TCP permit on matched truncation. A plain retry after EDNS
  rejection calls the same attempt routine on the original ledger.
  The debit occurs in [QueryLedger::reserve](../src/limits/query.rs).
  The callback may fail or send nothing. Custom transports must obey
  the one-message-per-permit contract.
- Referrals and retries stay in the same walk. CNAME and DNAME redirects
  use `Waiting::Alias`. NS A and AAAA dependencies use `Waiting::Address`.
  Both go through `Work::suspend` and `Work::resume`. Only the
  [path](../src/machine.rs) changes. No suspended frame stores either budget.
  Success and error restore the parent before deciding whether to
  propagate the result or poll again. This separation applies at every
  admitted depth and does not depend on the contents of older frames.

### Machine-checked boundary

[Shared-work harnesses](../proofs/shared_work.rs) use a frozen clock,
a one-message UDP callback, fixed fresh keys and zero retries.
`shared_work_base` (unwind 3) checks all 16-bit initial query balances.
`dispatch_preserves_shared_balance` (unwind 5) ranges over every initial
and remaining pair with R ≤ Q, represents prior charges by Q − R and
starts with an empty retry table. It checks a success or failure, then a
repeat of the same slot. `nested_spend_survives_resume` (unwind 5) checks
one legal alias and NS stack, a successful or failed child and another
request by the restored caller at every starting balance.

[Work steps](../proofs/limits_work.rs) and
[permit windows](../proofs/limits_query.rs) are checked separately by
`budget_is_monotone` and `dispatch_budget_and_window`. The argument
connecting call sites is a source audit. Kani does not explore arbitrary
stacks, existing retry tables, hash maps, sockets or the complete driver.
The [runtime regression](../tests/recursive.rs) supplies the actual
alias and address traversal, including fallback after a failed child.
