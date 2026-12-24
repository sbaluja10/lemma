Keep replies brief and direct unless asked for detail. Skip action narration.

## Pull requests

- Use a separate branch for each agent and one logical change per PR against main.
- Open a PR with the feature, behaviour change, tests and relevant proof coverage.
- Have a separate Codex agent review the latest diff for correctness, RFC compliance, concurrency risks and missing tests or Kani proofs. Resolve findings and repeat review after changes.
- After a clean independent review, record its findings on the PR. A maintainer or authorised agent with write access confirms it with a separate PR comment containing only `/reviewed <full-head-sha>`. Never sign off based on self-review.
- Merge only when Independent review and Kani proofs pass and discussions are resolved. GitHub manages feature labels and the ci: passed label automatically.

## Review guidelines

For every DNS behaviour change, trace the numbered requirement in `specs/` to the implementation, regression tests and verification evidence. Flag missing links.

- **RFC compliance** — Cite the applicable RFC and section. Distinguish protocol requirements from local resolver policy.
- **Wire parsing** — Reject malformed packets, compression loops and invalid lengths or offsets before reading beyond a field or packet.
- **Cache integrity** — Check TTL expiry, negative caching and bailiwick restrictions. Prevent unrelated records from entering the cache.
- **Response validation** — Match both endpoint addresses and ports, transaction ID and question to the outstanding query (RFC 5452 §9.1). Validate response flags and record semantics before using the answer.
- **Recursion** — Bound delegation depth, alias chains, retries and total work across the entire lookup, including dependent queries.
- **Privacy** — Preserve QNAME minimisation and prevent upstream disclosure of names that require local handling.
- **Concurrency** — Check for cache races, deadlocks and duplicate upstream queries when concurrent lookups should share work.
- **Transport** — Check truncated UDP responses, TCP fallback and EDNS negotiation. Never use a truncated answer as complete.
- **Formal verification** — Require Kani proofs for new protocol invariants. Update `specs/evidence.md` and identify any bounds or gaps in coverage.
- **Testing** — Add regression tests for changed behaviour, including adversarial inputs and boundary cases.
