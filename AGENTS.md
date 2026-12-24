Keep replies brief and direct unless asked for detail. Skip action narration.

## Pull requests

- Use a separate branch for each agent and one logical change per PR against main.
- Open a PR with the feature, behaviour change, tests and relevant proof coverage.
- Have a separate Codex agent review the latest diff for correctness, RFC compliance, concurrency risks and missing tests or Kani proofs. Resolve findings and repeat review after changes.
- After a clean independent review, record its findings on the PR. A maintainer or authorised agent with write access confirms it with a separate PR comment containing only `/reviewed <full-head-sha>`. Never sign off based on self-review.
- Merge only when Independent review and Kani proofs pass and discussions are resolved. GitHub manages feature labels and the ci: passed label automatically.
