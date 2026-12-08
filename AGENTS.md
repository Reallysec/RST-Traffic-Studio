# AGENTS.md

Instructions for coding agents (Cursor, Codex, Claude Code and others) working
in this repository.

## Relay between agents

Claude Code is the integrator. Other agents hand work to it through a branch
and a draft pull request.

- Work on your own branch (`cursor/*`, `codex/*`, ...), started from the latest
  `master`.
- Push only your own branch, then open a **draft** pull request against
  `master`. Do not mark it ready for review.
- Never merge a pull request and never push to `master`.
- Put the handoff in the pull request description: why the change was made,
  what changed, how it was verified, and anything left open. Do not commit
  handoff notes as files (`docs/HANDOFF*.md` is git-ignored for that reason).

When the owner says the other agent has finished, Claude Code fetches the
branch and draft PR, reads the handoff, audits the diff, rebases onto the latest
`master`, verifies, and marks the PR ready. Merging still needs the owner's
go-ahead.

## Verify before handing off

```sh
cargo build --locked
cargo test --locked
```

CI (`.github/workflows/ci.yml`) runs the same unit tests, then the
docker-compose receiver harness in `ci/verify.sh`.

## Commits

Use `<type>: <description>` with type one of feat, fix, refactor, docs, test,
chore, perf, ci.

## Safety

LAB / DEV USE ONLY. Send synthetic traffic only to systems you own or are
explicitly authorized to test. Never commit credentials, tokens or keys
(`/pki` is git-ignored).
