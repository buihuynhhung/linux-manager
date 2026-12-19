## What and why

<!-- What does this change, and what problem does it solve? Link the issue if there is one. -->

## How it was tested

<!-- Tests added or updated, and anything checked by hand (web UI, a real agent...). -->

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` pass
- [ ] The agent still only runs its four fixed actions; new network parameters are type- and range-checked
- [ ] New admin actions are written to `audit_log`, and no secret is logged
- [ ] `docs/DESIGN.md`, `CHANGELOG.md` (`[Unreleased]`) and both READMEs updated if needed
