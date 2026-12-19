# Contributing

Thanks for your interest in fleet-manager. Bug reports, ideas and pull
requests are welcome.

## Before you start

- **Security problems** go through [SECURITY.md](SECURITY.md), never a public
  issue.
- For anything bigger than a small fix, open an issue first so we can agree on
  the approach. The design in [docs/DESIGN.md](docs/DESIGN.md) is the source of
  truth: changes to the architecture, the agent ↔ server protocol or the
  database schema need to be discussed before code is written.
- Some things are left out on purpose and will not be merged: running arbitrary
  commands or scripts on workstations, remote desktop, Windows/macOS agents.

Most of the internal docs (DESIGN, OPERATIONS, code comments) are in
Vietnamese. Issues and pull requests in English or Vietnamese are both fine.

## Development setup

You need a recent stable Rust toolchain (edition 2024) on Linux. Then:

```bash
git clone https://github.com/buihuynhhung/linux-manager && cd linux-manager
cargo xtask dev-db   # sample DB that sqlx::query! checks SQL against
cargo build
```

Run `cargo xtask dev-db` again after adding a migration. Running the server and
an agent locally is described in
[docs/OPERATIONS.md](docs/OPERATIONS.md#chạy-thử-khi-phát-triển).

## Rules for code

The full list is in [CLAUDE.md](CLAUDE.md). The ones that matter most:

- The agent only ever executes four fixed actions: `refresh`, `update`,
  `reboot`, `shutdown`. No path may run a shell or an arbitrary command sent
  from the server.
- Every parameter that comes from the network is checked for type and range.
- No `unwrap()`/`expect()` outside tests: `anyhow` in binaries, `thiserror` in
  libraries.
- Every admin action is written to `audit_log`.
- Never log secrets: private keys, enrollment tokens, passwords, TOTP secrets.
- SQL goes through `sqlx::query!`/`query_as!` so it is checked at compile time.
- Code that needs root or touches the real system (apt, systemctl, reboot) goes
  behind a trait so tests can use a fake. Tests never run them for real.
- No new dependency without discussing it first (why, and how much it adds to
  build size).

## Before you open a pull request

All three must pass; CI runs the same commands:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- Keep commits small, one change each, with an English message such as
  `feat(agent): ...`, `fix(server): ...`, `docs: ...`.
- Add tests for protocol serialization, presence and timeouts, the command
  queue, dpkg status parsing, and duplicate `cmd_id` handling when you touch
  them.
- Update `docs/DESIGN.md` in the same pull request when a design decision
  changes, and add a line under `## [Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md) for anything users will notice.
- If the change is visible in the README, update both `README.md` and
  `README.vi.md`.

By contributing you agree that your work is released under the
[MIT License](LICENSE).
