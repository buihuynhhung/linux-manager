# Changelog

All notable changes to fleet-manager are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Each release on GitHub takes its
notes from the matching section below.

## [Unreleased]

## [0.4.0] - 2026-12-19

### Added

- **High CPU alerts** (`/alerts`): the server raises an alert that names the
  process when one process uses more than 70% of a machine's CPU for 10
  minutes, or the whole machine stays above 90% for 15 minutes. Alerts have
  three levels so developer machines stay quiet while people build, run Docker
  or test:
  - **Suspicious**: a process above 50% for 5 minutes that runs from a
    temporary or hidden directory, whose binary was deleted, that looks like a
    coin miner, or that borrows a kernel thread name. Always raised.
  - **Needs attention**: high CPU while nobody is using the machine (logged
    out, or no input or screen locked for 15 minutes), or for more than an hour.
  - **Recorded**: the user is working, or a well-known compiler, runtime or
    Docker daemon runs from its usual location. Listed only.
  Admins can mark alerts as seen and allow known heavy processes for all
  machines or one tag, also with an **Allow** button on an alert. Machines with
  an open or unseen alert that needs attention are in the "needs attention"
  group.
- The agent reports its five busiest processes in each heartbeat; the machine
  page lists them.

### Upgrading from 0.3.0

1. Back up the database (`docs/OPERATIONS.md`, Backup).
2. Server: set `FM_IMAGE=ghcr.io/buihuynhhung/linux-manager:0.4.0`, put the
   signed 0.4.0 package in `deploy/dist`, then
   `docker compose pull && docker compose up -d --force-recreate`. The
   migrations run on start.
3. Agents update themselves to 0.4.0 once they reconnect. Until then a machine
   only gets whole-machine alerts, without the process name.

## [0.3.0] - 2026-12-19

### Added

- **Security patches when a machine is idle** (`/auto-update`): policies for all
  machines, one tag, or one machine. A machine is patched once nobody has used
  it (no input or screen locked, read from systemd-logind) and its CPU has stayed
  below a threshold for the chosen time (15 minutes and 30% by default),
  optionally only inside a time window. Updates run under `nice`/`ionice` and
  expire after 15 minutes. The page warns about machines that still run
  Ubuntu's `unattended-upgrades` on its own timer.
- The machine page shows whether someone is using the machine.

### Upgrading from 0.2.0

1. Back up the database (`docs/OPERATIONS.md`, Backup).
2. Server: set `FM_IMAGE=ghcr.io/buihuynhhung/linux-manager:0.3.0`, put the
   signed 0.3.0 package in `deploy/dist`, then
   `docker compose pull && docker compose up -d --force-recreate`. The
   migration runs on start.
3. Agents update themselves to 0.3.0 once they reconnect. Until then a machine
   is only treated as idle when nobody is logged in.

## [0.2.0] - 2026-12-18

First published release. It includes everything built so far; 0.1.0 was only
used on test machines and was never published.

### Highlights

- **See every machine**: online/offline status in real time, hardware, OS,
  installed software and pending updates (security patches marked), disks and
  network. Search, sort, filter by status, tag or "needs attention", and export
  to CSV.
- **Act on them**: Refresh, Update (security only or everything, snaps
  included), Reboot and Shut down, on one machine or many at once, with a
  confirmation step, deadlines, cancelling queued commands and a full history.
- **Weekly maintenance schedules** for all machines, one tag, or a single
  machine.
- **Agent self-update** with ed25519-signed packages; the signing key stays
  offline and the server can never push an unsigned package.
- **Users and roles**: `admin` and read-only `viewer`, password + TOTP sign-in,
  every admin action written to the audit log.
- **Operations**: Docker image on `scratch` running as a non-root user with a
  read-only filesystem, the agent `.deb` served by the server, nightly SQLite
  backup with a systemd timer, health check, dark mode.

### Security

- Agents only ever run 4 fixed actions; every parameter from the network is
  checked for type and range. There is no path to a shell from the server.
- Agent and server talk over a WebSocket with mutual TLS (TLS 1.3, internal
  CA); machines enroll with a one-time token.

### Fixed since the 0.1.0 test builds

- The `.deb` now enables the `fm-agent` unit on install.
- Restarting the agent no longer kills an `apt`/`dpkg` run in progress
  (`KillMode=process`).
- Removed unit sandbox flags that broke kernel upgrades, DKMS and `sysctl`
  in package scripts.
- The agent detects a dead connection with pings and reconnects.
- Online/offline transitions are serialized; pages refresh when commands
  expire.

### Upgrading from 0.1.0 test builds

1. Back up the database and the CA (`docs/OPERATIONS.md`, Backup).
2. Server: rebuild or pull the new image and recreate the container
   (`docker compose up -d --build`, or set `FM_IMAGE` and
   `docker compose pull && docker compose up -d`). Database migrations run on
   start.
3. Agents: 0.1.0 cannot self-update, so install the 0.2.0 `.deb` by hand once
   on each machine, then reload the unit:
   `sudo dpkg -i fm-agent_0.2.0-1_amd64.deb && sudo systemctl daemon-reload && sudo systemctl enable fm-agent && sudo systemctl restart fm-agent`.
   Later versions install themselves once the package is signed.

### Verifying downloads

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

`fm-agent_*.deb.sig` (when attached) is the ed25519 signature that agents
check before self-updating.

[Unreleased]: https://github.com/buihuynhhung/linux-manager/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/buihuynhhung/linux-manager/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/buihuynhhung/linux-manager/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/buihuynhhung/linux-manager/releases/tag/v0.2.0
