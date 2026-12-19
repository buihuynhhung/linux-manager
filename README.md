# fleet-manager

[![CI](https://github.com/buihuynhhung/linux-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/buihuynhhung/linux-manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/buihuynhhung/linux-manager)](https://github.com/buihuynhhung/linux-manager/releases/latest)
[![Container image](https://img.shields.io/badge/ghcr.io-linux--manager-2496ED?logo=docker&logoColor=white)](https://github.com/buihuynhhung/linux-manager/pkgs/container/linux-manager)
[![License: MIT](https://img.shields.io/github/license/buihuynhhung/linux-manager)](LICENSE)

**English** · [Tiếng Việt](README.vi.md)

**Manage your company's Ubuntu machines from one web page: see which ones are on, which ones are missing patches, then update, reboot or shut them down with one click.**

Self-hosted, written in Rust, exactly two binaries. No Landscape, Ubuntu Pro, Ansible or separate database server required. A good fit for an office with a few dozen workstations, including machines at branch offices or at home that connect back over VPN.

> The web UI is currently in Vietnamese. The screenshots below show it with sample data.

![Machine list: summary cards, filters, security patches and warnings per machine](docs/screenshots/machines.png)

## What's new

### 0.4.0: High CPU alerts that understand developer machines

![High CPU alerts: suspicious miner from /tmp, an unattended build, and a recorded compile](docs/screenshots/alerts.png)

- **Catch the process, not just the number.** When one process holds more than 70% of a machine's CPU for 10 minutes, or the whole machine stays above 90% for 15 minutes, fleet-manager opens an alert with the process name, path, user, average and peak CPU.
- **Spot coin miners and malware.** A process running from `/tmp` or a hidden folder, whose binary was deleted, named like a miner or borrowing a kernel thread name is flagged **Suspicious** after only 5 minutes, always.
- **No noise while people work.** Builds, Docker and test runs on developer machines are only **recorded** while the user is at the keyboard. An alert **needs attention** only when nobody is using the machine or the load lasts over an hour.
- **One click to allow** a known heavy program, for every machine or one tag. The machine page lists its five busiest processes.

### 0.3.0: Security patches while nobody is looking

![Patch when idle: policies per tag with idle time, CPU threshold and time window](docs/screenshots/auto-update.png)

- **Patch without interrupting anyone.** Security updates install by themselves once nobody has touched the machine (or the screen is locked) for 15 minutes and the CPU is quiet. Idle is read from systemd-logind, so it covers desktop, TTY and SSH sessions.
- **Gentle on the machine.** `apt` runs at the lowest CPU and disk priority (`nice`/`ionice`), only security updates are installed, and every run lands in the command history.
- **Your rules.** Pick all machines, a tag or a single machine, tune the idle time and CPU threshold, and optionally limit it to evenings or lunch breaks.
- **No surprise double-patching.** The page warns about machines where Ubuntu's own `unattended-upgrades` still runs on its timer.

Full details and upgrade steps are in [CHANGELOG.md](CHANGELOG.md).

## Is this what you're looking for?

fleet-manager is for you if:

- You run IT for a small or mid-sized company and look after **a fleet of Ubuntu machines** (accounting, warehouse, front desk, lab PCs…).
- You SSH into each machine to run `apt upgrade`, or you are not sure which machines have the latest security fixes.
- You want to see at a glance **which machines need attention**: missing security patches, waiting for a reboot, disk almost full, or offline for days.
- You need to let other people see machine status **without giving them root** or the ability to run commands.
- You want a tool that **installs in 10 minutes**, runs on Docker Compose, and keeps all its data in a single SQLite file.

It is not a fit if you need remote desktop, Windows/macOS management, long-term performance charts, LDAP/AD sign-in, or running arbitrary scripts on workstations (deliberately left out, see [Security](#security)).

## What you can do

### See the whole fleet on one page

- Real-time **online/offline** status (30-second heartbeat, the page updates itself over SSE, no refresh needed).
- Quick count cards: total machines, online, with security patches, needing a reboot, **needing attention**. Click a card to filter.
- Filter by name, IP, status, tag (department, floor, branch…) or pending action. Export the list to **CSV**.

### Know each machine in detail

![Machine detail: hardware, operating system, current state and control buttons](docs/screenshots/detail.png)

- Hardware (vendor, model, serial, BIOS, CPU, RAM), operating system, kernel, network cards.
- CPU, RAM, disk, uptime, and who is logged in.
- **Pending updates**, with security patches marked separately.
- All installed software (deb and snap). The **Software** page searches the other way round: which machines have `anydesk`, which still run an old Chrome, with CSV export.

### Send commands to one machine or many

- Four actions: **Refresh**, **Update** (security patches only or everything, snaps included), **Reboot**, **Shut down**.
- Delay by 0–30 minutes and show an **on-screen message** to whoever is using the machine ("Please save your work…").
- Select several machines in the list to act on them at once. Dangerous actions always ask for a second confirmation.
- Machine is off? The command **waits in a queue** and runs when the machine comes back, within a deadline. Commands that have not run yet can be cancelled.

### Automate maintenance

![Maintenance schedules: security patches on Friday evening, warehouse machines shut down at the end of the day](docs/screenshots/schedules.png)

- Weekly **maintenance schedules**: "patch every machine at 19:00 on Friday", "shut down the HCM warehouse machines at 18:30 Monday to Friday".
- **High CPU alerts**: a process holding more than 70% of a machine's CPU for 10 minutes, or the whole machine above 90% for 15 minutes, raises an alert that names the process. Processes running from `/tmp`, hidden folders or a deleted binary, or named like a coin miner, are flagged as suspicious. Developer machines stay quiet while someone is working: an alert only needs attention when nobody is at the machine or the load lasts over an hour, and well-known compilers, runtimes and Docker are only recorded. Other heavy programs can be allowed per tag.
- **Patch when idle**: pick all machines, a tag, or one machine, and security patches install by themselves once nobody has touched the machine (or the screen is locked) for 15 minutes and the CPU is quiet, at the lowest CPU and disk priority. An optional time window keeps it to evenings or lunch breaks.
- The agent **updates itself** when a new version is out, and only accepts packages with a valid ed25519 signature. The signing key is kept offline, never on the server.

### Control and audit

![Command history: who ran what, on which machine, result and log](docs/screenshots/history.png)

- **Command history** with exit code and log for every run; filter by user, action, status and date.
- **Audit log** of every admin action (append-only, no edits, no deletes), with filters and paging.
- Two roles: `admin` sends commands and manages users, `viewer` can only look.
- **Revoke a machine** when it breaks or is retired: its certificate stops working immediately.

## How it works

```
 Admin browser ──HTTPS :443──►┌──────────── fm-server ────────────┐
                              │  Web UI (password + TOTP, SSE)    │
                              │  Agent gateway (mTLS, presence)   │◄── WebSocket mTLS :8443 ── fm-agent (LAN)
                              │  SQLite fm.db                     │◄── WebSocket mTLS :8443 ── fm-agent (VPN)
                              └───────────────────────────────────┘
```

- **`fm-server`**: one binary holding the web UI, the agent gateway and an embedded SQLite database. Runs in Docker Compose; needs about 1 vCPU, 512 MB RAM and 5 GB of disk.
- **`fm-agent`**: one static binary installed from a `.deb` package, run by systemd, using under 20 MB of RAM. The agent **connects out** to the server, so workstations open no ports and can still be managed behind NAT or VPN.

## Quick start

**1. Set up the server** (a machine with Docker that both the LAN and the VPN can reach):

```bash
git clone https://github.com/buihuynhhung/linux-manager && cd linux-manager/deploy
echo 'FM_SERVER_NAMES=fm.example.local,10.8.0.1' > .env  # names/IPs that agents and browsers use
docker compose up -d --build
docker compose logs fm-server | grep temporary_password  # admin's temporary password
docker compose cp fm-server:/data/ca/web-ca.crt .        # import into your browser
```

To skip the build, run the prebuilt image instead: `echo 'FM_IMAGE=ghcr.io/buihuynhhung/linux-manager:0.4.0' >> .env && docker compose pull && docker compose up -d`. Packages, binaries and checksums for each version are on the [Releases](https://github.com/buihuynhhung/linux-manager/releases) page; changes are listed in [CHANGELOG.md](CHANGELOG.md).

Open `https://fm.example.local`, sign in as `admin` with the temporary password, set a new password and scan the TOTP code.

**2. Add machines**: open the **Install agent** page to get a token and the exact install commands for your server, then run them on the Ubuntu machine:

```bash
curl -fk -o fm-agent.deb https://fm.example.local:8443/download/fm-agent.deb
echo "<sha256 from the Install agent page>  fm-agent.deb" | sha256sum -c
sudo dpkg -i fm-agent.deb
sudo fm-agent enroll --server fm.example.local:8443 --token <token>
sudo systemctl start fm-agent
```

A few seconds later the machine shows up in the list, with its hardware, software and pending updates.

Building from source, agent self-update, users, backups and environment variables: see [docs/OPERATIONS.md](docs/OPERATIONS.md) (in Vietnamese).

## Security

A tool that can send commands to every machine is an attractive target, so fleet-manager is designed to fail as safely as possible:

- **No way to run arbitrary commands.** The agent knows exactly 4 fixed actions, and every parameter from the network is checked for type and range. Even if the server is compromised, an attacker cannot get a shell on a workstation.
- **Mutual TLS** (TLS 1.3) between agent and server, with a self-generated internal CA. Each machine's private key is generated on the machine and never leaves it; enrollment uses a one-time token that expires after 24 hours.
- **Password (argon2id) plus mandatory TOTP sign-in**, `__Host-` cookies with `HttpOnly`/`Secure`/`SameSite=Strict`, a CSP that blocks inline scripts, and brute-force protection.
- **Signed agent packages** (ed25519) for self-update; the signing key stays offline.
- The container runs as a non-root user with a read-only filesystem except for the data volume.

Open ports 443 and 8443 only to the LAN and the VPN range, never to the internet. Back up the CA directory separately, encrypted and offline (see [OPERATIONS.md](docs/OPERATIONS.md#backup)).

Found a vulnerability? Please report it privately, see [SECURITY.md](SECURITY.md).

## Tech stack

Rust (edition 2024) · axum · tokio · rustls · sqlx + SQLite (WAL) · askama + htmx (no Node, no bundler) · Docker Compose · systemd.

| Directory | Contents |
| --- | --- |
| `crates/fm-proto` | Agent ↔ server message types, range-checked at deserialization |
| `crates/fm-agent` | Agent: enrollment, connection, heartbeat, inventory, command execution |
| `crates/fm-server` | Server: CA, gateway, presence, command queue, schedules, idle patching, CPU alerts, web UI, migrations |
| `deploy` | Dockerfile, docker-compose, systemd unit, backup script |
| `docs` | [Design](docs/DESIGN.md), [operations](docs/OPERATIONS.md), development steps (in Vietnamese) |

## Development

Contributions are welcome: start with [CONTRIBUTING.md](CONTRIBUTING.md). Working conventions are in [CLAUDE.md](CLAUDE.md), the design in [docs/DESIGN.md](docs/DESIGN.md), and running it locally in [OPERATIONS.md](docs/OPERATIONS.md#chạy-thử-khi-phát-triển) (these three are in Vietnamese). Before each commit:

```bash
cargo xtask dev-db        # sample DB for sqlx::query!, run once after cloning or adding a migration
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Released under the MIT License, see [LICENSE](LICENSE).

<sub>Screenshots use sample data.</sub>
