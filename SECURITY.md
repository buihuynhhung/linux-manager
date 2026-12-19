# Security policy

fleet-manager can send commands to every machine in a fleet, so security
reports are taken seriously and handled before any other work.

## Supported versions

Only the latest release gets security fixes. Upgrade to it before reporting,
if you can.

| Version | Supported |
| --- | --- |
| 0.4.x | Yes |
| < 0.4 | No |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub: open the
[Security tab](https://github.com/buihuynhhung/linux-manager/security) of this
repository and click **Report a vulnerability**. Only the maintainer can see the
report.

Please include:

- the versions (`fm-agent --version`, and the image tag or release of
  `fm-server`),
- what an attacker can do and from where (LAN, VPN, a workstation, the web UI),
- the steps or a proof of concept to reproduce it.

You can expect an acknowledgement within 7 days. Once a fix is released, the
advisory is published with credit to you, unless you prefer to stay anonymous.

## Scope

Especially interesting:

- any way to make an agent run something other than its four fixed actions
  (`refresh`, `update`, `reboot`, `shutdown`), or to run them with
  out-of-range parameters,
- bypassing mutual TLS, enrollment tokens, or agent certificate revocation,
- installing an agent update that is not signed with the offline ed25519 key,
- bypassing password + TOTP sign-in, the `admin`/`viewer` roles, or the audit
  log,
- secrets (private keys, tokens, passwords, TOTP secrets) leaking into logs or
  web pages.

Out of scope: attacks that need root on the server or on a workstation, and
deployments that expose ports 443 or 8443 to the internet against the advice
in the [README](README.md#security).

The design behind these guarantees is in [docs/DESIGN.md](docs/DESIGN.md).
