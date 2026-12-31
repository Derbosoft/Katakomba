<p align="center"><img src="assets/katakomba-banniere.png" alt="Katakomba — Svb terra liberi" width="720"></p>

# Katakomba — v5.1.0

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Ubuntu%20%7C%20Debian-orange?logo=linux)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)
![Version](https://img.shields.io/badge/Version-5.1.0-blue)
[![Tests](https://github.com/Derbosoft/Katakomba/actions/workflows/tests.yml/badge.svg)](https://github.com/Derbosoft/Katakomba/actions/workflows/tests.yml)
[![Download](https://img.shields.io/github/v/release/Derbosoft/Katakomba?label=Download%20.deb&logo=debian)](https://github.com/Derbosoft/Katakomba/releases/latest)
![Systemd](https://img.shields.io/badge/Systemd-service-lightgrey?logo=linux)

> [Documentation en français](README.fr.md)

Route **all your network traffic through WireGuard or OpenVPN tunneled inside Tor** on Ubuntu/Debian. A systemd daemon runs in the background and automatically manages Tor, WireGuard and OpenVPN, a kill switch, IPv6 blocking, LAN sharing, and connectivity monitoring — with a full GUI and CLI. It also runs on a **server without a screen**, configured from the command line: SSH and the server's services stay reachable once the tunnel is up.

*Katakomba was formerly called "Tor-VPN Manager": an existing installation is migrated automatically (see [Migrating from Tor-VPN Manager](#migrating-from-tor-vpn-manager)).*

---

## Table of Contents

1. [Architecture](#architecture)
2. [Requirements](#requirements)
3. [Installation](#installation)
4. [Server Without a Screen](#server-without-a-screen)
5. [Gateway (Virtual Machine)](#gateway-virtual-machine)
6. [WireGuard Through Tor](#wireguard-through-tor)
7. [Project Structure](#project-structure)
8. [Graphical Interface](#graphical-interface)
9. [CLI `katakomba`](#cli-katakomba)
10. [Daemon Internals](#daemon-internals)
11. [iptables Chains](#iptables-chains)
12. [Failover & Watchdog](#failover--watchdog)
13. [LAN Sharing](#lan-sharing)
14. [Split DNS — Local Domains](#split-dns--local-domains)
15. [Tor Configuration (torrc)](#tor-configuration-torrc)
16. [Automatic Network Repair](#automatic-network-repair)
17. [config.json Format](#configjson-format)
18. [Tests](#tests)
19. [Translations](#translations)
20. [Security](#security)
21. [Getting Started](#getting-started)
22. [Uninstallation](#uninstallation)

---

## Architecture

```
User
    │
    ├── katakomba gui          ──►  GUI (main.py → gui/app.py)
    │                              • Reads/writes config.json and torrc
    │                              • Drives the service through polkit
    │                              • Watches in the background, notifies drops
    │                              • Never touches network processes
    │
    ├── katakomba <command>    ──►  CLI wrapper (/usr/local/bin/katakomba)
    │                              • Calls systemctl
    │
    └── systemd              ──►  katakomba.service
                                   │
                                   └── daemon/  (root)
                                         │
                                         ├── Tor  (subprocess, port 9050/9051)
                                         │         └── optional torrc
                                         │
                                         ├── OpenVPN ──► SOCKS5 127.0.0.1:9050 ──► Tor ──► Internet
                                         │              (katakomba-vpn user, no privileges; tun-katakomba)
                                         │
                                         ├── WireGuard (kernel, tun-katakomba) ──► pont_wg.py ──► SOCKS5 9050 ──► Tor
                                         │              (bridge as katakomba-vpn, no privileges)
                                         │
                                         ├── iptables  (kill switch, IPv6 block, LAN sharing)
                                         │
                                         └── Watchdog  (connectivity)


Full network flow:
  App → tun-katakomba → OpenVPN → SOCKS5:9050 → Tor → Tor relays → VPN server → Internet
  App → tun-katakomba → WireGuard → bridge (TCP) → SOCKS5:9050 → Tor → … → VPN server → Internet
```

The GUI and the daemon are **fully decoupled**: the GUI only writes config files and calls systemd. It never monitors processes and cannot interfere with an active connection.

---

## Requirements

| Component | Min version | Role |
|-----------|-------------|------|
| Ubuntu / Debian | 24.04 / 13 | Base system |
| Python | 3.8+ | Daemon + GUI |
| GTK 4 + libadwaita | 1.5+ | Graphical interface (`python3-gi`, `python3-gi-cairo`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `librsvg2-common`). Not needed without the interface (server) |
| tor | — | SOCKS5 proxy and Tor network |
| openvpn | 2.4+ | Encrypted tunnel to VPN provider (OpenVPN transport) |
| wireguard-tools + `wireguard` kernel module | — | WireGuard transport (module in every Linux kernel ≥ 5.6) |
| python3-cryptography | — | VMess wrapping of the WireGuard bridge and managed WireGuard keys (IVPN, Mullvad) |
| iptables, iproute2 | — | Kill switch, routes, LAN sharing (installed as dependencies since v4.13.0: missing from minimal cloud images) |
| dnsmasq | — | **Optional** — LAN sharing DHCP server; required when sharing serves DHCP *(v4.13.0)* |
| curl | — | Throughput measurement and connectivity tests |
| systemd + systemd-resolved | — | Service management and DNS (resolved not required in [gateway mode](#gateway-virtual-machine)) |

---

## Installation

### `.deb` package (recommended)

Download two files from the **[latest release](https://github.com/Derbosoft/Katakomba/releases/latest)**: `katakomba_<version>_all.deb`, and the compiled WireGuard bridge for your processor, `katakomba-pont_<version>_amd64.deb` (PC) or `katakomba-pont_<version>_arm64.deb` (64-bit ARM; `dpkg --print-architecture` shows yours). Then:

```bash
sudo apt install ./katakomba_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # or _arm64.deb
```

The compiled bridge is recommended, not required: without it, Katakomba uses its Python bridge (see *Compiled bridge*). `apt` does not download it by itself, as there is no repository: if you install only the first file, it just lists `katakomba-pont` among the recommended packages.

`apt` installs the dependencies and configures everything. Then open "Katakomba" from the applications menu: the wizard takes over (see *Getting Started*). The machine's administrators (`sudo` group) get access to the interface. For another account: `sudo katakomba autoriser <user>`. To let an account (a monitoring tool, a dashboard) only *read* the status, without any right on the configuration: `sudo katakomba autoriser <user> --statut` (v3.12.0).

> **Right after installing**, log out and back in: your session was opened before your account got access. The interface tells you when needed. On distributions that ship `sg` (Debian notably), `katakomba gui` handles it without logging out.

For a server or a machine without a screen, use `katakomba-headless_<version>_all.deb` instead: see [Server Without a Screen](#server-without-a-screen).

**Build the packages** from source, no root needed:
```bash
bash packaging/build-deb.sh          # → dist/katakomba_<version>_all.deb
                                     #   dist/katakomba-headless_<version>_all.deb
                                     #   dist/katakomba-image_<version>_all.deb
bash packaging/build-pont.sh         # → dist/katakomba-pont_<version>_amd64.deb
                                     #   dist/katakomba-pont_<version>_arm64.deb
                                     #   (on an amd64 PC, with podman)
```
Both come from the same code. `katakomba-headless` leaves out the interface (GTK, launcher, AppStream metadata, icon, polkit); from `gui/` it keeps only `modele.py`, which the console commands use. The two packages replace each other (`Conflicts`/`Replaces`): installing one removes the other and keeps your settings. The third, `katakomba-image` *(v4.16.0)*, is independent of both: it builds VM images and neither requires nor removes Katakomba (see [Ready-made VM image](#gateway-virtual-machine)). The fourth, `katakomba-pont` *(v5.0; arm64 since v5.1)*, is the compiled WireGuard bridge (see *Compiled bridge*): it is built in a pinned container (`ubuntu:24.04` by digest, Ubuntu packages from a fixed date, Rust and crates by checksum), compiled without network access, so no Rust is needed on the machine, only `podman`.
The `Maintainer` field is a fixed pseudonym, never taken from the author of the current commit (`DEB_MAINTAINER` replaces it if needed). It is visible to anyone inspecting the package.

The package reuses `install.sh` in "package mode" (`KATAKOMBA_PAQUET=1`, called by `postinst`). There is therefore a single installation procedure, and both paths configure the system identically.

### Verify a download

*(v3.11.0)* Release packages are built by GitHub Actions from the tagged commit ([`publication.yml`](.github/workflows/publication.yml)), never on a personal computer. Three independent checks:

```bash
sha256sum -c SHA256SUMS --ignore-missing                                   # 1. the file is intact
gh attestation verify katakomba_<version>_all.deb -R Derbosoft/Katakomba   # 2. built by this repository, from which commit
```

`gh attestation` needs GitHub CLI 2.49 or later (Ubuntu's `gh` package can be older); the attestations are also listed on the repository's [Attestations page](https://github.com/Derbosoft/Katakomba/attestations), with the workflow and commit each package comes from.

3. **Rebuild it yourself.** The build is reproducible: dates set to the commit's, owners and permissions normalised, installed size computed from the content. From the tagged commit, `bash packaging/build-deb.sh` gives the same bytes as the release:

```bash
git clone https://github.com/Derbosoft/Katakomba && cd Katakomba && git checkout v<version>
bash packaging/build-deb.sh && sha256sum dist/*.deb      # compare with SHA256SUMS
bash packaging/build-pont.sh && sha256sum dist/*.deb     # from v5.0: katakomba-pont too (podman)
```

The GitHub actions used by the workflows are pinned by commit hash (a tag such as `v4` can be moved to other code; a hash cannot), and Dependabot proposes updates.

### From source

```bash
sudo bash install.sh                    # with the graphical interface
sudo bash install.sh --sans-interface   # server: no GTK, no launcher, no polkit
```

The installer runs **7 steps**:

**1. Dependencies**
```bash
apt install tor openvpn python3 curl python3-gi python3-gi-cairo gir1.2-gtk-4.0 gir1.2-adw-1 librsvg2-common
```
`dnsmasq` is only used by LAN sharing (disabled by default): since v3.6.1 it is installed only if already present or if sharing is configured, rather than installed and immediately disabled. To add it later: `sudo apt install dnsmasq`.

> **`KATAKOMBA_SKIP_APT=1` — replay the installer with no network (v3.6.3).** Useful when only the systemd unit or the CLI changed on an already-installed machine, all the more so when the only available network path is the tunnel this daemon is in the middle of bringing up.
>
> ```bash
> sudo KATAKOMBA_SKIP_APT=1 bash install.sh
> ```
>
> The guard is not a plain override: it **verifies every dependency is present** (`tor`, `openvpn`, `python3`, `curl`, GTK 4 and libadwaita 1.5+) and **refuses to continue** otherwise. Skipping `apt` on an incomplete machine would produce a half-working install, harder to diagnose than an outright failure.

**2. Configuration directory**
- Creates `/etc/katakomba/` as `root:katakomba 2770` (katakomba group: root-less GUI)
- Creates the `katakomba-vpn` system user, with no shell and no home: OpenVPN runs as this user, with no privileges (v3.9.0)
- Creates `/var/lib/katakomba/` (`root`, 0755) and moves a previous version's Tor data there (guards kept)
- Installs a **default torrc** (long, stable circuits) if none exists yet — a customized torrc is never overwritten
- Auto-migrates any pre-v3.2 config from `/root/.config/tor-vpn-manager/` or `/opt/tor-vpn-manager/`
- Never writes as root through a symlink planted in this directory (which the group can modify)

**3. Program code (v3.7.0)**
- Copies the program to `/opt/katakomba`, owned by `root:root`; only `providers/` stays writable by the `katakomba` group
- Carries over the `.ovpn` files from the old `providers/` without overwriting anything, and turns absolute `.ovpn` paths in `config.json` into relative ones

> **Why.** Up to v3.6.4 the service ran the code **from the user's clone**. Any program running under that account could rewrite `daemon/*.py` and get root at the next restart, with no password. **After changing the source code, rerun `sudo bash install.sh`**: the service runs the copy in `/opt`, not the clone.

**4. System services**
- Enables and starts `systemd-resolved`
- **Disables and stops** the system `tor` service — the daemon manages Tor directly as a subprocess for precise control over startup, logs, and restarts

**5. Systemd service**
Creates `/etc/systemd/system/katakomba.service`:
- `ExecStartPre`: cleanup script (removes orphan rules from the previous session, except the kill switch, which the daemon replaces in one piece)
- `ExecStart`: `python3 -m daemon` from `/opt/katakomba`
- `ExecStopPost`: same script; it lifts the kill switch only when the service stops, not when it restarts or exits on failure *(v4.7.0)*
- `Restart=on-failure`, relaunched 20 s after a failure, unlimited attempts (`StartLimitIntervalSec=0`)
- `Type=notify` + `WatchdogSec=90`: the daemon reports liveness every ~3s; if it freezes (deadlock), systemd kills and relaunches it
- `KillMode=control-group`: systemd kills the entire cgroup (Tor, OpenVPN, dnsmasq included)
- `TimeoutStopSec=30`
- `RestartPreventExitStatus=78`: with no provider configured, the daemon exits with 78 and is not relaunched every 20 s
- `RuntimeDirectory=katakomba katakomba-vpn`: `/run/katakomba` (0700) holds the validated torrc and the dnsmasq pid; `/run/katakomba-vpn` (0750, group `katakomba-vpn`) holds the validated `.ovpn` and `auth.tmp`, readable by OpenVPN only. Both are removed by systemd on stop, even after a crash
- Hardening (v3.11.0, `systemd-analyze security` exposure **8.7 → 3.6**):
  - root rights limited to networking and switching users (`CapabilityBoundingSet`: `NET_ADMIN`, `NET_RAW`, `NET_BIND_SERVICE`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `DAC_READ_SEARCH`, `FOWNER`, `KILL`): no module loading, mounting, `ptrace`, raw disk access;
  - read-only file system (`ProtectSystem=strict`) except `/etc/katakomba`, `/var/lib/katakomba`, `/run`, the DNS drop-in and dnsmasq leases;
  - one device only, `/dev/net/tun` (`DevicePolicy=closed`);
  - `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `RestrictNamespaces`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectControlGroups`, `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`, plus `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`;
  - deliberately left out: `ProtectKernelTunables` (the daemon writes to `/proc/sys/net`), `ProtectProc=invisible` (it must see Tor, which runs as `debian-tor`, to stop it), `PrivateDevices` (`/dev/net/tun`), and `User=root` (root is the default; with a restricted `CapabilityBoundingSet`, systemd 259 leaves `CAP_SETUID` out of the effective rights, and Tor could no longer switch to `debian-tor`: the v3.11.0 regression fixed in v3.11.1).

  The kill switch, unprivileged OpenVPN and incoming connections were checked with exactly these rights and this system-call filter, in an isolated network namespace (54 checks); removing `CAP_NET_ADMIN` makes them fail, which shows the restriction really applied.

**6. Sleep/wake hook**
Installs `/lib/systemd/system-sleep/katakomba-sleep`: automatically restarts the daemon 3 seconds after each wake from sleep or hibernation — **if it was running** (`try-restart` since v3.7.0; `restart` also started a deliberately stopped service). Without this hook, Tor circuits are stale after wake but port 9050 is still open, causing OpenVPN to reconnect without going through Tor.

**7. CLI and GUI launcher**
- Installs `/usr/local/bin/katakomba` (copy of `katakomba-cli.sh`)
- Installs the icon and creates `/usr/share/applications/org.katakomba.Katakomba.desktop` (application menu, no autostart). It carries the application ID: without it, GNOME would not show the app's notifications. The old `katakomba.desktop` is removed
- Installs the polkit rule `/usr/share/polkit-1/rules.d/50-katakomba.rules` (connect and disconnect without a password for the `katakomba` group) and the prompts in `/usr/share/polkit-1/actions/org.katakomba.policy`

### Migrating from Tor-VPN Manager

Katakomba was called "Tor-VPN Manager" up to v3.7.0. `install.sh` (and the `.deb` package, which replaces the old `tor-vpn-manager` package) takes over an existing installation without losing anything:

| Old | New |
|---|---|
| `tor-vpn-manager` service | `katakomba` service (restarted if the old one was running) |
| `tor-vpn` command | `katakomba` command |
| `torvpn` group | `katakomba` group — **same GID**: members kept, open sessions need no re-login |
| `/etc/tor-vpn-manager` | `/etc/katakomba` (settings, accounts, torrc) |
| `/var/lib/tor-vpn-manager` | `/var/lib/katakomba` (Tor data: guards are kept) |
| `/opt/tor-vpn-manager/providers` | `/opt/katakomba/providers` |
| `.tvpn` backups | `.katakomba` backups (`.tvpn` files can still be imported) |

The old service is stopped first: its cleanup removes its iptables rules, split DNS and dnsmasq. Hard-coded paths (absolute `.ovpn` paths in `config.json`, the torrc `DataDirectory`) are rewritten, never through a symlink. The old unit, sleep hook, `tor-vpn` command (only if it is ours) and launcher are removed.

> **Upstream firewall blocking all non-tunnel traffic:** the tunnel is down during the migration, so `apt` cannot download anything. The dependencies being already installed, run: `sudo KATAKOMBA_SKIP_APT=1 bash install.sh`

---

## Server Without a Screen

*(v3.10.0)* Katakomba also runs on a server or any machine without a screen: no GTK, configuration from the command line, and **incoming connections keep working** once the tunnel is up (SSH, web server…).

### Install

```bash
sudo apt install ./katakomba-headless_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # or _arm64.deb
# or, from source:
sudo bash install.sh --sans-interface
```

### Configure and start

```bash
katakomba provider add ivpn.ovpn              # or a .zip; asks for the OpenVPN username and password
katakomba provider add nl-153.conf --name proton   # WireGuard: nothing to type
sudo katakomba start --trial                  # stops by itself after 5 min unless confirmed
katakomba doctor                              # everything OK?
sudo katakomba confirm                        # keep it running
```

The provider file is adapted exactly as in the interface's wizard (TCP, embedded files, scripts removed), and the summary of the changes is printed. Credentials are typed without echo, or read from standard input for a script, **never as an argument** (it would be visible to every user in the process list):

```bash
printf '%s\n%s\n' "$VPN_USER" "$VPN_PASS" | katakomba provider add ivpn.ovpn --stdin
```

**`start --trial [MIN]`: a safety net for remote administration.** The service stops by itself after MIN minutes (5 by default) unless you run `sudo katakomba confirm`. If anything cuts your session, access comes back on its own. `katakomba start` suggests it when it detects an SSH session. `stop` cancels a pending trial.

### All configuration commands

Run as root, or as a member of the `katakomba` group (no `sudo` needed, like the interface). Settings are read when the service starts: each change reminds you to `sudo katakomba restart`.

| Command | Effect |
|---|---|
| `provider list` | Providers in order of priority, with their accounts count |
| `provider add <file.ovpn\|.zip\|.conf…> [--name NAME] [--stdin]` | Adds a provider, at the lowest priority: OpenVPN (`.ovpn`, `.zip`) or WireGuard (`.conf`) |
| `provider remove <name>` | Removes it (its files stay on disk) |
| `provider priority <name> <rank>` | Moves it in the failover order |
| `provider managed <mullvad\|ivpn> [--name NAME] [--stdin]` | Provider without files, by account number, with managed WireGuard |
| `provider devices <name>` | Mullvad: each account's devices, slots used and expiry date, through Tor (v4.5.0) |
| `provider wg-auto <name> on\|off` | Managed WireGuard (IVPN, Mullvad): key registered by Katakomba; `countries NL,CH\|all`, `reserved on\|off` |
| `provider random <name> on\|off\|default` | Account order for this provider only: at random, in list order, or `default` to follow `random-account` (v4.6.0) |
| `provider transports <name> <order\|default>` | Transport order for this provider only (`openvpn,wireguard`…), or `default` to follow the general setting |
| `account list\|add\|remove <provider> …` | Accounts of a provider: `add` asks for the OpenVPN credentials, or adds the `.conf` files given as arguments; `remove <provider> wg2` removes a WireGuard file |
| `exclude list\|add\|remove <address\|network\|domain>` | Exclusions from the tunnel and local domains, same checks as the interface |
| `set` | Current settings |
| `set <setting> <value> […]` | Several pairs in one command are checked together *(v4.14.0)*. `kill-switch`, `block-ipv6`, `auto-reconnect`, `random-account` (`on`/`off`), `transports` (`wireguard,openvpn`, `openvpn,wireguard`, `wireguard`, `openvpn`), `local-dns` (address or `none`), `circuit-check`, `circuit-min-kbs`, `circuit-retries`, `circuit-recheck-min` (minutes, `0` = once per start), `primary-retry-min` (minutes, `0` = never); LAN sharing *(v4.13.0)*: `lan-share`, `lan-dhcp` (`on`/`off`), `lan-iface` (card, or `none`), `lan-gateway` (IPv4 address), `lan-subnet` (IPv4 network) |
| `backup export\|restore <file.zip>` | Same format as the interface's backup; the export is mode `600` (it holds the credentials) |

Messages and help (`katakomba help`) follow the system language. French command names work too (`fournisseur ajouter`, `exclusion retirer`, `start --essai`…).

### Incoming connections stay reachable

Once Internet is routed into the tunnel, the reply to an incoming connection would leave through the tunnel too: it would reach the client from another address, and the session would drop. Starting the service on a server administered over SSH used to cut you off.

The daemon now marks incoming connections and sends their replies back through the network card they arrived on (see [Incoming connections](#incoming-connections-v3100)). Only replies are concerned: they go to whoever contacted the machine at its real address, and so already knows it. **Everything the machine initiates itself still goes through the tunnel.** An SSH session opened before the service starts survives the tunnel coming up, reconnections and the stop; `katakomba doctor` checks it (*Incoming connections* line).

---

## Gateway (Virtual Machine)

*(v4.13.0)* Katakomba can run in a small virtual machine whose only job is to share its tunnel: the host, or other machines, then have this gateway as their only route to the Internet.

### Install

```bash
sudo bash install.sh --sans-interface --passerelle
# with the package:
sudo KATAKOMBA_PASSERELLE=1 apt install ./katakomba-headless_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # or _arm64.deb
```

`--passerelle` (kept across updates, `--sans-passerelle` to drop it): no split DNS, no sleep hook, no systemd-resolved required. LAN sharing clients get the VPN's DNS through the gateway (`KATAKOMBA_LAN_DNS`), without it. If resolved is active anyway, the VPN's DNS is applied to it; otherwise the gateway's own name resolution is not managed. `katakomba doctor` takes this into account and checks LAN sharing.

**Ready-made VM image** *(v4.16.0)*: the `katakomba-image` package builds a qcow2 image (server or gateway, Debian 13, Ubuntu 24.04 or 26.04), configured on first boot from cloud-init: `katakomba-image construire debian13 passerelle`. It is a separate package, published with each release: it carries the Packer recipe ([`packer/`](packer/README.md)) and the `katakomba-headless` package of the same version, which goes into the image. It does not depend on Katakomba, and Katakomba does not depend on it. Packer itself comes from HashiCorp's repository (not in Debian or Ubuntu).

`iptables` is among the installed dependencies (missing from minimal cloud images). `dnsmasq` is **required** when LAN sharing serves DHCP: the installation fails without it. With fixed-address clients (`lan-dhcp off`), it is not needed.

### LAN sharing from the console

```bash
katakomba set lan-iface ens4          # card towards the clients, NOT the default route's
katakomba set lan-subnet 10.0.0.0/24 lan-gateway 10.0.0.1   # address the gateway takes on that card
katakomba set lan-dhcp off            # fixed-address clients
katakomba set lan-share on
sudo katakomba restart
```

You need **two cards**: one carries the default route (Tor goes out through it), the other leads to the clients. Sharing refuses the default route's card, and removes the sharing card's addresses to set `lan-gateway` on it. A fixed-address client takes an address in the subnet, and `lan-gateway` as its gateway **and DNS**.

The gateway must belong to the subnet. To move to another subnet, change both in the same command: `katakomba set lan-subnet 192.168.124.0/24 lan-gateway 192.168.124.1`. Either one alone is refused against the other's old value.

### Permanent kill switch

```bash
sudo katakomba blocage-permanent on       # off, status
```

The kill switch (output and forwarding) and the LAN sharing client filter (`KATAKOMBA_LAN_FWD`) are set **from machine boot**, before the network, by `katakomba-blocage.service`, then kept when the service stops, after the 30 s safety net and by `repair_network.sh`. Only `blocage-permanent off` and uninstalling remove them. The setting enforces the kill switch even with `kill-switch` set to `off`. Service stopped, nothing leaves outside the tunnel except Tor and the local network, and sharing clients do not get out at all. Checked on a real kernel: service stopped, sharing card address set back by the system, a client does not get out through the network card.

### Status readable from the host (vsock)

```bash
sudo katakomba vsock on [PORT]            # 51875 by default; off, status
sudo katakomba vsock restart secret       # v4.14.0: restart reserved to a secret (printed); off, on
# from the host:
echo status | socat - VSOCK-CONNECT:<VM CID>:51875
echo "restart $SECRET" | socat - VSOCK-CONNECT:<VM CID>:51875
```

Four commands, one line of JSON in reply: `status` (the status socket's JSON), `ip` (exit address, asked through the tunnel), `doctor` (like `katakomba doctor --json`), `restart`. Nothing else: no configuration, no stop, no lifting of the kill switch. Only the virtual machine's host is served (CID 2); on a machine that itself hosts virtual machines, their connections are refused. Off by default.

vsock does not pass on the calling account: on the host, **any account** can reach the listener. For `restart` *(v4.14.0)*: `vsock restart off` removes it, `vsock restart secret [SECRET]` reserves it to `restart <secret>` (16 to 48 characters `A-Z a-z 0-9 _ -`, drawn at random if not given), `vsock restart on` opens it again (the default, as in 4.13). Keep the secret root-only on the host. The setting lives in `/var/lib/katakomba/vsock-restart`, root-only in 600, not in `/etc/katakomba`, which the katakomba group can modify. If it is damaged, readable by others or not owned by root, `restart` is refused. Each refusal is logged (`journalctl -t katakomba-vsock`). `status`, `ip` and `doctor` stay open: they change nothing.

### Several gateways, one pool of accounts

Two gateways on the same account at the same time: the provider cuts one of them. A script set by the administrator, **`/usr/local/lib/katakomba/reserver-compte`**, is called before each account is used and can refuse it:

```
reserver-compte reserver|liberer <provider> <transport> <number> <fingerprint>
```

Exit code 0: account granted; any other code, or no answer within 30 s: refused, the account goes into quarantine and the next one is tried. `liberer` is called when the account is left (account change, stop) — best effort: after a crash it does not come, so plan an expiry on your side. `reserver` is called again on each reconnection of the same account. The fingerprint (16 hex characters, SHA-256 of the OpenVPN login or of the `.conf` file name) is the same on every gateway holding the same account, without revealing it. The script and its folder must belong to root, with no write permission for group or others: otherwise it is refused, and **no account is used** while it is there. It runs inside the service sandbox: local network reachable (the kill switch lets it through), no vsock, files writable only under `/run`, `/etc/katakomba` and `/var/lib/katakomba`. Managed WireGuard (IVPN, Mullvad) is not concerned: each machine has its own key there.

### Behind a NATed network

The gateway's outbound card may sit behind the host's NAT: the Tor relays' `/32` routes and the `debian-tor` `uidrange` rule go through the original gateway, whatever it is, as long as the default route has a `via`. Two points are on your side:

- **the host must not send the gateway's traffic back to it.** If the host's only default route leads to the gateway, the traffic the VM sends (Tor included), NATed by the host, goes back… to the VM: Tor would depend on the tunnel that depends on it. Traffic coming from the VM needs its own route (routing rule on the incoming card, or a dedicated table towards the real gateway);
- **the host's IPv6** does not go through the tunnel: with no IPv6 default route elsewhere nothing leaves; otherwise it leaves unprotected.

For a card managed by systemd-networkd (cloud images): `ManageForeignRoutes=no` and `ManageForeignRoutingPolicyRules=no` in `networkd.conf`, and the sharing card declared without gateway or DHCP, or `Unmanaged=yes`.

---

## WireGuard Through Tor

*(v4.0.0)* Each provider can serve **WireGuard**, **OpenVPN**, or both. Providers are dropping OpenVPN (Mullvad did in 2026): Katakomba routes WireGuard through Tor the same way, with the same protections.

### The problem, and the fix

Tor only carries TCP; WireGuard only speaks UDP. In between, a **bridge** (`pont_wg.py`) wraps WireGuard's packets in a TCP connection, the way the provider knows how to unwrap, and sends it through Tor:

```
WireGuard interface (kernel, tun-katakomba) ──UDP──► bridge, 127.0.0.1:51871
                                                       │  provider-specific wrapping
                                                       ▼
                                               Tor SOCKS ──► Tor circuit ──► provider's server (TCP)
                                                                               │ unwrapping
                                                                               ▼
                                                                          WireGuard server
```

Nothing around WireGuard is encrypted or verified by the bridge: it is only a way through. Authentication and encryption are WireGuard's job, end to end.

**Compiled bridge** *(v5.0.0; arm64 since v5.1.0)*: the `katakomba-pont` package (amd64 and arm64), recommended but optional, installs the same bridge written in Rust (`/usr/libexec/katakomba/pont-wg`), which takes the place of `pont_wg.py`. To add it to an existing installation:

```bash
sudo apt install ./katakomba-pont_<version>_amd64.deb   # or _arm64.deb
sudo systemctl restart katakomba        # the bridge is chosen when it starts
```

In a benchmark without Tor, it used about half the CPU per gigabyte and 3 to 5 times less memory ([BENCHMARKS.md](BENCHMARKS.md#compiled-bridge-v500)); through Tor, throughput stays Tor's. It keeps the same contract, checked by the same test suite (`tests/test_pont_contrat.py`), run by the CI against the very binary of the package, along with a real WireGuard tunnel through it, on real amd64 and arm64 machines. It has not been tried on a Raspberry Pi yet. The daemon only starts it if the file and its folders belong to root and only root can modify them. A compiled bridge that is refused, silent at startup or stops on its own (error, crash) gives way to `pont_wg.py` until it is updated or the service restarts: it never costs the tunnel. A stop requested by the service itself, for instance to draw a new Tor circuit, does not count. `katakomba doctor` shows which bridge carries the tunnel, and why it is not the compiled one when that one is installed. To go back to `pont_wg.py`: `sudo apt remove katakomba-pont`, then restart the service.

### Providers and wrappings

The wrapping is picked from the `.conf` file, with nothing to set:

| Provider | Wrapping | Port | WireGuard file | Recognised by |
|---|---|---|---|---|
| **Proton VPN** | "Stealth" mode: TLS, TunSafe frames | TCP 443, same IP as the server | downloaded from account.protonvpn.com (free plan included) | default |
| **Mullvad** | udp-over-tcp: each packet preceded by its length | TCP 443, same IP as the server | none: **managed WireGuard**, by account number (see below), or the configuration generator on mullvad.net | its DNS (10.64.0.1) or its internal IPv6 address |
| **IVPN** | V2Ray: unencrypted VMess, disguised as HTTP | TCP 80, the server's V2Ray address | none: **managed WireGuard** (see below), or created by `ivpn.py` | its `# Katakomba-…` comments |

The formats were taken from the providers' published source code (ProtonVPN/wireguard-go, mullvad/udp-over-tcp, ivpn/desktop-app) and from V2Ray (v2fly/v2ray-core). Proton and IVPN were tested for real through Tor; Mullvad's udp-over-tcp ports (80, 443, 5001) accept connections from Tor exits. An explicit setting is still possible at the top of the file: `# Katakomba-Emballage = mullvad`, `# Katakomba-Serveur = IP:80`.

**IVPN** does not hand out WireGuard files: its app generates a key and registers it on the account. Katakomba does the same, **through Tor** (API certificate verified): this is **managed WireGuard**, described below. To create a file by hand, `ivpn.py` is still there; it never forces a session:

```bash
python3 /opt/katakomba/ivpn.py --socks 127.0.0.1:9050 --compte-katakomba 1 --pays NL --sortie ivpn-nl.conf
# account number: --compte-katakomba N (account N of Katakomba's "ivpn" provider),
# or the IVPN_COMPTE environment variable — never an argument
```

Each file uses one device slot on the IVPN account.

### Managed WireGuard (IVPN v4.2.0, Mullvad v4.3.0)

With nothing but **account numbers**, Katakomba registers its WireGuard key **itself**: no file to create, or to copy from one PC to another. Built for a **fleet of PCs sharing accounts**:

| Situation | What Katakomba does |
|---|---|
| First start | A new key, registered through Tor on an account **drawn at random** (a fleet spreads itself out): one device slot for this PC. Account full: the next one. |
| Reboot, reconnection | **No API call**: same slot, same key. |
| Every connection *(v4.4.0)* | **A server drawn at random** in the chosen countries, never the one of the previous connection: at start-up and at every reconnection after a drop, like OpenVPN's `remote-random`. The server list (about 100 KB, through Tor, no account) is only downloaded at connection time, and only when the copy is more than 7 days old, or more than 24 h after a silent server *(v4.4.1)*; no `.conf` file is stored. |
| Server not answering | **Another server** (three, in different cities), never another account: the key works everywhere. |
| After a week | Key renewed, spread at random over a day. IVPN: **on the same session**. Mullvad: **new device, old one deleted** — Mullvad's API only gives a device's creation date, which becomes its **proof of life**. Full account *(v4.5.0)*: the key changes **on the same device**, so an API failure costs nothing; on reserved accounts the device is still replaced every two weeks, otherwise it would look dead to other PCs. |
| Slot deleted elsewhere (account reset, website, another PC) | Noticed after a failed connection: registers again, automatically. |
| Subscription expired | Noticed when a slot is opened, and after a failed connection: slot given back, another account is tried; if none is left, the next stage takes over *(v4.5.0)*. |
| Expiry date *(v4.5.0)* | Read when a slot is opened and at each renewal. A slot opened before v4.5.0 is completed at start-up with a single request *(v4.6.0)*, even on a fallback provider. `katakomba doctor` warns 14 days before. |
| Every account full | Says so and falls back to OpenVPN (IVPN; Mullvad has none any more), or, if the accounts are **reserved for Katakomba**, wins a slot back: Mullvad, devices **older than 3 weeks** are deleted (vanished PCs: a live PC renews its own every week); IVPN, which does not show other sessions, resets an account (its other devices are logged out; Katakomba PCs register again on their own). |
| API unreachable, captcha | The next stage takes over; the API is only called again after 15 min (1 h for a captcha). |
| Cloned disk image | The slot is tied to `/etc/machine-id`: the clone opens its own and leaves the original's alone. |
| Uninstall | The slot goes back to the account. |

**Mullvad** (accounts have no password: the number is enough) is created from its number, without files. **IVPN** is managed from a provider that already has its account numbers (IVPN's OpenVPN usernames), or created the same way.

Interface: Providers page, "By account number" button; under an IVPN or Mullvad provider, "WireGuard managed by Katakomba", the server countries and "Accounts reserved for Katakomba". Console:

```bash
katakomba provider managed mullvad                   # number asked without echo (or --stdin, one per line)
katakomba account add mullvad                        # one more account
katakomba provider wg-auto ivpn on                   # IVPN: turn on for an existing provider
katakomba provider wg-auto mullvad countries NL,DE,SE   # server countries (all: every country)
katakomba provider wg-auto mullvad countries europe     # every European country (v4.4.0)
katakomba provider wg-auto mullvad reserved on       # win back the slots of vanished PCs
```

- **Reserved accounts**: only turn this on if the accounts are used solely by Katakomba PCs. Mullvad: the official app on a phone, which does not renew its device every week, would be taken for a vanished PC. IVPN: a phone would be logged out by a reset.
- **Account numbers**: at Mullvad, the number is the account's whole credential; the interface and the console only show its last 4 digits.
- **Two-factor authentication (IVPN)** must be off on these accounts, otherwise no session can open without you (the log says so).
- **Slots**: Mullvad, 5 devices per account; IVPN, 5 on Standard and Plus, 10 on Pro Suite. Keep a margin.
- **Privilege separation**: API exchanges go through `ivpn.py` or `mullvad.py`, run **without any privilege** (they parse what the network sends); the account number reaches them on standard input, never as an argument, and they never see the private key. The slot (identifier, private key) lives in `/var/lib/katakomba/<service>-session.json`, mode 0600, root; the account number is only stored as a hash. The generated `.conf` goes through the same validation as an imported file.
- `katakomba doctor` shows which account holds the slot, its last 4 digits, Mullvad's name for the device (the one on mullvad.net; also in the log) and the expiry date. The provider's `.conf` files, if any, are ignored while management is on.

### Adding WireGuard files

```bash
katakomba provider add nl-free-153.conf ch-12.conf --name proton   # new provider
katakomba account add ivpn ivpn-nl.conf                             # WireGuard for an OpenVPN provider
katakomba account list ivpn                                         # 1. … (OpenVPN), wg1. … (WireGuard)
```

In the interface: the wizard accepts `.conf` files (no credentials asked: each file holds its key), and the Providers page has an "Add WireGuard files (.conf)…" row under each provider. A `.conf` is recognised by its `[Interface]` section, not its extension: an OpenVPN configuration shipped as `.conf` is still handled as OpenVPN.

### Transport order and fallback

The daemon walks through **stages**: a provider and one of its transports. Setting `transports` (Settings page, or `katakomba set transports …`):

| Value | Effect for a provider that has both |
|---|---|
| `wireguard,openvpn` (default) | WireGuard first; OpenVPN as fallback once every `.conf` has failed |
| `openvpn,wireguard` | The reverse |
| `wireguard` or `openvpn` | One transport only; the other is never tried |

*(v4.1.0)* A provider can have **its own order**, which overrides the general setting: the provider's "Transport" row on the Providers page (shown when it serves both transports), or `katakomba provider transports <name> openvpn,wireguard` (`default` to follow the general setting again). Useful when a wrapping is slow at one provider: for example WireGuard at Proton, OpenVPN first at IVPN.

A provider with a single transport uses that one: a configuration from before v4.0.0, without `.conf` files, behaves exactly as before. In a WireGuard stage:

- **no handshake** (server down, key revoked, Tor circuit blocked): a second try with the same file, then the next one. The abandoned file is quarantined for 15 minutes, never excluded;
- **tunnel up, then lost**: same file after a delay; the next one after 5 losses in a row;
- **WireGuard missing from the machine** (kernel module, `wg`): the OpenVPN stage takes over at once.

The tunnel counts as up at the first WireGuard handshake, and dead when the bridge stops or handshakes cease (over 200 s).

### Fallback and return to the first stage

*(v4.5.0)* A brief hiccup at start-up (API unreachable, silent servers) must not leave a PC on its fallback until the next reboot. While the daemon runs on a lower stage, it tests the best-ranked WireGuard stage every 30 min (40 at most: the moment is random, so a fleet does not go all at once). `katakomba set primary-retry-min <minutes>`, or the Settings page; `0` turns it off, and so does `auto-reconnect off`.

The test runs **next to the tunnel in service, never in its place**: a second WireGuard interface (`tun-kksonde`, no address, no route) and a second bridge. Cutting the tunnel to try would cost its open connections every 30 minutes, for nothing if the first stage is still down. The tunnel is only replaced after a **handshake that succeeded**, on the server that has just answered: a single cut, when it is worth it. If that server stops answering, the stage fails quickly and the fallback takes over again.

In managed mode, a test makes no API call as long as the PC has its slot and its server list. OpenVPN stages are not tested: trying one would take a slot on the account, and proves far more than a handshake can.

`katakomba doctor` warns while on a fallback, with the stage, since when, the reason and the next try. The status socket gives the same to monitoring:

```json
{"provider": "ivpn", "transport": "openvpn", "stage_rank": 2, "stage_count": 2,
 "fallback": {"since": 1793500000, "reason": "accounts_full", "next_try": 1793501800},
 "wg_accounts": [{"service": "mullvad", "provider": "mullvad", "account": 3,
                  "tail": "0693", "device": "Happy Seal", "expires": 1801000000}]}
```

`fallback` is empty off fallback. `reason`: `module_missing`, `accounts_full`, `api_unreachable`, `captcha`, `subscription_expired`, `accounts_refused`, `servers_silent`, `connection_lost`, `config_refused`, `unknown`.

### What stays the same

Kill switch, Tor relay routes kept outside the tunnel, replies to incoming connections, IPv6 blocking, the VPN's DNS and split DNS, exclusions, Tor circuit speed check, watchdog with graduated recovery (the light restart rebuilds the WireGuard tunnel and its bridge, leaving Tor alone), LAN sharing, emergency repair, `katakomba doctor`: everything goes through the same tunnel setup, done by the daemon.

### Security

- The bridge runs **without any privilege**, as the `katakomba-vpn` user, like OpenVPN: it is the part that parses what the network sends.
- `.conf` files are read through an allowlist (`validation.analyser_wg`). The daemon rewrites the file it hands to `wg` itself: no `PostUp`, no address other than the local bridge. No message ever echoes a value: a malformed key never ends up in the log (`wg` echoes the key it rejects: its output is never logged).
- The private key only passes through `/etc/wireguard/katakomba-wg.conf`, mode 0600, deleted as soon as `wg` has read it (and at startup, after a hard stop). Ubuntu's AppArmor profile confines `wg` to that directory, hence this choice.
- `Endpoint` must be an IP address: nothing is resolved outside Tor.
- `.conf` files contain your private key: do not share them, and never copy the same `.conf` to two machines (same key: the two connections cut each other off).

### Speed and trial

Which tunnel to choose: [WireGuard and OpenVPN through Tor, benchmark](https://github.com/Derbosoft/Katakomba/blob/main/BENCHMARKS.md), with 32 Tor circuits in Europe, North America and Asia-Pacific.

*(v4.4.3)* The bridge starts before the interface: WireGuard sends its first handshake as soon as the interface comes up, and only resends it 5 s later if nobody is listening. Measured on real Mullvad relays: about 1 s instead of 6, on every connection and reconnection.

The bridge adds little; the Tor circuit decides. The MTU makes no measurable difference either: from 1280 to 1420, on the same circuit, the gaps stay within the noise, and the default remains 1320. Real measurements, 10 MB downloads: Proton 9 to 18 Mbit/s, IVPN 1 to 2 Mbit/s depending on the circuit. To try a `.conf` without installing anything or touching the machine's network (private Tor, isolated network namespace, no root):

```bash
bash essai/essai_wg_tor.sh file.conf
```

---

## Project Structure

```
katakomba/
├── main.py              Interface entry point (starts gui/app.py)
├── constants.py         Constants shared by the interface and the daemon (paths, default config)
├── validation.py        Allowlists: .ovpn directives, WireGuard .conf files, torrc options (daemon + GUI)
├── pont_wg.py           WireGuard → Tor bridge: Proton (TLS), IVPN (VMess), Mullvad (udp-over-tcp) wrappings
├── pont/                The same bridge compiled (Rust, v5.0): src/, conteneur/ (pinned build image)
├── statut_vsock.py      Status readable from a VM's host: status, ip, doctor, restart (vsock)
├── ivpn.py              WireGuard configuration of an IVPN account, from its API through Tor
├── mullvad.py           WireGuard devices of a Mullvad account, through its API over Tor
├── essai/               essai_wg_tor.sh: real trial of a .conf through Tor, no root, nothing installed
├── adaptation.py        Automatic adaptation of a provider's .ovpn (GUI)
├── i18n.py              Translations: language choice, reading the po/ catalogues
├── install.sh           Ubuntu/Debian installation script (source, or package mode)
├── uninstall.sh         Uninstallation (katakomba uninstall, package prerm)
├── packaging/           .deb packages: build-deb.sh, build-pont.sh, control, postinst/prerm/postrm, launcher
├── repair_network.sh    Network repair script (iptables, routes, DNS cleanup)
├── katakomba-cli.sh     CLI source — copied to /usr/local/bin/katakomba by install.sh
├── run-tests.sh         Test-suite runner (+ network fingerprint before/after)
├── assets/              Logo (SVG + PNG), emblem, banner, symbolic icons (icones/)
├── polkit/              polkit rule (password-free connection) and prompts for privileged actions
├── po/                  Translation catalogues (en, es, de, it, pt) and katakomba.pot template
├── outils/              Development tools: catalogues (traductions.py), icons (icones.py)
├── tests/               Test suite (unittest, no external dependency), fuzzing in test_fuzz.py
├── tests_noyau/         Real-kernel checks in a fresh network namespace (lancer.sh)
├── template.ovpn        Annotated template to create a compatible .ovpn file
│
├── daemon/              Daemon package (launched by systemd via python3 -m daemon)
│   ├── __init__.py      Daemon class (aggregates all mixins) + main()
│   ├── __main__.py      python3 -m daemon entry point
│   ├── core.py          DaemonCore — shared state, config, logging, signals, orchestration
│   ├── tor.py           TorMixin — Tor start/stop, optional torrc, ControlPort
│   ├── network.py       NetworkMixin — gateway, SOCKS, Tor /32 route protection
│   ├── firewall.py      FirewallMixin — iptables/ip6tables, IPv6 block, LAN sharing, dnsmasq
│   ├── dns.py           DNSMixin — split DNS via systemd-resolved drop-in
│   ├── session.py       SessionMixin — VPN loop: providers, transports, accounts, failover, circuit
│   ├── openvpn.py       OpenVPNMixin — OpenVPN transport
│   ├── wireguard.py     WireGuardMixin — WireGuard transport: interface, keys, bridge, handshakes
│   ├── gestion_wg.py    GestionWgMixin — managed WireGuard: this PC's IVPN session, key, servers
│   ├── permanent.py     Permanent kill switch, set at machine boot (katakomba-blocage.service)
│   └── watchdog.py      WatchdogMixin — connectivity monitoring, full restart
│
├── gui/                 Graphical interface (GTK 4 + libadwaita)
│   ├── app.py           Application: theme, icons, access check
│   ├── fenetre.py       Window: sidebar, service tracking, advanced mode
│   ├── modele.py        UI-free logic (config, torrc, backups, service)
│   ├── veilleur.py      When to warn about a drop (UI-free)
│   ├── outils.py        Dialogs, background tasks, file choosers
│   ├── page_*.py        Pages: connection, providers, settings, diagnostics,
│   │                    journal, exclusions, LAN sharing, Tor
│   ├── assistant.py     Setup wizard (first launch)
│   └── style.css        Katakomba colours
│
└── providers/           .ovpn and .conf files per provider (not versioned)
    └── <ProviderName>/
        ├── <file>.ovpn
        └── <file>.conf
```

**Files generated at install / runtime:**
```
/opt/katakomba/         Deployed code (root:root); providers/ is root:katakomba 2770

/etc/katakomba/         Written by the GUI (root:katakomba 2770) — never by the daemon
├── config.json               Main config (mode 660)
└── torrc                     Custom Tor config (mode 660, optional)

/run/katakomba/         Written by the daemon (root, 0700, volatile)
├── torrc                     Validated copy of the torrc, read by Tor
└── dnsmasq.pid               LAN sharing

/run/katakomba-vpn/     Written by the daemon (root:katakomba-vpn, 0750, volatile)
├── auth.tmp                  Temporary OpenVPN credentials (0400, owned by katakomba-vpn, created/deleted each session)
└── openvpn.conf              Validated copy of the .ovpn, read by OpenVPN (0640)

/etc/wireguard/katakomba-wg.conf   WireGuard interface key, while wg reads it (0600, deleted at once)

/var/lib/katakomba/     Written by the daemon (root, 0755, persistent)
├── tor-routes.txt        Active Tor /32 routes (persisted across restarts)
└── tor_data/                 Tor data (debian-tor, 0700)

/etc/systemd/system/katakomba.service
/etc/systemd/resolved.conf.d/katakomba-split.conf   (if split DNS is enabled)
/lib/systemd/system-sleep/katakomba-sleep
/usr/local/bin/katakomba
/usr/local/lib/katakomba-cleanup.sh
/usr/share/applications/org.katakomba.Katakomba.desktop
/usr/share/icons/hicolor/scalable/apps/katakomba.svg
/usr/share/polkit-1/rules.d/50-katakomba.rules
/usr/share/polkit-1/actions/org.katakomba.policy

~/.config/katakomba/interface.json          Interface preferences (per account)
~/.config/autostart/org.katakomba.Katakomba.desktop   (if "Lancer à l'ouverture de session")
```

---

## Graphical Interface

<p align="center"><img src="assets/captures/connexion-en.png" alt="Katakomba connection screen" width="720"></p>

### Launch

```bash
katakomba gui                  # as your user (katakomba group) — never with sudo
katakomba gui --arriere-plan   # without opening the window (used at session login)
python3 main.py                # direct launch, from the sources
```

The interface is built with **GTK 4 and libadwaita** and follows the layout of GNOME applications: a sidebar leads to the pages, and everything folds into a single column when the window is narrow. It is always dark and deliberately sober: neutral greys, with one colour per step of the route (green, violet, blue, amber). Motion only shows what is really happening: established steps glow softly; while connecting, the current step spins and breathes (for Tor, a ring follows its bootstrap progress) and each step lights up the moment it is established; once connected, a packet travels along the route now and then. Animations stop while the window is hidden and follow GNOME's "Reduce animation" setting.

**Six languages:** English, French, Spanish, German, Italian and (Brazilian) Portuguese. The interface follows the system language; **Settings → Interface → Language** forces another one, applied at once, without restarting. A language Katakomba does not know falls back to English. Diagnostics (`katakomba doctor`) follow the same language. The service log stays in French: it is a technical record, quoted as-is in reports. The translations were made from French; review by native speakers is welcome (see [Translations](#translations)).

**Everything is saved immediately:** there is no "Save" button any more. When a setting only applies at the next service start, a banner offers **Restart now**. **Connecting, disconnecting and restarting need no password** for members of the `katakomba` group, from their local session (polkit rule, see [Security](#security)). Connecting at boot and repairing the network always ask for the administrator password. The prompt then says what Katakomba wants to do, instead of a generic "run … as the super user". A cancelled prompt is not an error.

With no provider configured, the **setup wizard** opens automatically: provider file, credentials, then a live-tracked connection. It stays available from the **Add** button of the Providers page and from the main menu (☰).

**Simple / advanced mode:** by default the sidebar shows *Connection*, *Providers*, *Settings*, *Diagnostics* and *Log*. **Advanced mode**, in the main menu, adds *Exclusions*, *LAN sharing*, *Tor* and the circuit-quality settings. The choice is remembered. An installation already using those settings (exclusions, local DNS, LAN sharing, modified circuit threshold) starts in advanced mode: nothing is hidden from someone who uses it.

### Background and notifications

**Closing the window does not quit Katakomba**: the interface keeps watching the connection and warns you with a desktop notification:

| Situation | Notification |
|---|---|
| Tunnel down for more than 20 s | **Connection lost**, with the reason, updated if the reason changes |
| Tunnel back after a warning | **Connection restored**, with how long it was down, in place of the warning |
| Service stopped without you asking | **Katakomba is stopped**, with a **Connect** button |
| First connection, window closed | **Katakomba is connected**, with the provider |
| No tunnel 2 min after startup | **Still connecting**, with the reason |

All notifications share **one slot**: each replaces the previous one, never a pile of stale messages. Quick recoveries (the measured median is 12 s) stay silent, as does anything you just asked for yourself (connect, stop, restart, repair). Nothing is notified while you are looking at the window. Clicking a notification reopens the window.

To really quit: main menu → **Quit**. Opening Katakomba again from the application menu brings back the hidden window. Three per-account settings live in **Settings → Interface**: keep running in the background, notifications, hidden launch at session login.

The interface measures nothing itself: every 3 s it reads the state the daemon already publishes on its socket, with no network traffic.

### Connection page

A status card at the top: **Connected**, **Reconnecting…** with its reason (slow circuit, OpenVPN restart, full restart, refused account), **Disconnected**, and a single button to connect or disconnect.

Inside the card, **the path your traffic takes**, in four steps: *This computer* → *Tor network* → *the VPN* (named after the provider, with the account in use) → *Internet*. Each step takes the colour of its state: cyan when working, violet while connecting or reconnecting, grey when stopped, red on error. During a reconnection you see at a glance where it is stuck: Tor still ready, VPN in progress. In a narrow window the path turns vertical and the button moves below the status.

Below, four figures: **connected for**, **Tor circuit** speed (measured on connection, with its age), **recoveries** since the service started (quick restarts and full restarts) and **IPv6** (blocked or not). Then the **recent events**, translated from the log. None of this generates traffic: it is the state the daemon already publishes.

The coloured dot next to *Connection* in the sidebar sums up the state from any page.

### Providers page

<p align="center"><img src="assets/captures/fournisseurs-en.png" alt="Providers page" width="720"></p>

Manages VPN providers and their accounts. List order defines connection and failover priority; each provider expands to show its file and accounts.

**Provider:**
- Free name (e.g. ProtonVPN, Mullvad)
- Associated `.ovpn` file — **adapted automatically**, then saved to `providers/<Name>/` (see below)
- Priority number; the provider's ⋯ menu moves it up, down, or removes it

**Automatic adaptation of the provider's file (v3.7.0):** "Choose…" (or "Replace…") accepts the file **as downloaded** from the provider: an `.ovpn`, a `.conf`, several files, or the whole `.zip`. The program applies the rules that make it usable through Tor, without knowing anything about the provider. Each rule answers a failure verified on OpenVPN 2.7:

| Rule | Why |
|---|---|
| Switch to TCP (`proto tcp`, including when the file says nothing) | Tor only carries TCP; OpenVPN defaults to UDP |
| Referenced files (`ca ca.crt`, `tls-auth ta.key 1`…) inlined into the `.ovpn` | OpenVPN reads a copy from `/run`: relative paths no longer lead anywhere |
| Scripts removed (`up`, `down`, `script-security`…) | Rejected by the daemon, which applies the VPN DNS itself |
| Windows options removed (`block-outside-dns`, `register-dns`…) | "Unrecognized option" on Linux: no connection |
| Removed options dropped (`ncp-disable`, `keysize`, `key-method`, `tls-remote`) | Fatal since OpenVPN 2.6/2.7 |
| `fragment`, `mtu-test` removed | UDP only |
| `route-nopull` removed | Would stop the VPN from pushing its DNS servers |
| `client`, `dev tun` added when missing | Minimum for a client tunnel (`redirect-gateway` is never added: the server pushes it, and a duplicate makes OpenVPN warn) |
| `data-ciphers …:X` added when `cipher X` is not in the default list | OpenVPN ignores a lone `cipher` since 2.6 (`DEPRECATED OPTION` warning); X stays negotiable as a last resort. Never for an unsupported cipher such as `BF-CBC`, which would get the file rejected |

- **Merge:** several files from the same provider (one per server, common in archives) become a single `.ovpn` gathering every `remote`, duplicates removed — provided everything else is identical. Otherwise the import explains why and asks to import them separately.
- **Archives mixing TCP and UDP:** only the TCP variants are kept. A UDP-only provider is converted to TCP **on the same ports**, with a warning: if the connection fails, its servers do not accept TCP on those ports.
- **Nothing is erased:** each removed line stays in the file as a comment, with its reason. The summary of changes is shown before saving and also sits at the top of the file.
- **Server choice:** no server is removed. Sort them (countries, ports) **before** importing, by selecting only the files you want.
- **Rejected:** server configuration, TAP interface, file without `remote`, missing referenced file. The resulting file then goes through the same allowlist as the daemon at tunnel start (see *OpenVPN management*).

**Accounts per provider:**
- Each provider can have multiple accounts (username + password)
- Stored as base64 in `config.json` (simple obfuscation, see [Security](#security))
- Each account's ⋯ menu tries it earlier, later, or removes it; the order only matters when `random_account` is off, otherwise the daemon draws an order at random (see [Account selection](#account-selection-random-within-each-provider))

**Automatic failover:** if an account's credentials are refused, the daemon moves to the next account of the same provider. On a network drop it retries the same account before switching provider — see [Failover & Watchdog](#failover--watchdog).

### Exclusions page (advanced mode)

#### Split DNS — Local domains

Routes DNS queries for specific domains to your local DNS server, while everything else goes through the VPN's DNS.

| Field | Description |
|-------|-------------|
| **Local DNS server** | IP of your DNS server (e.g. `192.168.50.10`) |
| **Domains** | Domains to route to this DNS (e.g. `.local`, `.home`) |

> **Important:** the network containing your DNS server must appear in the **Excluded IPs/Networks** below.

#### IPs / Networks excluded from tunnel

CIDRs and IPs that bypass the tunnel and go through the local gateway. The daemon injects `--route <ip> <mask> net_gateway` into the OpenVPN command.

> **Towards the Internet, at most a `/16` (v3.8.1).** Excluded traffic leaves with your real address. Without a limit, four `/2` ranges were enough to take the whole Internet out of the tunnel. Private ranges (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`) have no limit, and `katakomba doctor` lists every public exclusion.

> **IPv4 only.** `--route` is an IPv4 option; an IPv6 entry would be accepted then ignored by OpenVPN, wrongly suggesting the network is excluded. Since v3.6.1 the GUI rejects such input and the daemon discards these entries with a warning in the journal.

**Typical use cases:**
- Local network (`192.168.1.0/24`)
- DNS server subnet — **required if split DNS is enabled**
- NAS, network printers, local servers

> **Directly-connected networks must NOT be excluded — and don't need to be.**
>
> Your own NIC's network (e.g. `192.168.50.0/24` on `eth0`) already has a kernel `scope link` route in `/24`, which is more specific than the VPN's `redirect-gateway` (`0.0.0.0/1`): by *longest prefix match* it stays **outside the tunnel anyway**.
>
> Excluding it would overlay a `via <gateway>` route with metric 0 that **supersedes the direct route**: all traffic to your own LAN would then detour through the router (*hairpin*), which is often refused — breaking, in particular, access to a VPN server hosted on that same segment.
>
> The daemon **detects and skips** such useless exclusions automatically, with a message in the journal.

Also worth excluding: the **subnet of a remote-admin VPN** (WireGuard/OpenVPN you connect through). Without it, replies to your client would be swallowed by the Tor tunnel and **your SSH/RDP session would drop** the moment the service starts.

### Settings page

| Setting | Default | Description |
|---------|---------|-------------|
| **Automatic reconnection** | enabled | Restores the tunnel as soon as it drops |
| **Pick an account at random** | enabled | Among the provider's accounts; provider order stays the list order |
| **Connect when the computer starts** | disabled | `systemctl enable/disable katakomba` (password prompt) |
| **Language** | system language | Français, English, Español, Deutsch, Italiano, Português; applied at once |
| **Keep running in the background** | enabled | Closing the window hides it; the interface keeps watching the connection |
| **Notify me when the connection drops** | enabled | Desktop notifications (see [Background and notifications](#background-and-notifications)) |
| **Launch at login** | disabled | `~/.config/autostart/org.katakomba.Katakomba.desktop`, window hidden |
| **Block all traffic outside the tunnel** | enabled | Kill switch: nothing leaves through your normal connection, even during a reconnection (see [Kill switch](#kill-switch--katakomba_kill-v380)) |
| **Block IPv6 while connected** | enabled *(v4.7.0)* | The tunnel carries IPv4 only: while it is up, IPv6 to the Internet is refused (local network and IPv6 neighbour discovery allowed). Matters mostly when the kill switch is off |
| **Measure speed on connection** *(advanced)* | enabled | Draws a new circuit if too slow |
| **Minimum speed** *(advanced)* | 250 KB/s | Threshold for a new circuit (≈ 2 Mbps; the Mbps equivalent is shown under the field) |
| **Maximum new circuits** *(advanced)* | 3 | New circuits before keeping the circuit as-is |

The three **Interface** settings are per account (`~/.config/katakomba/interface.json`), outside the service configuration, and need no password.

**Backup:** *Export…* writes a `.katakomba` archive (ZIP: `config.json`, `.ovpn` files, torrc); *Import…* restores it, with the same checks as the daemon. Older `.tvpn` backups can still be imported. Credentials are not encrypted in it.

**Repair the network:** runs `repair_network.sh` — stops the service, clears all iptables rules, routes and DNS blocks. Useful when the connection is completely stuck despite a service restart.

### LAN Sharing page (advanced mode)

Shares the Tor+VPN tunnel with devices on a second network interface.

| Setting | Description |
|---------|-------------|
| **Turn on LAN sharing** | Main switch; applied at the next service start |
| **Network card** | Card to use (the card carrying Internet access is never offered, nor lo, tun*, docker*…) |
| **Card address** | Devices' gateway (e.g. `10.0.0.1`), checked against the subnet |
| **Subnet** | DHCP range (e.g. `10.0.0.0/24`) |
| **Hand out addresses automatically** | Starts dnsmasq |

### Tor page (advanced mode)

Customizes Tor configuration via a dedicated `torrc` file. `install.sh` installs one by default (values below); if it is deleted, Tor starts with the minimal parameters built into the daemon.

The defaults favor long, stable circuits — well suited to a persistent
OpenVPN tunnel. Every option remains individually adjustable below, or via
expert mode (direct torrc editing).

**Configurable options:**

| Option | Description |
|--------|-------------|
| `LongLivedPorts 1194,443` | Prefers stable relays for OpenVPN ports |
| `LearnCircuitBuildTimeout 0` | Fixed circuit timeout (more predictable) |
| `MaxCircuitDirtiness` | Max circuit lifetime before renewal (s) |
| `CircuitBuildTimeout` | Max circuit build time (s) |
| `NewCircuitPeriod` | How often new circuits are built (s) |
| `KeepalivePeriod` | Keepalive cells to maintain circuits across NAT |
| `NumEntryGuards` | Number of entry guard nodes |
| `GuardLifetime` | How long to keep guards |
| `AvoidDiskWrites 1` | Reduces disk writes |
| `SafeLogging 1` | Masks IPs in Tor logs |
| `ClientUseIPv6 0` | Disables IPv6 for Tor |
| `TestSocks 1` | Warns on local DNS leak via SOCKS |
| `ConnectionPadding 1` | Traffic analysis resistance (↑ bandwidth) |
| `ExcludeExitNodes` | Exclude exit nodes by country (e.g. `{us},{gb}`) |
| `StrictNodes` | Strict exclusions (may disconnect if no node available) |

**Expert mode:** editable text area showing the full torrc. Updates in real time as options change. Can be edited directly for advanced parameters.

**The page reflects the file.** On opening, options are read from the torrc (they used to show the GUI defaults). A line no option can represent (`ExcludeNodes`, `Bridge`, `ConnectionPadding 0`…) is **kept verbatim** when an option is changed. Before, touching a single option rewrote the whole text and erased those lines. Leaving the text area syncs the options with what was typed.

**Apply and restart** → checks the torrc against the daemon's rules (see *Tor Configuration*), writes `/etc/katakomba/torrc` + restarts the service.  
**Reset** → deletes the torrc + restarts with the daemon's minimal config.

> Mandatory parameters (`SocksPort`, `ControlPort`, `CookieAuthentication`, `DataDirectory`) are **enforced by the daemon on the command line** anyway, which overrides the file.


### Diagnostics and Log pages

**Diagnostics** runs `katakomba doctor` in one click, in the interface's language (`--json` output), and shows a verdict at the top ("Everything is in order", "2 problems to fix", "Reconnecting") then every check: routing, DNS, leaks, protected relays, real egress. **Copy the report** puts it on the clipboard, ready to paste. Nothing is modified, no password is asked.

**Log** shows the service's latest lines, refreshed live (pause button), one timestamp per line and warnings in colour. There is a **search** field, a **severity** filter (all, warnings and errors, errors only) and a button that **hides routine messages** (Tor control connections, certificate verification; hidden by default). **Export** saves the displayed lines to a text file.

---

## CLI `katakomba`

```bash
# Service control (requires root)
sudo katakomba start       # Start the daemon
sudo katakomba stop        # Stop the daemon
sudo katakomba restart     # Restart the daemon
sudo katakomba enable      # Enable autostart at boot
sudo katakomba disable     # Disable autostart

# Remote start: automatic stop after 5 min unless confirmed
sudo katakomba start --trial [MIN]
sudo katakomba confirm

# Configuration, without the interface (root or katakomba group)
katakomba provider list|add|remove|priority …
katakomba account list|add|remove …
katakomba exclude list|add|remove …
katakomba set [<setting> <value>]
katakomba backup export|restore <file.zip>

# Graphical interface
katakomba gui

# Help, in the system language
katakomba help

# Monitoring
katakomba status           # Full state: service, Tor, VPN, circuit, split DNS, public IP
katakomba doctor           # Invariant diagnostics — OK/WARN/KO verdict
katakomba logs [n]         # Last n lines of journal (default: 60)
katakomba follow           # Live logs (Ctrl+C to exit)
katakomba ip               # Current public IP

# Gateway (requires root, v4.13.0)
sudo katakomba blocage-permanent on|off|status   # set from boot, never lifted
sudo katakomba vsock on [PORT]|off|status        # status readable from the VM's host
sudo katakomba vsock restart on|off|secret [S]   # restart over vsock: open, removed, reserved to a secret
```


### `katakomba doctor` — diagnostics

Checks, in one command, the invariants that must hold when the connection is healthy. **Fully read-only and root-less**: no command modifies anything, no password prompt.

| Check | Failure it catches |
|-------|--------------------|
| Default route | points at the tunnel → routing loop |
| Guard protection | relays protected by the daemon missing from the routing table → Tor reaches its relays through the tunnel that depends on them (since v3.7.0, exclusion `/32` routes are no longer counted as guards) |
| Local networks | a directly-connected network overridden by a `via` route (scope-link trap) → segment access broken |
| Tunnel DNS | missing server, `~.` or `default-route` → public queries outside the tunnel |
| DNS query path | resolution too fast to be going through Tor → likely leak |
| Circuit quality | no measurement although one is expected → check to watch (one measurement per start, its age is no longer reported since v4.4.3) |
| Kill switch | enabled in the settings but not in place → traffic may leave during reconnections |
| Incoming connections | replies sent into the tunnel → a remote SSH session would be cut (v3.10.0) |
| systemd-networkd | active with `ManageForeignRoutes` or `ManageForeignRoutingPolicyRules` left on → each time networkd restarts, the tunnel is cut for up to 30 s while the daemon puts its routes back (warning, v3.13.0) |
| Exclusions towards the Internet | listed as a warning: that traffic leaves with your real address, and may have been added outside the interface |
| Internet egress | no answer through the tunnel, or a private address |

**Reconnection in progress.** When the daemon is deliberately rebuilding the tunnel (slow circuit replaced, OpenVPN restarted after a connectivity loss, full restart, refused account), the tunnel is missing for a few seconds by design. `doctor` then shows the reason instead of false KOs, postpones the tunnel checks and does **not** suggest a restart, which would interrupt the reconnection:

```
  [....] Tunnel                     reconnexion en cours depuis 3 s (circuit Tor trop lent, nouveau tirage)
  [--  ] Sortie Internet            reporté — le tunnel se reconnecte

  Reconnexion en cours (…) : les contrôles du tunnel sont reportés.
  C'est normal et passager : relancez « katakomba doctor » dans 30 s.
```

A tunnel still missing after 2 minutes is reported as a failure (KO), with the last known cause.

Exit code **0** when there is no KO, **1** otherwise, **2** while a reconnection is in progress and nothing else is blocking, **3** when the account running it may not read the daemon's status (neither in the `katakomba` or `katakomba-statut` group, nor root): nothing is broken, but nothing on the daemon side was checked (v3.12.0; it used to be a KO and code 1). Usable in a script, a scheduled job or a monitoring tool: give that account `sudo katakomba autoriser <user> --statut`.

---

## Daemon Internals

### Full startup sequence

```
1.  Clean up orphan iptables rules (from previous session)
2.  Set the kill switch (before Tor: nothing leaves unprotected, even during bootstrap)
3.  Start Tor as a subprocess (with torrc if present)
4.  Wait for Tor 100% bootstrap (240s timeout)
5.  Start the OpenVPN loop in a dedicated thread
6.  Start the monitoring loop in the main thread
```

### Tor management

Tor is launched directly as a subprocess (not via the system service):
```
tor --torrc-file /run/katakomba/torrc
    --SocksPort 9050  --ControlPort 9051  --CookieAuthentication 1
    --DataDirectory /var/lib/katakomba/tor_data  --Log notice stdout
    --User debian-tor
```

- **`--torrc-file`** points to a **validated copy** of the torrc (empty if absent or rejected), never to the file the `katakomba` group can modify.
- **Vital parameters come after it**, on the command line, which overrides the file for Tor. Verified: a torrc declaring other `ControlPort`, `DataDirectory` and `Log` values is ignored on those three. The daemon thus guarantees its ports, a log on stdout (which it parses) and a `DataDirectory` out of the group's reach.
- **`--User debian-tor`** (v3.7.0): Tor starts as root, then drops privileges. It parses data received from the network, and a flaw in its parser must not hand over the whole machine. The daemon gives `tor_data/` to `debian-tor` at every start. If that user is missing, Tor stays root and the journal says so.

If Tor crashes, it is automatically restarted (up to 5 times with a 15s delay).

### OpenVPN management

```
openvpn
  --config            /run/katakomba-vpn/openvpn.conf   ← validated copy of the .ovpn
  --auth-user-pass    /run/katakomba-vpn/auth.tmp
  --verb              3          ← required for the PUSH_REPLY in the output
  --ping              10
  --ping-exit         60
  --connect-timeout   60         ← extended because Tor circuits can be slow
  --connect-retry     1
  --connect-retry-max 1
  --socks-proxy       127.0.0.1 9050
  --dev tun-katakomba --dev-type tun   ← interface created by the daemon
  --ifconfig-noexec --route-noexec     ← the daemon sets address and routes
  --disable-dco --dns-updown disable
```

> **The route through Tor is written at the top of the `.ovpn` copy (v4.7.0).** OpenVPN does not apply to a `<connection>` block the options that come after it, and the command line comes after `--config`: with an `.ovpn` using `<connection>` blocks, `--socks-proxy` was ignored ("Option 'socks-proxy' … is ignored by previous <connection> blocks") and OpenVPN reached the server **without Tor**. With the kill switch on, the connection was refused; with it off, the VPN came up directly, the real address visible to the provider. The copy now starts with `socks-proxy 127.0.0.1 9050` and the connection timeouts, which apply to every block, and any line of the file that would contradict them is neutralised. On top of that, the `katakomba-vpn` account — OpenVPN, the WireGuard bridge, the API helpers — can reach the loopback interface only (`KATAKOMBA_VPN` chains), kill switch on or off. Checked against the real binary (`tests_noyau`).

> **OpenVPN runs with no privileges (v3.9.0).** It parses data received from the network (TLS, messages from the server): a flaw in it, or a malicious server, used to give away the whole machine, since it ran as root. It now starts directly as the `katakomba-vpn` system user, with no capability at all. The daemon creates the `tun-katakomba` interface for it, owned by that user, which is all OpenVPN needs to open it. OpenVPN no longer touches the network configuration: the daemon reads what the server pushed (`PUSH_REPLY`) and sets the address and the routes itself (see *Tunnel setup* below). The `.ovpn` copy has the directives that would need privileges commented out (`user`, `group`, `dev`, `mlock`…): Linux provider files often contain `user nobody`, which would make an unprivileged OpenVPN fail at startup. Paths in an `.ovpn` (`ca /path`…) are now read as `katakomba-vpn`, so root-only files are out of reach.
>
> Verified end to end on a real kernel, in an isolated network namespace, against a real OpenVPN server pushing a malicious route: OpenVPN with zero capabilities, tunnel up, real traffic through it, malicious route refused, reconnection on a recreated interface, everything removed on stop.

> **`--script-security 1` enforced, after `--config` (v3.6.4).** No `.ovpn` file needs scripts — the daemon applies the VPN DNS itself via `resolvectl`. Allowing script execution, on the other hand, lets anyone able to write an `.ovpn` (the `katakomba` group) have code executed **by the daemon, as root**, through a plain `up` directive.
>
> **v3.6.1 merely omitted the option — that was not enough.** An `.ovpn` can declare `script-security 2` itself, and OpenVPN honours it. It happened in production: a provider's `.ovpn` carried that line, absent from its reference configurations. The advertised protection was therefore not in force.
>
> Verified empirically, with a config containing `script-security 2` and an `up` directive:
>
> | Invocation | Result |
> |---|---|
> | `openvpn --config file.ovpn` | **code executed as root** |
> | `openvpn --config file.ovpn --script-security 1` | blocked |
>
> **Position is what makes it safe**: OpenVPN processes options in order and inlines the file where `--config` appears. An occurrence placed before it would be overridden by the file. Level 1 still allows OpenVPN's built-in executables, including `dns-updown`.
>
> The daemon also flags any `script-security` directive found in an `.ovpn`: it is now inert, but its presence is abnormal.
>
> OpenVPN's **built-in** executables remain allowed at level 1: on OpenVPN 2.6+, the native `/usr/libexec/openvpn/dns-updown` hook keeps working normally.

> **v3.7.0 — `--script-security 1` was not enough.** The `plugin /x.so` directive **loads a library, hence runs code, whatever that level**. Verified on OpenVPN 2.7.0: the library's constructor runs before any connection. Other directives do the same (`pkcs11-providers`, `providers`, `engine`) or write an arbitrary file as root (`log`, `status`, `writepid`…).
>
> The `.ovpn` therefore goes through an **allowlist** (`validation.py`) before every launch. A directive missing from the list gets the **file rejected**: the provider is skipped and the next one takes over. Script directives (`up`, `down`, `route-up`, `tls-verify`…) are rejected the same way. Disguised forms are covered: `--plugin`, `"plugin"`, `setenv opt plugin …`, a directive inside a `<connection>` block. The GUI applies the same rules when choosing an `.ovpn` and when importing a `.katakomba` backup.
>
> **Reading like OpenVPN (v3.13.0).** The check must split the file exactly as OpenVPN 2.7 does, otherwise what it takes for certificate data can be a directive. OpenVPN splits lines on `\n` only, reads them in 255-byte chunks, and leaves a `<ca>`… block on any line that **starts** with `</ca>`. Before v3.13.0, a `</ca>x` line, a data line over 255 bytes ending in `</ca>`, or a well-placed `\r` made OpenVPN read a directive that was never checked, `plugin` included. Such lines are now rejected. A fuzzer (`tests/test_fuzz.py`) checks the validation against a model of how OpenVPN reads, itself checked against the real binary (`tests_noyau/`).
>
> OpenVPN then reads a **copy** of what was checked (`/run/katakomba-vpn/openvpn.conf`), never the original file, which could change between the check and the read. The original is read **without following symlinks**. Otherwise a link to `/etc/shadow` would have had that file copied, line by line, into OpenVPN's error messages, hence into the journal. For the same reason, the daemon's messages never quote the content of a rejected line.
>
> `script-security N` in an `.ovpn` is still tolerated (no effect, flagged in the journal).

**Tunnel setup (v3.9.0):**
When OpenVPN reports `Initialization Sequence Completed`, the daemon reads the options the server pushed and sets up the tunnel itself, in this order:

1. **Tor guard routes**: static `/32` routes for all active Tor guard IPs via the original local gateway. Without them, Tor would try to reach its guards through the tunnel that depends on them, a loop that kills the connection. OpenVPN used to set its routes itself, so the daemon had to catch `net_addr_v4_add` in its output to get there first; there is no race any more.
2. **Address** (`ifconfig`, `topology subnet` or point-to-point), MTU, interface up.
3. **Exclusions**, via the original gateway.
4. **Pushed routes**, only if they go through the tunnel, then `0.0.0.0/1` and `128.0.0.0/1` into the tunnel. A pushed route via `net_gateway`, `remote_host` or any gateway outside the tunnel is **refused**: a malicious server could otherwise send traffic out through your normal connection and learn your real address. A pushed route overlapping your local network or an exclusion is ignored too. `redirect-gateway` is not needed: Katakomba always sends all traffic into the tunnel.

Between steps 3 and 4, the daemon sets up the **return path for incoming connections** (see below), so that not a single reply of an open SSH session goes into the tunnel.

Only OpenVPN's own messages are recognised, by their exact form at the start of the line: the text of a message sent by the server is copied verbatim into the output, and a keyword search let the server drive the daemon. When OpenVPN exits, the daemon deletes the interface (its address and routes go with it) and the exclusion routes, so Tor reaches its relays through the default route for the next connection. The tunnel carries IPv4 only: pushed IPv6 settings are ignored.

Guard routes are persisted in `/var/lib/katakomba/tor-routes.txt` and cleanly removed at shutdown.

**Routing removed by a third party (v3.12.1):** systemd-networkd, when it (re)starts (an update is enough), removes the routes, routing rules and addresses it did not set itself (`ManageForeignRoutes=` and `ManageForeignRoutingPolicyRules=`, on by default). Tor's entry relays then went into the tunnel that depends on them, and the tunnel cut itself off. Every 30 s, and on every connectivity failure, the daemon checks the routing table, not its own memory, and puts back whatever is missing, in this order: relay `/32` routes, exclusions, `0.0.0.0/1` and `128.0.0.0/1`, the return path for incoming connections, the address of the LAN sharing card. A `WARN` line in the journal says what was put back. To avoid even this few-second outage on a machine managed by networkd: `ManageForeignRoutes=no` and `ManageForeignRoutingPolicyRules=no` in `networkd.conf`, and the LAN sharing card declared `Unmanaged=yes`.

<a id="incoming-connections-v3100"></a>
**Incoming connections (v3.10.0):**
Without it, the reply to an incoming connection (SSH, web server…) would follow the `0/1` and `128/1` routes into the tunnel, and the session would drop. The daemon therefore:

1. **Marks incoming connections** (`mangle` table, chains `KATAKOMBA_RETOUR` on `PREROUTING` and `KATAKOMBA_RETOUR_OUT` on `OUTPUT`, a single bit `0x1000000` of the connection mark):
   - a packet received in the "original" direction of a connection, addressed to the machine, means the peer opened it. Connections coming from the tunnel itself (a provider's port forwarding) are excluded: their replies must go back into it;
   - a packet sent in the "reply" direction marks the connection too, so an SSH session opened **before** the rules gets its very next reply right, without waiting for a packet from the client.
     *(v4.15.1)* Only real replies (`--ctstate ESTABLISHED`), never related packets. When a virtual machine or a LAN sharing client routed through the machine sends a packet larger than the tunnel (WireGuard: MTU 1320) with DF set, the machine itself answers "fragmentation needed". The kernel attaches that ICMP to the client's connection, in the reply direction. It used to mark that connection, so the rest of the flow left through the original gateway, where the kill switch rejected it (TCP reset, UDP flow cut for as long as it lived). The ICMP errors of incoming connections keep the mark: it is set in `PREROUTING` and restored onto them. Reported by a user with libvirt VMs, with the mechanism and the fix; checked on a real kernel, with a control.
2. **Routes marked packets** with two rules: first the main table **without its routes of length 0 and 1** (`suppress_prefixlength 1`: default route, `0/1`, `128/1`), so local networks, exclusions and Tor relays still apply; then table `19265`, which holds only the original default route.
3. Sets `src_valid_mark` so that strict reverse-path filtering (`rp_filter=1`) does not drop the client's packets (restored when the tunnel goes down).

Connections the machine opens itself are never marked: they stay in the tunnel. Everything is removed when the tunnel goes down, and by the cleanup script and `repair_network.sh`. Without an original gateway, or if the kernel refuses a rule, the tunnel still comes up and the journal and `doctor` report the problem. Checked on a real kernel with a real OpenVPN, in an isolated network namespace, with strict reverse-path filtering: a session opened before the tunnel survives it, new incoming connections are accepted, the machine's own traffic to the same peer never leaves outside the tunnel.

**Tor outside the tunnel (v4.4.2):** `/32` routes can only come afterwards, because the daemon reads Tor's connections every 30 s. A connection to a new relay therefore went into the tunnel, which depends on Tor, and the `/32` route then cut it: it left through the network card while keeping the tunnel address as its source. Tor reported this as "Our IP address has changed". Two routing rules on Tor's user (`debian-tor`, priorities `30302` and `30303`) now choose the network card as soon as the connection opens, and so the right source too. Its connections get the return mark, so strict reverse path filtering, which does not know the user, accepts their replies. The machine's other users stay in the tunnel. The `/32` routes remain for connections already open, and as a fallback if these rules cannot be set. `katakomba doctor` shows the state of this protection and, since v4.8.0, also checks its effect: no Tor connection to a relay may leave from the tunnel address, or from an address that disappeared with a previous tunnel. Such a connection stays stuck on its source and stalls the circuits that use it. Relays are not shown.

Relay IPs come from the ControlPort (`GETINFO orconn-status`), with `ss` as fallback. **v3.7.0:** two reading bugs fixed. With a single connection, Tor answers on one line (`250-orconn-status=$FP~name CONNECTED`), a form that was not parsed. And a `552` error on the first line (relay missing from the consensus) was not recognized as the end of the reply: the read waited for the timeout (8 s, while OpenVPN installs its routes), then lost the whole list.

**Split DNS timing:**
VPN DNS is handled natively by the daemon: the servers pushed by the VPN (`PUSH_REPLY`, `dhcp-option DNS`) are parsed from the OpenVPN output and applied to the tunnel interface via `resolvectl` (no `update-resolv-conf` script needed). Split DNS is then applied **after** `Initialization Sequence Completed`; its systemd-resolved drop-in keeps priority for excluded domains.

**DNS robustness:**
- On startup the daemon checks that `resolvectl` exists and `systemd-resolved` is active — otherwise it warns clearly in the journal (without it, DNS resolution may fail or leak outside Tor).
- Every ~30 s it **re-verifies** that the tunnel interface's DNS config is still in place. If a third-party tool restarted `systemd-resolved` (which wipes the per-interface *runtime* config), it is **re-applied automatically**. In the normal case this is just a read: no rewrite, no needless `reload`.

  Since v3.6.1 the check covers **all three** attributes that were set (DNS servers, `~.` domain, `default-route`) instead of the servers alone.

  **v3.6.3 — three-state `default-route` reading.** The `resolvectl status` format varies with the systemd version: the `+DefaultRoute` flag on the `Protocols` line is present everywhere, but the `Default Route: yes` label **does not exist on systemd 255** (Ubuntu 24.04). The daemon only read the label, concluded the setting was missing and **reapplied DNS on every watchdog tick** — 19 times in 10 minutes on a healthy setup, with a `WARN` each time and a permanent `[KO]` in `doctor`.

  The reader now returns **three** states: set, cleared, or `None` when neither form is recognised. The caller tests `is False`, not `not …`: on `None` it **abstains** instead of concluding absence. That distinction is what stops the loop from returning if the format changes again; `doctor` then reports an explicit `WARN` rather than a `KO`. Reason: on an internal reconnect (`SIGUSR1`), OpenVPN 2.6+'s native `dns-updown` hook reinstalls the servers but not necessarily the rest — and without `~.` the tunnel interface stops being the default DNS destination, so public queries can go back out to the local DNS, outside the tunnel, with nothing to signal it.

**Connection sequence:**
When `Initialization Sequence Completed` is detected — including as `… With Errors`, emitted when a route or the interface could not be set. Up to v3.6.4 that variant contained "error" and fell into the error branch: the tunnel worked but was never declared up (no VPN DNS, no IPv6 block, no watchdog).
1. VPN DNS and split DNS applied
2. IPv6 blocking enabled (if configured)
3. LAN sharing started (if `lan_auto = true`)

### Sleep/wake hook

`/lib/systemd/system-sleep/katakomba-sleep` is called by the kernel on every sleep/wake event. On wake (`post`), it waits 3 seconds then runs `systemctl try-restart katakomba`: a deliberately stopped service stays stopped. This delay gives network interfaces time to reconnect before the daemon relaunches Tor.

---

## iptables Chains

The daemon creates **dedicated named chains** for clean teardown without interfering with other rules.

### Kill switch — `KATAKOMBA_KILL*` (v3.8.0)

Without it, every reconnection (slow circuit replaced, OpenVPN restart, full restart, account switch) left a window, from a few seconds to a few minutes, during which traffic left through your normal connection, with your real address.

While the service runs, outgoing traffic can only leave through:

| Allowed | Why |
|---|---|
| The tunnel (`tun-katakomba`) and loopback | Normal traffic. OpenVPN only talks to Tor on `127.0.0.1:9050`, and passes the VPN server's name to Tor unresolved |
| Tor itself, recognised by its user `debian-tor` | Reaches its relays without the daemon having to know them, bootstrap and full restarts included |
| Local networks: `10/8`, `172.16/12`, `192.168/16`, link-local, multicast, broadcast; `fe80::/10`, `fc00::/7`, `ff00::/8` | Printer, NAS, router, mDNS: this traffic does not leave the local network |
| The local DNS server (split DNS) and the excluded networks | Chosen by you to bypass the tunnel |
| DHCP lease renewal, IPv6 neighbour discovery | Otherwise the machine would lose its address |
| Replies to **incoming** connections (`--ctdir REPLY`) | An SSH session from the LAN or from an admin VPN survives. A plain `ESTABLISHED` would let an outgoing connection opened before the block keep going |

Everything else is rejected at once (TCP reset), so applications fail immediately instead of hanging. **DNS is rejected even towards the local network**, unless it goes to the configured local DNS server: the router would forward the queries to your ISP. The `_FWD` chains apply the same rules to forwarded traffic (virtual machines, containers), and the `KILL6` chains to IPv6.

**Lifecycle.**
- Set **before Tor starts**, all or nothing: the chains of an address family are set in one piece (`iptables-restore`), then hooked at the top of `OUTPUT` and `FORWARD`. If a rule is refused, nothing is hooked, the log says why, `katakomba doctor` reports a KO and the daemon tries again every 30 s.
- Kept through every reconnection and full restart.
- **Kept when the service restarts or exits on failure** *(v4.7.0)*: resume from sleep, upgrade, Tor failing to start, crash, emergency repair. The next service replaces the chains with its own, with no uncovered instant. Before v4.7.0, the normal connection came back at each of these exits until the next launch — 20 s every 4 minutes on a network that blocks Tor.
- **Checked again every 30 s** *(v4.7.0)*: if another tool flushed or reloaded the iptables rules, or inserted its own above (Docker in `FORWARD`), the kill switch is put back on top and the log says so.
- Lifted when the service stops (`katakomba stop`, *Disconnect*): your normal connection comes back. `repair_network.sh` lifts it too.

**Limits.**
- Between the machine booting and the service starting, nothing is set yet.
- A stop requested within the second that follows a crash (while systemd waits) leaves the kill switch set for up to 30 s: a safety net then lifts it. `sudo katakomba stop` always lifts it at once.
- With *Automatic reconnection* off, a dropped tunnel leaves the machine offline until you disconnect.
- Other VPNs on the machine keep working when their network is in a private range (WireGuard on `10.x`, for example). A Tailscale network (`100.64.0.0/10`) is blocked: turn the kill switch off if you need it.
- If your VPN provider pushes no DNS server, the system DNS (usually your router) is refused: no name resolves. The log says so; set a local DNS server (*Exclusions* page) or turn the kill switch off.
- It needs the `debian-tor` user, created by the `tor` package. Without it, the block could not let Tor through on its own: it is not set, and the log reports an error.

Turn it off in **Settings → Security → Block all traffic outside the tunnel** (`kill_switch` in `config.json`).

The rules were checked on a real kernel, in an isolated network namespace: direct Internet, DNS to the router and direct IPv6 blocked; tunnel, Tor, local network, local DNS, exclusions and link-local IPv6 allowed; everything removed on stop.

*(v4.11.0)* The tunnel allowed is Katakomba's own, `tun-katakomba`, no longer any `tun+` interface: another VPN's `tun0` on the machine let traffic out outside Tor.

### Incoming connections — `KATAKOMBA_RETOUR` / `KATAKOMBA_RETOUR_OUT` (mangle, v3.10.0)

Mark incoming connections so that their replies leave through the network card they arrived on, not through the tunnel; together with two routing rules (priorities `30300`, `30301`) and table `19265`. Set when the tunnel comes up, removed when it goes down. See [Incoming connections](#incoming-connections-v3100). *(v4.4.2)* Also mark Tor's connections, which leave through their own rules (priorities `30302`, `30303`).

### IPv6 blocking — `KATAKOMBA_KS6` / `KATAKOMBA_KS6_FWD`

```
OUTPUT/FORWARD:
RETURN  → lo
RETURN  → tunX
RETURN  → ESTABLISHED,RELATED
DROP    → everything else (IPv6)
```

Protects against IPv6 leaks when the VPN provider does not support it.

### LAN sharing — `KATAKOMBA_LAN_FWD` (FORWARD)

```
RETURN  → <lan_iface> → tun-katakomba
DROP    → <lan_iface> → everything else
DROP    → tun-katakomba → <lan_iface>, except replies (ESTABLISHED,RELATED)

NAT POSTROUTING: MASQUERADE source=<lan_subnet> out=tun-katakomba
```

*(v4.12.0)* Set up in one piece (`iptables-restore`) **before** routing is enabled, and re-checked every 30 s along with the kill switch: a reloaded firewall no longer removes it silently. If it cannot be set up, sharing is not enabled. The unconditional `ESTABLISHED,RELATED` rule that opened it is gone: a connection opened through the tunnel could have carried on through the network card. And the tunnel no longer opens anything towards the clients: the VPN provider could reach them. Checked on a real kernel, kill switch off: with the tunnel down, a client does not get out through the network card; a datagram written into the tunnel for a client does not reach it.

### Inbound through the tunnel — `KATAKOMBA_TUN_IN` / `KATAKOMBA_TUN_FWD` (INPUT, FORWARD, v4.12.0)

```
RETURN  → arrived on tun-katakomba, reply to something opened (ESTABLISHED,RELATED)
DROP    → arrived on tun-katakomba, everything else
```

The kill switch only filters what goes **out**. What came in through the tunnel was not filtered at all: the VPN provider — or another of its customers, if it does not isolate them — could reach the machine's services at the tunnel address (SSH, file sharing, web server…), and the machines it routes (LAN sharing, virtual machines). One service is enough to recognise the machine: an SSH key fingerprint, looked up in public Internet scans, gives its real address.

Same chains for IPv6 (`KATAKOMBA_TUN6_IN`, `KATAKOMBA_TUN6_FWD`). Set up before Tor, whether the kill switch is on or off, re-checked every 30 s, removed at stop; `katakomba doctor` reports a KO if they are missing. Checked on a real kernel, with a control: without them, a service of the machine answers through the tunnel; with them, it stays silent, and replies to what the machine opens come back.

### LAN sharing DNS — `KATAKOMBA_LAN_DNS` (nat, PREROUTING, v4.10.0)

```
DNAT    → <lan_iface>, to <lan_gateway>:53 (UDP and TCP) → VPN's DNS server
```

Rewritten in one piece (`iptables-restore`) when a reconnection brings another DNS server. `KATAKOMBA_RETOUR` lets these queries through unmarked: see [LAN Sharing](#lan-sharing).

### LAN sharing TCP segment size — `KATAKOMBA_LAN_MSS` (mangle, FORWARD, v4.15.0)

```
TCPMSS  → <lan_iface> to <tunnel>, TCP SYN announcing more than (tunnel MTU − 40) → set to (tunnel MTU − 40)
TCPMSS  → <tunnel> to <lan_iface>, same (the site's SYN-ACK)
```

Set in one piece before routing, re-checked every 30 s with the kill switch, and rewritten when the tunnel's name or MTU changes. See [LAN Sharing](#lan-sharing).

### WireGuard ports closed to the network — `KATAKOMBA_WG` / `KATAKOMBA_WG6` (raw, PREROUTING, v4.11.0)

```
RETURN  → arrived on lo (the WireGuard bridge)
DROP    → UDP to 51873, 51874 (interfaces tun-katakomba and tun-kksonde)
```

The kernel cannot bind a WireGuard interface to a single address: it listens on all of them. And WireGuard takes the source of any authenticated packet as its server's new address. Before v4.11.0, whoever holds the server key — the VPN provider — could write to the machine's real address (public address, server): during a reconnection the client answered it directly, and the kill switch let that answer to an "incoming" connection out; the tunnel then left the bridge, and so Tor. With the tunnel up, the same packet was enough to cut it: a way to search for the real address by trial and error. Behind a home router (NAT), the port was reachable from the local network only.

Everything else is dropped in the `raw` table, before connection tracking. Set up before Tor, whether the kill switch is on or off, removed at stop; `katakomba doctor` reports a KO if they are missing. **Re-checked every 30 s** *(v4.11.1)*, along with the kill switch: a firewall that reloads the `raw` table no longer removes them until the service restarts. Checked on a real kernel (`tests_noyau`): without them, the client answers from its real address; with them, the endpoint stays `127.0.0.1:51871`.

---

## Failover & Watchdog

### Reconnection: two causes, two responses

When the OpenVPN process exits, the daemon determines **the nature of the failure** before deciding (v3.6.1 behaviour):

| Detected cause | Response | Delay |
|----------------|----------|-------|
| **Credentials refused** (`AUTH_FAILED` or `SIGTERM[soft,auth-failure]`) | Account quarantined 15 min, then next account | 3 s |
| **Everything else** (network drop, TLS timeout, `ping-exit`) | **Same account**, up to `RECONNECT_MAX` (5) times | 15 s |
| Same account fails 5 times in a row | **Next provider** | 3 s |
| Every account refused, 1st pass | One more full pass | 60 s |
| Every account refused, 2nd pass | Give up → anti-inertia net → systemd relaunch | — |

The key point: **switching accounts only helps when the account is at fault.** All accounts of a provider share the same `.ovpn` file, hence the same server list — switching has no effect on a network outage or a server-side problem. Only switching *provider* does.

> **Before v3.6.1**, any disconnect triggered an account failover. A plain network drop burned through every account of the first provider (ten, in the observed case) then the next provider's in about thirty seconds (3 s apart), without the 15 s backoff ever coming into play: up to 65 rapid-fire authentication attempts during a sustained outage. The current logic makes 12, spaced 15 s apart — gentler on the provider, and far more likely to succeed since a network drop resolves on its own.

A fault affecting an entire provider (`.ovpn` not found) likewise skips straight to the next provider, without walking its accounts one by one.

### Failure detection

The watchdog takes stock every **9 seconds** (after a **30-second grace period** post-connection, cut short if the tunnel sends without receiving anything for 9 s: dead data channel).

*(v4.9.0)* **Received traffic counts as proof.** If the tunnel has received at least 2 KB since the last check, it is alive: no probe is sent. This threshold is well above what a dead tunnel still receives: a WireGuard keepalive is 32 bytes, and the replies to our own probes under 500. A probe is sent only when in doubt:

- a failure is already open: only a probe closes it;
- the channel is silent: the tunnel sends without receiving anything;
- at least 2 KB sent without as much received;
- nothing has been verified yet for this tunnel;
- idle tunnel: one routine probe at most every **5 minutes**. A failure that happens while idle shows up anyway as soon as traffic resumes.

Before, the probe went out every 9 s, about 800 connections an hour to two public resolvers, at a fixed rate. It was Katakomba's most recognisable signature, for the VPN provider as for Cloudflare and Quad9. A tunnel in use is no longer probed at all; an idle one gets 24 connections an hour at most.

*(v4.9.1)* **Dead channel: 9 s for real.** The counter did not restart from zero during silences: three unanswered packets, a minute apart, made a "dead channel". An idle machine logged 635 of them in one day, each followed by a probe. Before v4.9.0, the replies to the 9-second probes hid this. Now 6 s without any traffic reset it; a single empty tick is still tolerated, since a resent SYN doubles its delay at each attempt. A probe that takes more than 2 s to open its connection is logged ("sonde lente"): a slow-to-respond circuit passes it silently.

The probe itself:

1. `ip link show tunX` — does the interface exist?
2. TCP connections via `SO_BINDTODEVICE tunX` to `1.1.1.1:443` **and** `9.9.9.9:443`, opened **in parallel** (5 s timeout for both together) — does the tunnel actually route traffic? Two independent endpoints: a transient outage of one triggers nothing.

A failure is **confirmed 3 s later** (not at the next cycle, 9 s later). Two failures in a row trigger a **graduated recovery** (v3.7.0):

1. **Restart OpenVPN alone**, same account, on a fresh Tor circuit (`NEWNYM`), if the ControlPort reports Tor as healthy (`status/circuit-established=1`).
2. **Full restart** (`_full_restart()`: Tor and OpenVPN shutdown, `/32` route cleanup, relaunch) if Tor is not healthy, if connectivity is still missing after the light restart, or if the tunnel is not back **45 s** after it.

Before any recovery, the watchdog puts back routing a third party may have removed (see *Tunnel setup*): if something was missing, it checks again 3 s later without restarting anything. The light restart happens only **once per outage**: only verified connectivity ends the outage, neither the grace period nor a full restart. Each recovery opens a session with the provider, which limits simultaneous connections: the next one waits **30 s**, then 60, 120, 240, and at most **5 min** (v3.12.1). Since v3.13.0 this series survives the daemon being relaunched by systemd after an emergency repair (`/var/lib/katakomba/reprises.json`, forgotten after 15 min), and an incoming-connections return path that could not be put back is retried on every pass instead of waiting for the next tunnel.

> **v3.12.1.** The grace period counted as a success: after each light restart, the tunnel came back, looked healthy for 30 s, and the light restart was re-armed. On a machine where networkd had removed the relay routes, the watchdog restarted OpenVPN 130 times in two hours without ever moving to a full restart, and three accounts were refused for exhausted simultaneous connections.

> **Why.** Over five weeks of production, full restarts made up **83 % of downtime** (median 28 s) while Tor was fine: it was ready again 2 s after being relaunched. The tunnel was dead, not Tor. Time went into detection (two sequential 10 s checks, 9 s apart), a pointless Tor stop/start, and a fixed 6 s wait, now replaced by waiting for the SOCKS port to actually be released. The status socket exposes `light_restarts` next to `full_restarts`.

**Bounded system commands:** every call to `ip`, `iptables`, `resolvectl`, `pkill`… is interrupted after **30 s** (exit code 124). A stuck command — `xtables` lock held by another tool, silent D-Bus — no longer freezes the daemon until the systemd watchdog.

**Anti-inertia safety net:** the Tor/OpenVPN loops give up after a bounded number of attempts. If no VPN loop has been running for **2 minutes** (with auto-reconnect enabled), the daemon deliberately exits (`exit 1`): systemd relaunches it entirely (`Restart=on-failure`, unlimited attempts). No outage, however long, can leave the daemon permanently inert.

**systemd watchdog:** the monitoring loop sends `WATCHDOG=1` to systemd every ~3s (`sd_notify`, also while waiting for the Tor bootstrap). If the Python process itself freezes — deadlock, stuck syscall — the pings stop and systemd kills then relaunches the daemon after 90s (`WatchdogSec=90`). Complete survival chain: internal loops → anti-inertia net → systemd watchdog.

If connectivity returns after a restart, the counter resets.

### Automatic emergency repair

If **3 consecutive full restarts** all fail (`_full_restart_count`), the watchdog triggers `_emergency_repair()`:

```
1. Runs repair_network.sh --internal
   → cleans iptables (IPv6 + LAN), blocked OpenVPN routes, systemd-resolved DNS
   → does not touch the systemd service (the daemon stays in control)
2. sys.exit(1)
   → systemd detects the crash and automatically relaunches the daemon (Restart=on-failure)
```

**Typical log sequence during a total block:**
```
[WARN] Watchdog: no connectivity (1/2) …
[WARN] Watchdog: no connectivity (2/2) …
[ERROR] Watchdog: full restart (1/3) …
[WARN] Watchdog: no connectivity (1/2) …
[ERROR] Watchdog: full restart (2/3) …
[WARN] Watchdog: no connectivity (1/2) …
[ERROR] Watchdog: full restart (3/3) …
[ERROR] 3 failed restarts — running repair_network.sh …
[WARN]  Repair done — exiting for systemd relaunch.
← systemd automatically relaunches the daemon
```

### Tor circuit quality check

The Tor circuit is **drawn at random on every connection**, and its quality varies wildly (from ~100 KB/s to several MB/s). Right after the tunnel comes up, the daemon measures the circuit *through* the tunnel.

*(v4.9.0)* **Latency only, by default** (`circuit_max_ms` at 1500, `circuit_min_kbs` at 0): ten connection openings to `1.1.1.1:443`, a few KB, no DNS query. The throughput test downloaded 4.5 MB, and up to 9 MB per attempt, from `speed.cloudflare.com` at every start. The VPN provider saw that name right after each connection: a signature. It is still available: `katakomba set circuit-min-kbs 250` (or the Settings page). A configuration saved before v4.9.0 keeps its values, since the interface saves every key: run `katakomba set circuit-min-kbs 0` then `katakomba set circuit-max-ms 1500` to move to the new defaults.

With a throughput threshold:

```
Tunnel up → 5 s to settle → latency (v4.8.0) → measure throughput
   ├─ ≥ threshold  → circuit kept, no further measurement
   └─ < threshold  → SIGNAL NEWNYM  (forces a fresh circuit)
                     → OpenVPN reconnect (same provider/account)
                     → measure again … up to "maximum attempts"
                     → beyond that: circuit kept (never loops)
```

Two design points worth stating:

- **The measurement creates the demand it measures.** Passively reading interface counters would be uninterpretable: low throughput could mean "the link is slow" *or* "nothing is being requested". Here, a low result unambiguously means the circuit is bad.
- **`NEWNYM` is sent *before* reconnecting.** It does not change the circuit of an already-established connection — it guarantees the *next* connection gets a fresh one. Without it, `MaxCircuitDirtiness` would reuse the same circuit, hence the same slow relays.

**No continuous monitoring**: this test does not run in the background and costs nothing after connection.

*(v4.4.1)* **Once per daemon start**: once the check has concluded (enough throughput, measurement impossible or maximum attempts reached), later reconnections (drop, restart by the watchdog) no longer measure. Each measurement downloads 4.5 MB from a third party; with WireGuard, which changes server at every reconnection, it would otherwise repeat every time. **The watchdog does not conclude to an outage while measuring**: the measurement saturates the circuit, which can go silent for a few seconds without being dead. If the tunnel really dies, the measurement fails and stops after 75 s at most. *(v4.6.0)* `katakomba set circuit-recheck-min <minutes>` (or the Settings page) measures **every new circuit** again: after a reconnection or a watchdog restart, and when the WireGuard bridge reopens its connection through Tor under a tunnel that stays up. At most one measurement per interval (5 minutes minimum); `0`, the default, keeps a single measurement per start. Through Tor, a VPN travels inside a TCP stream: 2 MB samples spend most of their time ramping up and underestimate what a long transfer gets; a threshold above 250 KB/s rejects most circuits.

#### Latency and relative threshold (v4.8.0)

Throughput says nothing about response time: on 44 circuits measured by a fleet, throughput and latency had **no relationship** (correlation ≈ 0). A circuit taking 211 ms to open a connection delivered 257 KB/s, another at 673 ms delivered 852. The throughput criterion therefore let through circuits that are slow to respond, the ones that detour through a distant relay. That is what browsing feels.

- **Latency** (`circuit_max_ms`, `katakomba set circuit-max-ms <ms>`, 1500 by default since v4.9.0, 0 = no criterion): median of ten TCP connection openings through the tunnel, to `1.1.1.1:443` by its address (`9.9.9.9:443` if the first refuses), with no DNS query *(v4.9.0; before, `speed.cloudflare.com`)*. 1500 ms is above the fleet's worst circuit: only unusable circuits are rejected. Nothing is sent, and each connection is closed at once. It is measured **before** throughput: it costs a few KB, rejects a circuit without downloading the 4.5 MB, and is not inflated by the queues a download leaves full. It is measured and shown (`katakomba status`, `doctor`) even without a criterion. Fleet reference points, over 32 circuits: median 406 ms, 75% under 512 ms, 90% under 586 ms, worst 1,083 ms; circuits whose test download did not complete almost all had more than 450 ms.
- **Relative threshold** (`circuit_relative_pct`, `katakomba set circuit-relative-pct <N>`, 0 to 50, 0 by default): a circuit is replaced if it is among the worst N%, in throughput or latency, of those **this machine** has measured. A fixed threshold ages badly when the whole of Tor's speed shifts by 30% in two months; a relative threshold sets the redraw rate in advance and follows the machine's guard, which almost never changes. `circuit_min_kbs` and `circuit_max_ms` remain a floor and a ceiling: the relative threshold can only be stricter, so that a bad guard does not make everything acceptable. With this mode, set `circuit_min_kbs` as a safety floor (150 for example). The history (50 measurements at most, 60 days) is in `/var/lib/katakomba/circuits.json`; before 10 measurements, only the fixed thresholds apply. At one measurement per start this takes a few days, less with `circuit_recheck_min`.

Both criteria share `circuit_max_retries`. Rejecting the worst 30% costs on average 0.4 extra draws per connection on one criterion, more on two: keep the percentage modest.

#### How the measurement is taken (v3.6.3)

A single request measured **the cost of opening a connection**, not the circuit's capacity. Recorded under real conditions, the daemon's own measurement replayed three times in a row on a 9-hour-old circuit:

```
attempt 1 : 344 KB/s        ← opening the TCP/TLS stream through Tor
attempt 2 : 985 KB/s
attempt 3 : 979 KB/s
```

The first sample is 2.9x lower — on a fully mature circuit. Healthy circuits were therefore rejected, and startup stretched by minutes of pointless re-draws.

The measurement now works as follows:

1. **One 500 KB warm-up request, whose result is discarded.** It opens the Tor circuit's flow-control window.
2. **Two 2 MB samples**, keeping the **maximum**.

Three choices worth spelling out:

- **The maximum, not the average.** The question is "can this circuit go fast enough?". One good sample proves capacity; contention only drags measurements down, so an average would penalise a sound circuit that is momentarily busy.
- **Samples stay at 2 MB.** Counter-intuitive, but **shrinking them would skew the measurement**: each `curl` opens a fresh TCP connection, and a short transfer spends most of its life in slow-start. Measured here, after warm-up, on the same circuit:

  | Sample | Measured throughput |
  |---|---|
  | 500 KB | 383 KB/s |
  | 1 MB | 652 KB/s |
  | 2 MB | 1061 KB/s |
  | 5 MB | 1520 KB/s |

  Dropping to 500 KB would divide the reading by ~2.8 and reject healthy circuits — precisely the defect being fixed. The `circuit_min_kbs` threshold is calibrated on 2 MB.
- **A total time budget** (`_SPEED_BUDGET`, 75 s) bounds the whole thing. Without it, two salvos of slow requests would reach 165 s: the check would outlast the reconnection it is meant to decide.

Network footprint: **4.5 MB per tunnel brought up** (500 KB + 2 x 2 MB), against 2 MB before. The check runs once per connection.

Measured result, same tunnel: **981 and 982 KB/s in 5.3 s**, where the cold measurement gave 456 KB/s.

Real-world example:
```
[WARN] [circuit] Débit faible : 127 KB/s (~1.0 Mbps) < 250 KB/s — nouveau tirage (1/3) …
[OK  ] [tor] Nouveau circuit demandé (NEWNYM).
[WARN] Reconnexion sur un circuit Tor neuf …
[OK  ] [circuit] Débit OK : 568 KB/s (~4.5 Mbps).
```

### Failover logic

```
Provider 1, drawn account → another account of 1 → ... → Provider 2, drawn account → ...
All exhausted → back to start → give up after 5 attempts
```

### Account selection: random within each provider

Since v3.6.2, `random_account` (on by default) draws **the order in which accounts are tried at random** each time the daemon enters a provider:

```
[INFO] [provider] vpn-a : ordre des comptes tiré au hasard → 7 2 9 1 5 10 3 8 4 6
[INFO] Fournisseur : vpn-a  (compte 7)
```

**Provider order is never shuffled**: it stays the priority order of the list. Only the accounts *within* a provider are drawn, and the next provider is reached only once **all** of its accounts have been tried.

What gets drawn is a **complete order** (a permutation), not one account per attempt. The distinction matters: with an independent draw at every attempt, "all accounts exhausted" would be meaningless — the same account could come up ten times without ever covering the list.

Two benefits:

- **Usage spread.** Account 1 is no longer always the one connecting, which avoids hitting a single account's concurrent-connection limit.
- **Less correlation.** The provider sees a different Tor exit IP every time, but always the same account — that regularity is a pattern. The draw breaks it.

**Known trade-off:** an account with stale credentials produces an *intermittent* failure instead of being hit deterministically. That is why the drawn order is logged — without that line, an incident occurring on a given draw would be impossible to reconstruct. Turn off "Pick an account at random" (*Settings* page → *Connection*) to return to list order and make the incident deterministic.

> The draw only applies to **choosing** a fresh account: at startup and on a credentials refusal. A network drop still retries **the same** account — the logic in the table above is unchanged.

### Quarantine: a refused account is not a dead account

The provider sends a **bare `AUTH_FAILED`, with no reason**. That single message covers two opposite causes:

| Cause | Nature | Right response |
|-------|--------|----------------|
| Invalid password | Permanent | Stop using that account |
| Concurrent-connection limit reached | **Temporary** — someone else is connected | Retry later |

**The daemon cannot tell them apart.** Observed in production: an account returned `AUTH_FAILED` twice, then connected without incident a dozen times over the following days. The refusal was temporary.

The response is therefore a **quarantine, not an exclusion** (`AUTH_COOLDOWN`, 15 min):

```
[WARN] Compte 2 refusé (vpn-a) — mis en quarantaine 15 min (mot de passe
       invalide ou connexions simultanées épuisées).
[INFO] [provider] vpn-a : 1 compte(s) en quarantaine, essayé(s) en dernier → 2
```

The penalised account **moves to the back of the order without ever leaving the list**. Consequences:

- A merely busy account is no longer picked first, but is **still tried** if every other account fails too.
- A genuinely dead account sinks durably to the back: each new failure renews its quarantine.
- A successful connection **immediately clears** that account's quarantine — no point penalising it for another 15 min once it is free again.

**No more giving up on the first pass.** If every account of every provider is refused, the daemon waits `AUTH_PASS_DELAY` (60 s) and runs **one more full pass** (`AUTH_PASS_MAX` = 2) before handing back to systemd. Reason: "all busy at the same moment" is transient. Without that second pass the scenario ended in ~145 s of downtime and a full daemon restart — hence a fresh Tor bootstrap and new circuits to re-measure — for a cause that resolves on its own.

The state is inspectable:

```
katakomba doctor
  [WARN] Comptes en quarantaine     compte 2 (12 min) — essayés en dernier
```

> The final give-up message no longer blames credentials alone: it names both possible causes. The old wording pushed the diagnosis toward a wrong password when the more frequent cause is the connection quota.

### Clean shutdown (SIGTERM / SIGINT)

```
1. SIGTERM → OpenVPN
2. SIGTERM → Tor
3. Remove Tor /32 routes
4. Teardown LAN sharing + stop dnsmasq
5. Remove ip6tables chains
6. Remove split DNS drop-in
7. Remove the kill switch (your normal connection comes back)
8. Remove auth.tmp
```

---

## LAN Sharing

When LAN sharing is enabled:

1. Gateway IP assigned to the LAN interface (`ip addr add`)
2. `KATAKOMBA_LAN_FWD` chain, in one piece: blocks all LAN traffic not heading to the tunnel, and anything the tunnel would open towards the clients *(v4.12.0: set up before routing; without it, no sharing)*
3. IP routing enabled (`sysctl net.ipv4.ip_forward=1`)
4. NAT MASQUERADE so LAN traffic exits through the tunnel
5. dnsmasq in `--no-daemon` mode: DHCP in the subnet; clients receive the **gateway** as their DNS server *(v4.10.0)*
6. `KATAKOMBA_LAN_DNS` chain (nat): queries sent to the gateway are redirected to the VPN's DNS server *(v4.7.0)*, or `1.1.1.1` if it gives none, reached through the tunnel. Nothing listens on the gateway: dnsmasq does not serve DNS (`--port=0`)
7. `KATAKOMBA_LAN_MSS` chain (mangle): the TCP segment size (MSS) clients announce, and the one sites announce back to them, is reduced to what the tunnel carries *(v4.15.0, set before routing)*

If the tunnel drops, LAN traffic is blocked — no leak through the direct connection.

*(v4.15.0)* **Client TCP segments fit the tunnel.** The tunnel's MTU is lower than the clients' (WireGuard: 1320, against 1500 on the sharing card). Clients announce a 1460-byte MSS, and sites send segments that size, which the tunnel cannot carry. The gateway's "fragmentation needed" ICMP is lost on the way (VPN server, site), so the connection stalls on the first long reply: DNS, ping and small HTTP pages worked, HTTPS never did. The MSS is now set to the tunnel's real MTU minus 40, in both directions: the client's SYN, and the site's SYN-ACK, whose exit is the 1500-byte sharing card (`--clamp-mss-to-pmtu` alone would not fix it). A smaller MSS is left as is. If the chain cannot be set, sharing still starts and the error is logged; `katakomba doctor` reports a KO (*Shared TCP segments* line). Reported by a gateway user, with the fix they had set up locally; checked on a real kernel, with a control.

*(v4.10.0)* **Client DNS follows reconnections.** v4.7.0 handed clients the VPN's DNS server itself. At IVPN, that is the gateway of the server's subnet (`10.x.20.1`): it changes with every server. After a reconnection, clients kept the old one until their lease renewed (up to 12 h) and resolved nothing, without a single error in the log, because the "interface unchanged" rule skipped any update. They now receive the gateway, which does not change; only the redirection follows the VPN's DNS ("DNS du VPN changé (a → b)" in the log). If `conntrack` is installed, ongoing translations to the old server are cleared. Inbound-connection return (`KATAKOMBA_RETOUR`) exempts these queries: it runs before the redirection and would have sent them to the original gateway. Clients plugged in before the update keep the old DNS until their lease renews: reconnect them.

The rules in steps 3 and 4 hard-code the **tunnel interface name**. Since the `.ovpn` files use `dev tun` (first free device), that name can change when the tunnel is rebuilt. Since v3.6.1 the daemon compares the remembered interface against the current one and **rebuilds the rules** when they differ (logging a `WARN`): without this they pointed at nothing and LAN traffic fell through to the final `DROP` rule — a total, silent outage until the service was restarted.

---

## Split DNS — Local Domains

Lets you reach services on your local network with a custom domain name **while the VPN is active**.

### Why it is needed

Without split DNS, OpenVPN's `redirect-gateway def1` routes all traffic through the tunnel — including packets to your local DNS server, which becomes unreachable.

With split DNS:
- `.local` → your local DNS (`192.168.50.10`)
- Everything else → VPN DNS through Tor

### Configuration

**In the interface's Exclusions page:**

1. Enter the local DNS server IP
2. Add local domains (e.g. `.local`, `.home`)
3. Add the DNS subnet to excluded IPs (e.g. `192.168.50.0/24`) — **critical step**
4. Save + Restart

The daemon automatically generates:

```ini
# /etc/systemd/resolved.conf.d/katakomba-split.conf
[Resolve]
DNS=192.168.50.10
Domains=~local
```

### Verification

```bash
resolvectl status            # see routed domains
dig server.local             # must resolve via 192.168.50.10
katakomba status               # shows "Split DNS: active (→ 192.168.50.10)"
```

---

## Tor Configuration (torrc)

`install.sh` installs `/etc/katakomba/torrc` with the default values (never overwriting an existing file), and the interface's **Tor** page lets you edit it. If absent, Tor starts with the minimal built-in arguments.

**Allowlist (v3.7.0).** Tor reads the torrc at startup, as root, while the `katakomba` group can write it. And `ClientTransportPlugin x exec /path` in it launches a program. Only known options without side effects are therefore accepted: circuit, guard and node settings, padding, `UseBridges`/`Bridge` without a pluggable transport… Rejected include `ClientTransportPlugin`, `Log` (and its `l` abbreviation), `%include`, `PidFile`, `HiddenServiceDir`, and lines continued with `\`. A rejected torrc is **ignored as a whole**: Tor starts with the base configuration and the journal lists the offending lines. The GUI refuses to save such a file.

### Mandatory parameters (always present)

```ini
SocksPort 9050
ControlPort 9051
CookieAuthentication 1
DataDirectory /var/lib/katakomba/tor_data
```

(Enforced on the command line anyway, which overrides the file.)

### Default values (long, stable circuits)

```ini
LongLivedPorts 1194,443
LearnCircuitBuildTimeout 0
MaxCircuitDirtiness 3600
CircuitBuildTimeout 60
NewCircuitPeriod 60
KeepalivePeriod 60
NumEntryGuards 3
GuardLifetime 2 months
AvoidDiskWrites 1
SafeLogging 1
ClientUseIPv6 0
TestSocks 1
```

For enhanced anonymity, enable e.g. `ConnectionPadding 1` and
`ExcludeExitNodes {us},{gb},{ca},{au},{nz}` — every option can be adjusted
in the Tor page or in expert mode.

### Reset

The **Reset** button deletes the torrc file. On the next service start, Tor runs with minimal parameters and no external config file.

---

## Automatic Network Repair

`repair_network.sh` is the emergency recovery script. It can be triggered in **three ways**:

| Trigger | Mode | Behavior |
|---------|------|----------|
| GUI "Repair Network" button | manual | Stops service, cleans everything, prompts to restart |
| `sudo bash repair_network.sh` | manual CLI | Same as GUI button |
| Watchdog (3 failed restarts) | automatic | `--internal`: cleans without `systemctl stop`, then `sys.exit(1)` for systemd relaunch |

**What the script cleans:**

1. Residual OpenVPN and Tor processes **of this program**, recognized by their command line (never `pkill -x`, which would kill another VPN or Tor Browser)
2. ip6tables chains `KATAKOMBA_KS6` / `KATAKOMBA_KS6_FWD` (IPv6 blocking)
3. iptables chains `KATAKOMBA_LAN_FWD`, `KATAKOMBA_LAN_DNS` (nat) and `KATAKOMBA_LAN_MSS` (mangle), the sharing dnsmasq, and the matching `MASQUERADE` NAT rule
4. systemd-resolved DNS — `resolvectl revert` on `tun0` and `tun1`, drop-in removal, `systemd-resolved` restart
5. Tor relay `/32` routes, read from `tor-routes.txt` — otherwise traffic to those IPs would keep bypassing the tunnel after the repair
6. Blocked OpenVPN def1 routes (`0.0.0.0/1`, `128.0.0.0/1`, `default`) on `tun0` and `tun1`
7. Final connectivity check (`ip route get 1.1.1.1`, `getent ahosts`)

> Item 3, item 5 and the extension to `tun1` date from v3.6.1: the script previously left orphaned `/32` routes and a NAT rule behind, and only handled `tun0` even though the `.ovpn` files use `dev tun`.

---

## config.json Format

`/etc/katakomba/config.json` — mode `660 root:katakomba`.

```json
{
  "providers": [
    {
      "name": "ProtonVPN",
      "ovpn_file": "providers/ProtonVPN/server.ovpn",
      "accounts": [
        { "u": "dXNlcm5hbWU=", "p": "cGFzc3dvcmQ=" }
      ],
      "wireguard": [
        { "conf": "providers/ProtonVPN/nl-free-153.conf" }
      ],
      "transports": ["openvpn", "wireguard"],
      "wg_auto": { "service": "ivpn", "countries": ["NL", "CH"], "reserved_accounts": false }
    }
  ],
  "auto_reconnect": true,
  "random_account": true,
  "transports": ["wireguard", "openvpn"],
  "kill_switch": true,
  "block_ipv6": true,
  "excluded_ips": ["192.168.1.0/24", "192.168.50.0/24"],
  "excluded_domains": [".local"],
  "local_dns": "192.168.50.10",
  "circuit_check": true,
  "circuit_min_kbs": 0,
  "circuit_max_retries": 3,
  "lan_iface": "",
  "lan_gateway": "10.0.0.1",
  "lan_subnet": "10.0.0.0/24",
  "lan_dhcp": true,
  "lan_auto": false,
  "autostart": false
}
```

| Key | Type | Description |
|-----|------|-------------|
| `providers[].ovpn_file` | string | Path relative to the install directory |
| `providers[].accounts[].u` | string | Base64-encoded username |
| `providers[].accounts[].p` | string | Base64-encoded password |
| `providers[].wireguard[].conf` | string | WireGuard file, relative to the install directory (v4.0.0) |
| `providers[].wg_auto` | object | Optional: managed WireGuard, `service` `ivpn` (v4.2.0) or `mullvad` (v4.3.0); `countries`: server countries (empty: all; "Europe" in the interface or the console fills in the list); `reserved_accounts`: win a slot back when every account is full |
| `providers[].transports` | list | Optional: this provider's own order, same values as `transports`, which it overrides for that provider (v4.1.0) |
| `transports` | list | Transports tried for each provider, in order: `["wireguard", "openvpn"]` (default), the reverse, or just one (v4.0.0) |
| `excluded_ips` | list | CIDRs/IPs routed via local gateway |
| `excluded_domains` | list | Domains routed to local DNS |
| `local_dns` | string | Local DNS server IP |
| `kill_switch` | bool | Block all traffic outside the tunnel while the service runs (see [Kill switch](#kill-switch--katakomba_kill-v380)) |
| `primary_retry_min` | int | On a fallback, minutes between two tests of the first WireGuard stage (default 30, 5 minimum, 0 = never) (v4.5.0) |
| `random_account` | bool | Account order drawn at random within each provider (provider order stays the list's priority) |
| `circuit_check` | bool | Measure throughput on connect + re-draw if the circuit is slow |
| `circuit_min_kbs` | int | Threshold in KB/s (250 ≈ 2 Mbps; 0 = no throughput test, the default since v4.9.0) |
| `circuit_max_ms` | int | Maximum median latency to open a connection, in ms (100 to 10000; 0 = no criterion; 1500 by default since v4.9.0) (v4.8.0) |
| `circuit_relative_pct` | int | Replace the worst N% of the circuits measured by this machine (0 to 50; 0 = fixed thresholds only, the default) (v4.8.0) |
| `circuit_max_retries` | int | Max re-draws before keeping the circuit |
| `circuit_recheck_min` | int | Measure every new circuit again, at most once per this many minutes (5 minimum); `0` = once per start, the default (v4.6.0) |
| `providers[].random_account` | bool | Optional: this provider's own account order, overriding `random_account` (v4.6.0) |

### Managed provider, deployed by script

*(stable since v4.5.0)* A playbook can write a managed provider directly; this format will not change without a migration:

```json
{
  "name": "mullvad",
  "ovpn_file": "",
  "wireguard": [],
  "accounts": [{ "u": "<base64 of the account number>", "p": "" }],
  "wg_auto": { "service": "mullvad", "countries": ["NL", "DE"], "reserved_accounts": true }
}
```

`u` holds the account number, in base64; `p` is empty for Mullvad, and holds the OpenVPN password for IVPN if its OpenVPN stage is used. With `"random_account": false`, accounts are tried in list order: a playbook puts each PC's preferred account first, so a fleet avoids trying full accounts one after the other. Set on the provider *(v4.6.0)*, it overrides the general setting for that provider only: Mullvad in order, IVPN at random, on the same PC.

---

## Tests

The project is covered by a suite of **1174 tests** (`unittest`, no external dependency):

```bash
bash run-tests.sh                      # everything
bash run-tests.sh -v                   # test by test
bash run-tests.sh tests.test_openvpn   # one module
```

**The suite never touches the system.** `iptables`, `ip`, `resolvectl`, `systemctl`, `curl`, `openvpn`, `wg` and `tor` are intercepted and recorded instead of executed: the tests assert *which commands would have been run*, with which arguments and in which order. The suite is therefore safe to run on the production machine with the tunnel up. `run-tests.sh` takes a network fingerprint before and after to prove it, and `tests/test_safety.py` prevents a future test from bypassing that rule.

What is covered, beyond the happy paths:

| Area | Example cases |
|------|---------------|
| Excluded routes | IPv6 rejected, directly-connected network skipped (scope-link trap), CIDR normalisation |
| ControlPort | microdesc (8-field) *and* ns (9-field) consensus, single connection for N queries, 32-relay cap |
| DNS | servers / `~.` domain / default-route checked separately, abstain when state is unreadable |
| Firewall | `DROP` always the last rule, refusal to flush the uplink, rebuild when the tunnel is renamed |
| Circuit quality | exact threshold, retry cap, stale thread must not kill the next tunnel |
| Reconnection | credentials refused vs network drop, bounded attempt count |
| Security | `auth.tmp` 0400 owned by `katakomba-vpn` even under a permissive umask and never written through a symlink, `plugin` and the like rejected in an `.ovpn`, `exec` rejected in a torrc, no file content copied to the journal, no credentials in the status socket, import path-traversal guard |
| Console | same refusals as the interface, credentials never accepted as an argument, files `660` for the group, backup export `600` |
| Incoming connections | rules set before the tunnel's routes, all-or-nothing, removed at teardown, connections from the tunnel excluded |
| Hardening & releases | unit restrictions, only the needed rights, actions pinned by hash, tag matching the code version, reproducible build settings |
| Packages | headless package without GUI dependencies, both variants replacing each other without stopping or erasing anything |
| Consistency | version identical in `constants.py` and both READMEs, `--script-security 1` enforced **after** `--config` |

Several tests also exercise the system **read-only** to validate parsers against reality rather than a frozen sample (`/proc/net/dev` layout, `resolvectl status` output).

**Fuzzing (v3.13.0):** `tests/test_fuzz.py` feeds thousands of booby-trapped inputs, with fixed seeds and no dependency, to everything a third party can write: `.ovpn`, options pushed by the VPN server, torrc, settings. The core rule: an accepted `.ovpn` must contain, **read the way OpenVPN reads it**, no directive outside the allowlist. That is how the flaws fixed in v3.13.0 were found (block end, 255-byte lines, and a server-pushed `tun-mtu ²` that raised an exception).

**The bridge, seen from the outside (v4.17.0):** `tests/test_pont_contrat.py` starts `pont_wg.py` the way the daemon starts it, and only looks at what leaves on the network (a fake SOCKS5 proxy, fake Proton, IVPN and Mullvad servers written from the formats, not from the bridge) and at its log. It checks the contract the daemon relies on: options, the lines it reads (“Écoute UDP”, “Connecté”, “Échec”, “Connexion perdue”), connection on the first packet, a retry delay that doubles from 1 s up to 30 s and goes back to 1 s, packets taken only from the WireGuard port, immediate stop on SIGTERM. Any other implementation of the bridge can be tested with the same suite: `KATAKOMBA_PONT=/path/to/bridge bash run-tests.sh tests.test_pont_contrat`. The fuzzer also feeds the bridge what a Tor exit relay could send back: TunSafe and TLS frames, HTTP and VMess replies, udp-over-tcp, SOCKS replies. The bridge must raise only the errors it catches, and return what a model of the format returns. Neither suite found a fault in the bridge.

**Real-kernel checks (v3.13.0):** `tests_noyau/` runs the real daemon in a fresh network namespace (`unshare`), never the machine's own, against a second namespace playing the router and the Internet. These are real routes, real iptables rules and real connections: routing removed by systemd-networkd and put back, an SSH session surviving the tunnel (strict reverse-path filtering included), the kill switch (what is rejected, what gets through, only Tor allowed), IPv6 blocking. The fuzzer's reading model is checked there against the real OpenVPN binary. The CI runs them as root on every push; locally, without root:

```bash
bash tests_noyau/lancer.sh -v
```

**Static analysis (v3.12.2):** the CI also checks what the tests do not see. [ShellCheck](https://github.com/koalaman/shellcheck) checks the bash scripts, which run as root. [Ruff](https://github.com/astral-sh/ruff) looks for unknown names and dead imports or variables (rules in `ruff.toml`: bugs, not style). [zizmor](https://github.com/zizmorcore/zizmor) audits the workflows, which sign the published releases. Ruff and zizmor are pinned by version and by hash (`outils/analyse.txt`, `pip --require-hashes`), and Dependabot waits a week before proposing a new action version. Locally:

```bash
python3 -m venv /tmp/outils && /tmp/outils/bin/pip install --require-hashes --only-binary :all: -r outils/analyse.txt
/tmp/outils/bin/ruff check . && git ls-files -z '*.sh' | xargs -0 shellcheck
```

---

## Translations

The source text is **French**: strings marked `_()` in the code are the French text. Other languages live in `po/<language>.po`, read directly by `i18n.py`: nothing to compile, nothing generated at install time, no dependency (neither `gettext` nor `msgfmt`).

```bash
python3 outils/traductions.py mettre-a-jour   # after changing a text in the code
python3 outils/traductions.py verifier        # missing entries, mismatched {fields} (exit 1)
```

`mettre-a-jour` regenerates `po/katakomba.pot` and adds new, empty texts to the catalogues; an untranslated text shows in English, then in French. The tests fail while a catalogue is incomplete, a translation loses a `{field}`, or a visible text is hard-coded without `_()`.

**Adding a language:** add its code to `i18n.LANGUES` (with its name in that language), then create `po/<code>.po` from `po/katakomba.pot`, filling in `Language` and `Plural-Forms` in the header. polkit prompts (`polkit/org.katakomba.policy`) and the launcher description (`Comment[…]`) are translated separately.

**Reviews welcome:** the English, Spanish, German, Italian and Portuguese translations were made from French, without review by native speakers. A fix goes straight into that language's `.po`.

---

## Security

**VPN credentials:** stored as base64 in `config.json`. This is obfuscation, **not encryption**. The file is mode `660 root:katakomba`, inside a `2770 root:katakomba` directory.

**Kill switch:** as long as the service is not stopped, nothing leaves outside the tunnel except Tor and the local network — reconnections, restarts and failure exits included *(v4.7.0)*. With the [permanent kill switch](#permanent-kill-switch) *(v4.13.0)*, also with the service stopped and from machine boot (see [Kill switch](#kill-switch--katakomba_kill-v380)).

**Inbound through the tunnel *(v4.12.0)*:** nothing new comes in through the tunnel, kill switch on or off. Only replies to what the machine, or a LAN sharing client, opened get through: the VPN provider reaches neither the machine's services nor those it routes.

**Outgoing traffic (v4.9.0):** what Katakomba itself sends on the network, and who sees it. No telemetry, no update check, and the interface only talks to the daemon, over a local socket.

| Traffic | Seen by | When |
|---|---|---|
| Tor to its entry relay and the directories | ISP, local network | All the time |
| Connection to the VPN server, through Tor | Tor exit node, provider | All the time |
| Mullvad or IVPN API, through Tor, certificate verified, no User-Agent | Exit node (encrypted), provider | Managed WireGuard: opening a slot, the key every week, the server list every 7 days |
| Return probe handshake | Provider | In fallback mode only, every 30 min |
| Watchdog probe: TCP to `1.1.1.1:443`, `9.9.9.9:443`, nothing sent | Provider, Cloudflare, Quad9 | Only when in doubt; when idle, every 5 min at most |
| Circuit latency: ten TCP connections to `1.1.1.1:443` | Provider, Cloudflare | Once per daemon start |
| Throughput test, `speed.cloudflare.com` (4.5 MB) | Provider, Cloudflare | Only if `circuit_min_kbs` > 0 |
| `katakomba status`, `ip`, `doctor`: `api.ipify.org`; `doctor`: one DNS query | Provider, ipify | On request, through the tunnel only |

Since v4.9.0, Katakomba itself no longer sends anything outside Tor. `doctor` compared the tunnel's resolver with the network card's: that query went in the clear to the ISP. `status` and `ip` asked for the public address even without a tunnel, and so with the real address if the kill switch was off. Internet exclusions you add do leave outside the tunnel, by choice.

**auth.tmp:** created directly as mode `400`, owned by `katakomba-vpn` (never exposed to the umask; no group rights since v3.12.0, OpenVPN warned about them at every connection), just before launching OpenVPN, in `/run/katakomba-vpn` (root and OpenVPN only), never through a symlink; deleted when OpenVPN exits.

**OpenVPN without privileges (v3.9.0):** OpenVPN runs as `katakomba-vpn`, with no capability; the daemon sets the address and routes, and refuses any pushed route that would leave the tunnel (see *Tunnel setup*).

**torrc:** mode `660 root:katakomba`, checked against an allowlist before every Tor start.

**Service hardening (v3.11.0):** the daemon keeps only the root rights it needs (networking, switching users), sees a read-only file system outside its own folders, a single device and a filtered set of system calls (see *Installation*, step 5).

**Release integrity (v3.11.0):** packages built by the CI, reproducible, with `SHA256SUMS` and a signed provenance attestation (see [Verify a download](#verify-a-download)).

**Console run as root (v3.10.0):** on a server, configuration commands are often run with `sudo`, inside directories the `katakomba` group can modify. No write follows a symbolic link (`O_NOFOLLOW`, temporary file created with `O_EXCL`, atomic rename), and a backup export never copies a link planted in `providers/`.

**Scope of the `katakomba` group:** this group exists so the GUI can run **without root**. In exchange, it grants write access to files the daemon consumes as root (`config.json`, `torrc`, `providers/*.ovpn`). v3.7.0 closes the known paths by which this group could get root:

| Path | Fix |
|---|---|
| Daemon code in the user's clone | deployed to `/opt/katakomba`, owned by root |
| `plugin`, `providers`, `engine`… in an `.ovpn` | allowlist, validated copy read by OpenVPN |
| `ClientTransportPlugin … exec` in the torrc | allowlist, validated copy; Tor runs as `debian-tor` |
| Symlink in place of `auth.tmp` or the routes file | daemon files in `/run` and `/var/lib` (root only), `O_EXCL \| O_NOFOLLOW` writes |
| `install_dir` read by `katakomba gui` | fixed path `/opt/katakomba` |
| OpenVPN running as root (v3.9.0) | runs as `katakomba-vpn` with no capability; root-only files referenced by an `.ovpn` are out of reach |

**v3.8.1: the daemon no longer trusts `config.json`.** Any program running under a member account can edit it, and importing a backup replaces it. Every value the daemon uses is now checked again on its side, with the same functions as the interface and the backup import (`validation.py`):

| Value | Risk | Check |
|---|---|---|
| `excluded_ips` | Four `/2` ranges, more specific than the tunnel's routes, sent the whole Internet outside the tunnel, with your real address; the kill switch let them through | Towards the Internet, at most a `/16`; private ranges unrestricted; `doctor` lists the public exclusions |
| `local_dns`, `excluded_domains` | Written as root into systemd-resolved's configuration: a line break added any setting | An IP address, a strict domain-name syntax |
| `ovpn_file` | Any file of the machine read as root | `providers/<provider>/<file>` only |
| `lan_iface` | Addresses of `lo`, `docker0`, `wg0`… flushed | Same filter as the interface; the interface must exist |

Also in v3.8.1: DNS servers pushed by the VPN whose route does not go through the tunnel are ignored (a malicious server could announce your router), and the status socket is readable by the `katakomba` group only (`0660`), since it exposes your Tor guards.

**Read-only status (v3.12.0):** the `katakomba` group can also rewrite the configuration, kill switch included, so giving it to a monitoring tool gave away far more than reading. A second socket, `/run/katakomba-statut.sock`, serves the same JSON (and nothing else: it accepts no command) to the `katakomba-statut` group, which has no right on `/etc/katakomba`. The interface and the first socket are unchanged.

The group remains sensitive — it reads the VPN credentials and picks the servers —: only add trusted accounts.

**polkit rule:** group members start, stop and restart `katakomba.service` **without a password**, and nothing more: from a local, active session, for this service, for these three verbs. Enabling autostart, repairing the network or touching any other service always asks for the administrator password. Stopping the service lifts the kill switch and gives back the normal connection, by design: a program running in your session can therefore disconnect you, and the interface notifies any stop you did not ask for. The group could already change everything the service reads at startup; now it can also choose when it starts. To go back to a password on every connection, delete `/usr/share/polkit-1/rules.d/50-katakomba.rules` (polkit reloads it immediately).

**`.ovpn` scripts:** execution of scripts declared in an `.ovpn` is disabled, and an `.ovpn` containing one is rejected before launch — remove the directive, the daemon handles DNS itself.

**Tor as proxy:** the VPN server sees a Tor exit node IP, never your real IP. Your ISP sees that you use Tor, but does not know you are using a VPN or what destination you are reaching.

---

## Getting Started

1. **Download your VPN provider's** OpenVPN configuration (`.ovpn` file or `.zip` archive), preferably **TCP**. Keep only the servers you want.
2. **Install the package**: `sudo apt install ./katakomba_<version>_all.deb` (on a server: see [Server Without a Screen](#server-without-a-screen)).
3. **Open "Katakomba"** from the applications menu. On first launch a **wizard** guides you through three screens:
   - **Provider**: a name and the downloaded file, adapted automatically;
   - **Credentials**: OpenVPN username and password (with many providers, different from the website login);
   - **Connection**: save, start, and live progress up to "✓ Connected".

The first connection takes 1 to 3 minutes while Tor joins its network. After that, the service connects by itself when the computer starts.

**Good to know before starting**
- **Speed**: Tor + VPN gives a few Mbps, fine for browsing, less so for HD video.
- **Provider**: it must offer OpenVPN over **TCP**, since Tor only carries TCP. Tested: iVPN, ProtonVPN.
- **Protection during an outage**: the kill switch, on by default, keeps traffic from leaving through your normal connection while the tunnel is down, reconnections included. Disconnecting gives you your normal connection back.
- **Advanced mode** (main menu ☰): exclusions, local DNS, LAN sharing, Tor and circuit-quality settings. Not needed for everyday use.

**Check**: `katakomba status` (state) and `katakomba doctor` (full diagnostics, no root).

---

## Uninstallation

**Installed from the package:**
```bash
sudo apt remove katakomba     # removes the program, keeps your settings
sudo apt purge  katakomba     # also erases settings, providers and accounts
# katakomba-headless: same commands with that name
```

**Installed from source:**
```bash
sudo katakomba uninstall              # keeps your settings
sudo katakomba uninstall --purge      # erases everything
```

Either way, the network cleanup (firewall rules, DNS) runs before removal. The system `tor` service, disabled at install time, is not re-enabled automatically: `sudo systemctl enable --now tor` if you need it.
