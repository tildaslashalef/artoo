# ARTOO (R2D2)

**My opinionated CLI for my own home lab**: one Proxmox VE host, one UniFi
gateway, a Cloudflare zone and a tailnet. It encodes my stack, my defaults
and my taste, and it is published because the approach may be useful to
others. If your lab looks like mine, use it as is; if not, **fork it and
adapt it**: the design is documented in detail so that this is practical.

Like R2-D2, the small droid that fixes things while bigger systems argue.

```console
artoo status                               # the whole lab on one screen
artoo vm new naboo --role web              # a ready guest: address, names, SSH
artoo svc add grafana naboo:3000           # https://grafana.apps.lab.example.com
artoo cf tunnel route add grafana grafana  # https://grafana.example.com
```

## Is this for you?

artoo assumes this stack:

| You need | Used for |
| --- | --- |
| **Proxmox VE 9**, one node | guests, templates, storage; an API token, and root SSH for the template snippet and `host top` |
| **A UniFi gateway** with UniFi Network 10.6+ (Integration API) | DHCP reservations and DNS records; **`vm new` requires it** |
| **Ubuntu 26.04** cloud image (pinned in artoo) | every guest and template |
| **mkcert** (or your own CA) | trusted HTTPS to the Proxmox and UniFi APIs |
| **A macOS or Linux** workstation | where artoo, its secrets and your SSH key live |
| **A Cloudflare zone** (optional) | the edge's wildcard certificate, the tunnel, public records |
| **Tailscale** (optional) | the subnet router for remote access |

There is no support for LXC containers, clusters, or other gateways or DNS
providers. If you run something else (OPNsense, Pi-hole, another
hypervisor), read artoo as a reference design to fork.

## Install

Download the archive for your platform (macOS or Linux, arm64 or x86-64)
and `SHA256SUMS` from the
[latest release](https://github.com/tildaslashalef/artoo/releases/latest),
then check it, unpack it and move `artoo` onto your `PATH`:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
tar -xzf artoo-*.tar.gz
xattr -d com.apple.quarantine artoo-*/artoo   # macOS, after a browser download: the binaries are not signed
```

`artoo update` later replaces it with a verified newer release. To build it
yourself, see [Build](#build). Then follow
[docs/QUICKSTART.md](docs/QUICKSTART.md), from preparing Proxmox and UniFi
to a first guest.

## Every write is a plan first

artoo reads the current state, validates, shows a redacted plan, asks,
sends once, and verifies the result. `-n` stops after the plan (shortened
here):

```console
$ artoo vm new hoth -n
Plan · Create guest hoth (208)
  Target    Proxmox (node pve)
  Change    VM             (none) → 208 hoth, full clone of ubuntu-2604 (9000)
            size           (none) → 2 vCPU, 2.0 GiB RAM, 20 GiB disk (small)
            address        (none) → 192.168.1.208/24 via 192.168.1.1 (static)
            client record  (none) → hoth, Fixed IP 192.168.1.208 on UniFi (the VM's MAC)
            DNS record     (none) → hoth.lab.example.com → 192.168.1.208 on UniFi
            …
  Impact    A new VM on Proxmox; its client record and an A record on UniFi
  Recovery  artoo vm rm hoth

Dry run: nothing was sent.
```

- `-y` skips only the prompt, never the checks. Deleting, rolling back or
  force-stopping asks you to type the target's name.
- Writes are never retried. A timeout whose outcome is unclear is
  reported as unknown, with the command that checks it.
- **Never public.** The Proxmox host and the gateway can never get a
  public name, route or tunnel, by name or by address. artoo works this
  out from your config and has no override.
- **Secrets** live in the macOS Keychain, the Linux Secret Service or a
  0600 file. They are never printed, logged or accepted as arguments,
  and TLS is always verified.

## What it does

| Guests | |
| --- | --- |
| Create one, ready to log in to | `vm new`, `vm verify` |
| Log in, copy files, take a lost device's SSH key off every guest | `vm ssh`, `vm cp`, `vm ssh-config`, `vm keys rm` |
| Resize, snapshot, rename or remove it, with every record of it | `vm set`, `vm disk grow`, `vm snap`, `vm rename`, `vm rm` |
| Patch one or all, and reboot only those that ask for it | `vm upgrade --all`, `vm reboot --pending` |
| Firewall one off from the rest of the LAN | `vm fence` |

| Names and access | |
| --- | --- |
| Give a service an HTTPS name on the LAN, through a Caddy edge VM | `edge setup`, `svc add` |
| Publish chosen services through a Cloudflare Tunnel, and nothing else | `cf tunnel route add`, `cf dns` |
| Reach the lab from away through a Tailscale subnet router | `router setup`, `ts …` |
| Drive the gateway through UniFi's Integration API | `gw …`, `dns …` |

| Health | |
| --- | --- |
| See the whole lab, then what is wrong with it | `status`, `doctor`, `host health` |
| Find what keeps the host busy, now or over the last hours | `host top`, `host top --since 1h` |
| Collect metrics and logs, with alerts on your phone | `watch setup`, `watch enroll` |
| Look up past internet outages | `gw wans log` |
| See which guests are backed up, and which are not | `backup status`, `backup add` |
| Move artoo's own setup to another machine | `config export`, `config import` |

This is `artoo status`, shortened, with made-up values:

```console
Proxmox
  CPU  3.1% of 16 threads, load 0.42 0.51 0.60
  RAM  18.4 GiB / 64.0 GiB (28.8%)  ███░░░░░░░

Guests
  3 running, 0 stopped, 1 template
  VMID  NAME    STATUS           CPU  MEMORY                       UPTIME  ADDRESS
   200  bespin  ● running  2.2% of 1  457.4 MiB / 1.9 GiB (23.5%)  6d 21h  192.168.1.200
   202  scarif  ● running  3.8% of 2  1.2 GiB / 3.8 GiB (31.6%)    6d 21h  192.168.1.202
   203  naboo   ● running  0.8% of 4  670.2 MiB / 7.7 GiB (8.7%)    2d 4h  192.168.1.203

UniFi
  WANs  Internet 1 ● online (active); no outages in 24h

Edge (bespin)
  ✓ all 11 checks ok

Services
  2 ok: grafana, ntfy
```

artoo is scriptable and agent-friendly: stable exit codes, `-o json` with a
versioned envelope, help generated from the command table, and completion
for fish, bash and zsh. [docs/GUIDE.md](docs/GUIDE.md) is written so an AI
agent can operate a lab safely with it. It is native Zig using only the
standard library, in one binary.

## Coding agents on guests with Rex

[Rex](https://www.superlogical.com/rex) by
[Superlogical](https://www.superlogical.com) is a terminal and multiplexer
whose server runs on the guest, so a session, and the agent working in it,
outlives the connection. It is how I run coding agents in the lab: each one
works on its own guest, and I attach when I want to watch or take over.
artoo installs Rex, the agents (Claude Code, pi and Antigravity) and your
own agent profile; you sign in to each agent yourself. Reboots and Rex
restarts skip a guest whose agent is busy.

```sh
artoo vm new hoth --rex       # a new guest with Rex ('artoo rex setup hoth' for an existing one)
artoo rex hosts sync          # add every Rex guest to the workstation's Rex hosts
artoo rex status hoth         # what is installed, and the agents at work
artoo rex restart hoth        # move to the installed version after 'vm upgrade'
```

Channels, permissions and profiles are in [docs/SPEC.md](docs/SPEC.md) §18.

## Personal preferences baked in

Some choices are simply mine. Change them in a fork:

- **The guest home configuration is my own**: fish, starship, tmux, Vim, a
  Gruvbox theme, a few helper functions and the Ghostty terminfo. Edit
  [src/guest/payload/](src/guest/payload/), `make install`, then
  `artoo template build ubuntu-2604`.
- **The guest baseline**: key-only SSH, no root login, sudo with a
  generated password, daily security updates and never an automatic reboot.
- **Post-quantum SSH only.** New guests refuse the older key exchanges.
  OpenSSH 8.5 or newer connects; some other SSH clients, mobile apps among
  them, cannot.
- Curated Star Wars and Middle-earth guest names, with each guest's
  purpose in a `role-…` tag.
- The watchdog stack (VictoriaMetrics, Loki, Grafana, ntfy), its pinned
  versions, the dashboard and the alert rules.

## Build

It needs Zig 0.17.

```console
make            # debug build
make test       # tests, zig fmt --check, Linux cross-builds, leak check
make install    # ReleaseSafe → ~/.local/bin/artoo, plus fish completion
make hooks      # the commit-msg hook contributors use
```

## Documents

| | |
| --- | --- |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | from zero to a first guest |
| [docs/GUIDE.md](docs/GUIDE.md) | operating a lab with artoo, by task |
| [docs/SPEC.md](docs/SPEC.md) | what artoo does: commands, output, safety, every subsystem |
| [docs/API.md](docs/API.md) | the UniFi, Proxmox, GitHub and Tailscale API facts artoo relies on |

## Contributing

artoo is built for one lab, and this repository takes no issues or pull
requests. If it almost fits yours, fork it: [AGENTS.md](AGENTS.md) has the
rules the code follows, for you or your coding agent,
[docs/RELEASING.md](docs/RELEASING.md) the release procedure, and `make
test` runs the whole suite offline.

## License

[MIT](LICENSE)
