# mtcap

Capture traffic from a MikroTik router and inspect it on your Linux workstation. `mtcap` controls the RouterOS sniffer over API-SSL, receives its TZSP stream and saves ordinary PCAP files. Open a capture in Wireshark, read it in the terminal, or compare it with routing and bridge state from the router.

[Quick start](#quick-start) · [Operator guide / Руководство на русском](docs/operator-guide.ru.md) · [CLI reference and presets](docs/reference.md)

![mtcap showing the four stages of a DHCP exchange, an IPv4 fragmentation-needed message and an IPv6 Packet Too Big message](docs/screenshots/capture.png)

*Terminal replay of a synthetic capture. All four DHCP messages carry transaction ID `0x2a`. The display filter also shows the IPv4 and IPv6 path MTU messages.*

## Quick start

Build from the repository root with Rust 1.85 or newer, `pkg-config` and the OpenSSL development headers. On the workstation, install `ip`, `dumpcap` and `tshark`, and give your account permission to capture with `dumpcap`. Wireshark is optional.

```sh
cargo build --release --locked
install -Dm755 target/release/mtcap ~/.local/bin/mtcap
mtcap doctor --check-deps
```

With `~/.local/bin` on your `PATH`, register the router using a host name or IP covered by its API-SSL certificate. The default port is 8729. The router account needs the `api`, `read`, `write`, `sniff` and `test` policies for managed capture. For a private CA, set `ca_file` in the device profile before connecting.

```sh
mtcap add home router.example.net operator     # substitute your router and user
mtcap home dns -t 30 --tshark                  # 30-second capture, terminal view
mtcap report                                   # summary of the latest saved capture
```

Reproduce the lookup during those 30 seconds. The PCAP and its JSON metadata are written under `~/captures/`. Ctrl-C ends the capture early. API-SSL protects router login and control traffic. Use a protected link for TZSP, which carries packet data over unencrypted UDP.

### Try the sample offline

The [13-frame sample capture](docs/examples/lab.pcap) comes from the project's PCAP test fixture. With `tshark` installed, run these commands from the repository root to reproduce the examples without a router.

```sh
mtcap show docs/examples/lab.pcap -Y 'dhcp || icmp || icmpv6'
mtcap doctor docs/examples/lab.pcap --json
mtcap report docs/examples/lab.pcap
```

## Pick a workflow

| What you want to know | Command | What to look for |
| --- | --- | --- |
| Which DHCP messages reached this point? | `mtcap doctor trace.pcap --json` | Transaction IDs and frame numbers for Discover, Offer, Request and ACK |
| Which connections use this host or translated address? | `mtcap flows home --ip 192.0.2.42` | Original and reply endpoints, connection marks and candidate routes |
| Does this access port belong to its PVID? | `mtcap l2 home` | Effective VLAN membership, bridge port state and offload |
| What did the receiver see during this capture? | `mtcap report trace.pcap` | TCP observations, DNS replies, ICMP errors and receiver counters where available |
| Can I share a summary? | `mtcap captures export trace.pcap markdown` | Aggregate counts without addresses, DNS names or packet payload |

### Interactive workspace

Use a terminal with TShark installed. Start with the bundled capture, then try a saved file or a configured profile.

```sh
mtcap tui --demo
mtcap tui --pcap docs/examples/lab.pcap
mtcap tui
mtcap tui home
mtcap tui --legacy
```

Press Ctrl+P to find a router, select an interface with panel 2 and press `c` to configure capture. Space freezes the preview while recording continues. Press `f` for a local display filter, `v` for the byte view, Ctrl+O to switch back and `s` to stop recording. Use `:sessions` to check background jobs. Concurrent captures require distinct TZSP source IPv4 addresses. The original numbered menu is available through `--legacy`.

![DEMO running in a PTY with a selected DNS packet and its bytes](docs/screenshots/tui-packets.png)

[Operator walkthrough](docs/tui.ru.md) · [Keyboard reference](docs/tui-keybindings.ru.md) · [Example settings](docs/tui.example.toml) · [Architecture and tests](docs/tui-architecture.md) · [Design research](docs/ui-research.ru.md)

### Read the evidence

![Excerpt of the report for the same capture, showing ICMP errors, a suspected TCP retransmission and a DNS query without an observed reply](docs/screenshots/report.png)

The sample has five TCP packets and one suspected retransmission. The DNS query has no visible answer. To locate a fault, compare the relevant frames at another capture point. FastTrack, hardware offload and capture filters all affect what one point can see.

## Operations and recovery

By default, a managed capture stops after ten minutes. Before changing the sniffer, `mtcap` saves its settings and verifies a watchdog on the router. If the client disappears, the watchdog stops streaming. Use `mtcap stop home` on the original workstation under the same account to restore the saved settings.

Firewall and route changes start with a dry run. Review the object ID and proposed state before applying. See the [change workflow](docs/reference.md#changing-the-router) for health checks, rollback and the behavior of `del`.

## Documentation

- [Руководство оператора](docs/operator-guide.ru.md) — настройка TLS, первый захват, разбор DHCP и маршрутизации, хранение, восстановление и диагностика ошибок.
- [CLI reference](docs/reference.md) — capture options, filter presets, device profiles, multi-router capture, JSON output and verification commands.
- [MIT license](LICENSE).
