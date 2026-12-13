# mtcap command reference

[Project overview and quick start](../README.md) · [Руководство оператора](operator-guide.ru.md)

## Requirements

- RouterOS 6.43+ with the `api-ssl` service configured with a server certificate and reachable (`/ip service`), a user with
  `api`, `read`, `write`, `sniff` and `test` policies
- `dumpcap` (package `wireshark-cli`) and membership in the `wireshark` group
- `wireshark` for the graphical view, or `tshark` for the terminal
- optional: `fzf` for the menus; passwords are remembered in the desktop keyring (`secret-tool`)
  or, without one, in a file encrypted with `systemd-creds`
- Rust 1.85+, pkg-config and OpenSSL development files to build

No firewall rule is needed on the computer: the stream is read from the interface with `dumpcap`,
before the host firewall sees it.

## Install

```sh
cargo build --release --locked
install -Dm755 target/release/mtcap ~/.local/bin/mtcap
mtcap add home router.example.net operator
```

## Usage

```sh
mtcap                          # menus: device, filter, router interface
mtcap home dns                 # device and preset by name
mtcap home web -i bridge       # only one router interface
mtcap home all --ip 192.168.88.50          # everything one host does
mtcap home web --ip laptop                 # the same by name: a DHCP lease or [hosts]
mtcap hosts home               # who is on the network: address, name, MAC, state
mtcap home tcp-problems --ip 192.168.88.50 -t 60
mtcap home dns --tshark        # terminal view even if Wireshark is installed
mtcap report                   # summary of the capture just made
mtcap stop home                # after a crash: stop the sniffer, restore its settings
```

| Option | Meaning |
|---|---|
| `-i`, `--interface <name>` | only this router interface; `?` picks from a list |
| `--ip <addr\|name>` | only packets from or to this address; a host name, or a unique part of it, works too |
| `--port <list>` | these TCP/UDP ports instead of the preset's |
| `--proto <list>` | these IP protocols instead of the preset's: `tcp`, `udp`, `icmp`, `ospf`, … |
| `--headers`, `--full` | headers only; whole packets |
| `-t`, `--time <seconds>` | stop after this long; default 600, `0` for no limit |
| `-w`, `--write <file>` | save here instead of `~/captures/` |
| `--no-save` | do not save |
| `--tshark`, `--no-view` | terminal view; no view at all |
| `-Y`, `--filter <filter>` | show only what this Wireshark display filter matches, on top of the preset's; works in `mtcap show` too |
| `--raw` | in the terminal, `tshark`'s own lines instead of the compact layout |
| `--wide` | in the terminal, do not cut lines to the window width |
| `--no-names` | in the terminal, addresses instead of host names |
| `--takeover` | take over an unmanaged running sniffer |
| `--override-cpu` | override the preflight CPU threshold |
| `--max-bytes N`, `--max-rate N` | total PCAP bytes and receiver-side outer bytes/s (defaults 256 MiB and 16 MiB/s) |
| `--rotate-bytes N` | start the next segment before the next record crosses this size; a single frame always stays together |

### Terminal display

Terminal replay and live view use the same compact layout. DNS questions and their answers appear together with the elapsed time. Repeated consecutive lines have a count. DHCP leases and the config's `[hosts]` section supply host names.

Use `mtcap listen <source-ip> [preset]` to receive an existing TZSP stream. Configure its destination on the sender first. This mode leaves sniffer management to the sender.

## Hosts

`mtcap hosts [device]` lists the hosts of the network as the router sees them. Nothing is scanned:
it is the router's ARP table and DHCP leases put together, with names from the leases and from
`[hosts]` in the config.

```console
$ mtcap hosts home
address          name                     mac                interface        state
192.168.88.1     home                     -                  -                this router
192.168.88.2     nas                      AA:BB:CC:00:00:02  bridge           online
192.168.88.23    laptop                   AA:BB:CC:00:00:17  bridge           online
192.168.88.40    -                        AA:BB:CC:00:00:28  bridge           seen
192.168.88.51    tv                       AA:BB:CC:00:00:33  -                offline
```

`online` answered the router lately, `seen` is still in its ARP table, `offline` is known only
from a lease or the config. A name or a unique substring can be used with `--ip`.

## Connections, marks and routing tables

Use `mtcap flows home --ip laptop` or `mtcap conns home --port 443`. The output includes original and reply endpoints, NAT and FastTrack flags where available, mangle rules in router order, routing rules, VRFs and candidate gateways. Conflicting rules and equal-cost routes remain visible. The `--ip` and `--port` filters include both conntrack tuples. Directional `--src` and `--dst` refer to the original tuple. Candidate route lookups cover the original destination and the reply source, which can differ under destination NAT. Rule predicates, chain traversal and per-packet ECMP selection can affect the actual path. Unsupported RouterOS menus and unavailable observations appear under `unknown`. ROS6 uses routing marks and older policy menus. IPv6 availability depends on the router release and enabled packages.

## Network and L2 diagnostics

```sh
mtcap doctor --check-deps
mtcap doctor home --dst 192.0.2.42
mtcap doctor home --src 192.0.2.1 --dst 192.0.2.42 --probe
mtcap doctor trace.pcap --json
mtcap doctor trace.pcap --src 192.0.2.1 --dst 192.0.2.42 --json  # both directions
mtcap l2 home
```

Device diagnostics read interface counters, link negotiation, neighbors and matching route candidates. An explicit probe sends three ICMP echoes from the router. File diagnostics group DHCP stages by transaction ID and TCP flags by stream, with frame numbers and PMTU evidence. Address filters narrow visibility, including broadcast discovery. L2 diagnostics read bridge ports, effective VLAN membership, PVID, STP monitor, FDB, discovery and offload status. A PVID mismatch is a candidate for inspection.

## Changing the router

Changes default to a dry run. Use `--apply` to execute and confirm, or `--apply --yes` for unattended use.

```sh
mtcap home dhcp make laptop                # keep the address the host has now (static lease)
mtcap home dhcp make laptop 192.168.88.50  # keep another one; the host moves at its next request
mtcap home dhcp free laptop                # back to the pool

mtcap home fw                              # filter rules, numbered, with packet counters
mtcap home fw forward                      # one chain; nat, mangle and raw work like fw
mtcap home fw add chain=forward src-address=tv dst-address=203.0.113.0/24 action=drop place-before=12
mtcap home fw off 14                       # also: on, del

mtcap home route                           # routes, numbered
mtcap home route check 8.8.8.8             # candidate routes in each table
mtcap home route add 10.20.0.0/16 192.168.88.254 routing-table=main distance=2
mtcap home route del 31

mtcap home run ip address print            # any RouterOS API command
mtcap home run ip dns static add name=nas.lan address=192.168.88.5
```

Host names work in `src-address`, `dst-address` and `dhcp make`. Numbers come from the listing
and are looked up again at the moment of the change, when the rule itself is shown for
confirmation. What mtcap adds gets the comment `mtcap` unless `--comment` gives another.

Firewall and route changes accept a stable RouterOS ID such as `'*A'`. The client re-reads the selected object after confirmation. New entries start disabled. Enabling or disabling arms a session-specific scheduler rollback. The client checks a fresh API connection and every requested `--health <IP>` before it releases the rollback. Ambiguous replies retain the rollback. The `del` command disables the selected rule or route. Use `on` to restore it. DHCP actions use confirmation and raw `run` is an explicit API escape hatch without a scheduled rollback.

## Countries and owners

`mtcap geoip` downloads two free databases (about 18 MB) into `~/.local/share/mtcap/geoip/`.
With them the terminal view gets a `where` column, and `mtcap conns` names
the far end: country code and the owner of the address block. Lookups are local; no address
leaves the computer. Run `mtcap geoip` again to refresh them, they are reissued monthly. The
country is where the block is registered, which for large networks is not where the server is.

IP geolocation by [DB-IP](https://db-ip.com), licensed under CC BY 4.0.

## How the filters work

There are two of them, and they are not interchangeable.

| | Router filter | View filter |
|---|---|---|
| Where | `/tool sniffer filter-*` on the router | Wireshark or `tshark` display filter |
| Decides | what is sent to you at all | what is shown of it |
| Can be changed later | no: what was not captured is gone | yes, at any time |

The saved file holds everything the router sent, not only what the view filter let through.

On the router, several values of one property mean "any of them", and different properties narrow
each other: ports `80,443,53` on interface `bridge` from address `192.168.88.50`. There is no way to
say "port 53 **or** ICMP". The preset and the command line simply add up, and `--port` or `--proto`
replace the preset's own.

## Presets

A preset is a router filter plus a view filter. The built-in ones capture a little more than their
name says, as far as RouterOS allows: the DNS lookup before a web request, the ICMP error behind a
stalled TCP connection. That is usually where the cause is.

| Preset | Router sends | View shows |
|---|---|---|
| `all` | everything, headers only | everything |
| `dns`, `dns-errors` | port 53 | DNS; failed lookups only |
| `dhcp` | ports 67, 68 | DHCP |
| `arp` | MAC protocol `arp` | ARP |
| `icmp` | ICMP, ICMPv6 | ping and ICMP errors |
| `web` | ports 80, 443, 8080, 53 | HTTP requests, TLS handshakes and alerts, DNS, resets |
| `tcp-problems` | TCP and ICMP | retransmissions, zero windows, resets, ICMP errors |
| `syn` | TCP and ICMP | new connections, resets, ICMP errors |
| `bgp` | port 179 | BGP, resets |
| `ospf` | protocol `ospf` | OSPF |
| `tunnels` | ports 500, 4500, 51820, 13231 | WireGuard, IKE |
| `gre-esp` | protocols `gre`, `ipsec-esp` | GRE, ESP |
| `broadcast` | everything, headers only | broadcast and multicast |

To investigate one device, prefer `all --ip <address>`: its whole traffic is small, and it keeps
the DNS and ICMP that explain a failure. Narrow by protocol in the view, not on the router.

`mtcap add` preserves existing comments and presets. It serializes concurrent additions and
replaces the configuration atomically with an owner-only file (mode `0600`). A new mtcap
configuration directory is created with mode `0700`. If `config.toml` is a symlink to an
existing file, mtcap updates that file and preserves the link.

Device names are used in local file paths. Use a single nonempty name without slashes,
backslashes or control characters. The names `.` and `..` are reserved.
Spaces, dots within names, and non-ASCII characters are supported.

Your own presets go into `~/.config/mtcap/config.toml`:

```toml
[[preset]]
name = "printer"
about = "everything to and from the printer"
display = "ip.addr == 192.168.88.50"
router = { filter-ip-address = "192.168.88.50/32" }
```

Names for hosts with static addresses go there too:

```toml
[hosts]
"192.168.88.2" = "nas"
```

`router` takes any `/tool sniffer` property. In Wireshark the presets also appear as buttons on the
filter toolbar (profile `mtcap`).

## Saved captures and reports

Every capture is saved as `~/captures/<device>-<preset>-<time>.pcap`, with a `.json` next to it
that records the device, the router filter and the interface. Empty captures are not kept.

A `.pcap` file is binary: do not `cat` it. `mtcap show [file] [preset]` prints a saved capture in
the terminal the way a live one looks, the latest one by default; a preset filters the view, and
`mtcap show | less -R` pages through a long one. Wireshark and `tshark -r` open the same files.

### Reports, library and terminal menu

```sh
mtcap report trace.pcap --json
mtcap tui
mtcap captures search dns
mtcap captures tag ~/captures/trace.pcap incident vlan
mtcap captures export ~/captures/trace.pcap markdown
mtcap captures open ~/captures/trace.pcap
mtcap captures prune 30 10737418240       # preview retention and quota
mtcap multi dns branch-a branch-b -t 60
mtcap correlate ~/captures/multi-SESSION/combined.pcapng --json  # use the path printed by multi
```

Report aggregation reads tshark output one row at a time. It counts overlapping TCP retransmission flags once per frame, tracks IPv4/IPv6 conversations, ICMP errors and DNS replies observed in the capture. Short-window full-frame fingerprint matches are candidates for duplicate observation. Repeated transmissions alone do not localize loss. Conversation and DNS trackers have bounded cardinality. A saturated DNS tracker reports a lower bound. Counts for additional conversation keys are grouped together. The library export contains aggregate metrics suitable for sharing without addresses, DNS names, tags or payload.

See the [TUI guide](tui.ru.md) for the Ratatui workspace, demo and offline reader. The legacy menu (`mtcap tui --legacy`) uses configured device and preset profiles. Its built-in picker accepts a numbered shortcut or text to filter the list. Press Enter on a single match or type `/` to show all choices. With fzf installed, type to filter and use the arrow keys and Enter to select. Capture runs in a separate process. Multi-router sessions require distinct TZSP source IPv4 addresses. PCAPNG interface names identify the configured routers. All points use arrival times from the same receiver clock. Transport jitter and clock error are unknown. Correlation compares interfaces within each PCAPNG section. Interface IDs from different sections have no shared identity. Correlation compares TCP sequence and payload fingerprints across points and flags tuple changes that may include NAT.

Structured reports, flows, doctor, L2, capture listings and correlation support `--json` with `schema_version: 1`. Exit status 0 indicates command success, 1 indicates an operation failure and 2 indicates an option parsing error. Generate shell completions with `mtcap completions bash` (also `zsh` and `fish`).

## Safeguards

- Unfiltered capture defaults to headers. The default time limit is ten minutes. Capture starts below 80% CPU and stops after two consecutive samples at or above 90%.
- A private local session snapshot and a router scheduler lock identify the owner. Arming and verifying the watchdog precedes sniffer changes. If heartbeats stop, the scheduler stops the sniffer and switches streaming off after about two minutes. It retains ownership until recovery. Run `mtcap stop <device>` from the owning account to restore the snapshot after a crash. Legacy snapshots without an owner require manual inspection.
- Managed capture/state directories use mode 0700. Newly created captures, JSON metadata and snapshots use 0600. Existing output files are protected against overwrite. PCAP can contain sensitive traffic, including application credentials. API TLS protects the control connection. TZSP payload travels unencrypted over UDP. Use a protected network or tunnel.
- Receiver rate limits stop capture on excessive input. The receiver queues up to 128 frames. IPv4 reassembly retains up to 64 datagrams, 128 fragments per datagram and 1 MiB of fragment payload in total. Incomplete datagrams expire after five seconds. The report exposes session receiver counters from the JSON sidecar. They cover frames queued, receiver drops, invalid input, expired datagrams and unfinished datagrams at shutdown. Rotated files share these session totals. The packet count in each report covers only the selected file. Captures without receiver metadata show unknown quality. Network loss before the receiving host can remain invisible.

## Things to know

- **Fasttrack.** FastTrack can hide packets from established connections. Compare observations with another capture point when you need the full exchange.
- **ICMP of this computer.** The sniffer is told to skip its own stream (`filter-stream`), and on
  RouterOS that also hides every ICMP packet of the computer receiving the stream: its pings do
  not show up, its TCP and UDP do. `mtcap` switches the setting off whenever the protocol filter
  leaves no room for UDP (`icmp`, `tcp-problems`, `syn`, `--proto icmp`), so pings are visible
  there; with `all` or a port filter they are not.
- **Duplicates.** Without `-i`, a packet crossing a bridge shows up once per interface it passes.
- **Bridges.** `-i <bridge>` shows what the router itself receives and sends on the bridge. Frames
  switched between two ports of the bridge are seen on those ports: use `-i <port>` for them.
- **Timestamps** are the arrival time at this computer; RouterOS puts no capture time into the
  stream. Transport jitter can affect apparent order and latency between capture points.
- **Router login** uses API-SSL (TLS 1.2 or newer) on port 8729 by default. The router certificate
  must match the configured host or IP and chain to a trusted CA. For a private CA, set
  `ca_file = "/path/to/router-ca.pem"` in the device section. Verification completes before
  mtcap reads a password. Existing profiles with an explicit port retain that port and use TLS.
  If a legacy deployment absolutely needs plain TCP, explicitly set both `port = 8728` and
  `allow_plain_api = true` for that device and provide a separately protected channel.
  The client warns before login. A failed TLS handshake never falls back to plaintext.

- **API command limits.** Each command has 15 seconds to send its request and receive the full reply.
  A reply can contain up to 16 MiB of wire data, 262,144 words and 65,536 rows. Each sentence
  allows 2 MiB and 4,096 words, with at most 1 MiB per word. Narrow large queries on the router.
  A protocol error, timeout or incomplete reply closes the connection. After an interrupted
  change, check the router state before retrying. Use `mtcap stop <device>` to recover a capture.

## Verification

```sh
cargo fmt --check
cargo check --locked
cargo clippy --all-targets --locked
cargo test --locked
cargo build --locked
python3 tests/api_tls.py target/debug/mtcap
python3 tests/pcap.py target/debug/mtcap --bench
python3 -B tests/session.py target/debug/mtcap
python3 tests/chr.py target/debug/mtcap /path/to/chr.img.zip
```

The offline API decoder fuzz target accepts byte slices and never opens a socket.
With cargo-fuzz and a nightly Rust toolchain installed, run
`cargo +nightly fuzz run api_reply -- -max_len=65536 -max_total_time=60`.

The CHR test boots a disposable snapshot in QEMU and exposes its API only on loopback. CI runs both CHR 6.49.17 and 7.18.2. It substitutes a local dumpcap stream to test watchdog expiry, SIGKILL recovery and guarded changes. The PCAP and two-router fixtures exercise frame decoding, reports, policy candidates and PCAPNG interface identity separately.

## License

MIT
