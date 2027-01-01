# Harnet

**A Linux-first network monitoring backend for personal workstations, designed to
track traffic by application while keeping unattributed traffic visible.**

Harnet captures network traffic through libpcap and aims to provide per-application
usage, live rates, and local history without relying on tools such as vnstat or
nethogs. The project is written in Python, initially targets Linux, and keeps
platform-specific collection separate from its core models to prepare for a
future Windows implementation.

## Current status

The project provides core data models, a Linux capture adapter, bounded background
collection, offline PCAP replay, and a capture diagnostic command. Live collection
has been implemented, but its privileged smoke test still needs to be completed
on the development workstation.

Packet decoding, traffic direction, application attribution, time-window
aggregation, storage, and the dashboard are subsequent milestones. The current
command reports **capture diagnostics**, not application usage or IP byte totals.

## Requirements and installation

- Linux and Python **3.13 or later**; currently tested with Python 3.13.9.
- The system **libpcap shared library**. On Debian/Kali, the runtime package is
  commonly `libpcap0.8t64` (or `libpcap0.8` on older distributions). Development
  headers and a compiler are not required by the selected Python binding.
- Capture privileges for live traffic. Offline replay and ordinary tests do not
  require administrative privileges.

Create a virtual environment and install the project from its root directory:

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/harnet --help
.venv/bin/harnet --version
```

Use `python3` instead if it already refers to a supported Python version. The
Python dependencies are `psutil` and the Linux-only binding `libpcap==1.11.0b29`.
The latter is an explicitly pinned **beta release**, selected for this prototype
because it exposes the needed libpcap API without a custom FFI implementation.
See [the binding evaluation](docs/libpcap-evaluation.md) for evidence and limits.

## Capture diagnostic command

Choose an existing non-loopback interface, for example `wlan0` or `eth0`:

```sh
.venv/bin/harnet capture-probe --interface wlan0 --duration 5
```

If your process lacks capture privileges, run the bounded diagnostic with the
project's interpreter under a suitably privileged account:

```sh
sudo .venv/bin/python -m harnet.cli capture-probe --interface wlan0 --duration 5
```

The command runs for the requested duration, handles SIGINT/SIGTERM, closes the
capture, and prints one JSON summary. It never prints packet contents or writes a
capture file. Permission and interface errors are sent to stderr with a nonzero
exit status. The special `any` device and `lo` are excluded. Select either the
physical interface or a VPN interface deliberately; their traffic is not summed.

Optional settings:

```sh
.venv/bin/harnet capture-probe --interface eth0 --duration 10 --snaplen 128 --queue-size 512
```

The default snap length is **256 bytes**, bounded to 64–4096 bytes. The default
handoff queue holds **1024 frames**, and the native capture buffer is **2 MiB**.
Promiscuous mode is disabled. Reads use nonblocking libpcap calls and interruptible
waits; an idle interface does not require a new packet to stop the worker.

Summary fields:

| Field | Meaning |
| --- | --- |
| `captured` | Frames successfully returned to the capture worker |
| `consumed_frames` | Frames read by the diagnostic consumer |
| `truncated_frames` | Consumed frames with captured length smaller than original length |
| `queue_dropped` | New frames discarded because the handoff queue was full |
| `shutdown_discarded` | Pending frames discarded when the consumer stopped |
| `capture.received` | libpcap's cumulative receive counter |
| `capture.dropped` | libpcap's cumulative capture-buffer drop counter |
| `capture.interface_dropped` | Interface drop counter, where provided by the platform |

The last three counters retain libpcap/platform semantics; they must not be
assumed to equal the number delivered to Python. Unsupported/offline statistics
are `null`, not fabricated zeros. A platform may also report zero when an
interface-drop counter is unavailable. Internal queue losses are kept separate.

## Capture boundaries and privacy

The BPF filter admits IPv4 and IPv6, including fragments and IPv6 extension chains.
For Ethernet it also admits up to two VLAN tags. It deliberately keeps more than
TCP/UDP: the future decoder will classify transport protocols without silently
losing non-initial fragments at the capture stage.

A fixed snap length limits copying but **does not guarantee headers only**. Short
headers can leave some payload bytes in the captured prefix. The implementation
does not inspect application content, excludes raw bytes from model `repr`, keeps
them only in bounded transient memory, and has no packet-writing feature. A future
decoder must handle insufficient header bytes explicitly.

`CapturedFrame` preserves original frame length, libpcap's captured length, link
format, UTC capture timestamp, and a local monotonic observation time. Offline
replay additionally limits bytes copied into Python without changing the original
PCAP length metadata. Frame lengths are **not yet IP traffic counters**.

## Core contracts

- `CaptureSource` returns raw `CapturedFrame` values before decoding;
  `PacketSource` remains the contract for future decoded `ObservedPacket` values.
- A flow key stores interface, IP family, protocol, and local/remote endpoints.
  It is shared across both directions; each decoded observation carries its own
  inbound/outbound direction.
- Future IP byte accounting includes IP/transport headers and retransmissions.
- Process identity combines PID and UTC creation time to handle PID reuse.
- Application identity initially uses the exact absolute executable path
  (`exe:<path>`), without filesystem access or symlink resolution. Different
  paths remain separate; process names are display information only.
- Missing or unreliable application identity maps to the reserved `unknown` ID,
  displayed as **“Applications inconnues”**. Its traffic must remain in totals.
  Approximate attribution is outside the current scope.
- Resolvers return either a reliable process or an explicit unresolved reason.
- UTC timestamps are for exported dates; monotonic nanoseconds are for local
  durations and cache expiry, not comparisons across process restarts.

## Project layout

```text
src/harnet/
  core/             models, contracts, clocks, raw frames, bounded collector
  platform/linux/   libpcap live capture and offline replay adapter
  cli/              entry point and capture diagnostic command
tests/              synthetic PCAP, lifecycle, model, and CLI tests
docs/               binding evaluation and verification notes
todos/              development checklist
```

## Development and tests

```sh
.venv/bin/python -m pytest
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
```

Tests generate their own synthetic PCAP fixtures and exercise the real libpcap
filter and offline reader. Live configuration, cleanup, bounded queues, and error
paths also have controlled test doubles. No test captures workstation traffic by
default. An explicit live smoke test is available:

```sh
sudo env HARNET_LIVE_INTERFACE=wlan0 .venv/bin/python -m pytest -m live -q
```

The live test checks opening, bounded reads, metadata when a frame arrives, native
statistics, and closure. It generates no traffic; an idle interface can yield no
frames. It is not a throughput or attribution benchmark.

In the supplied development environment, the existing venv shares system Python
packages. Ruff is therefore invoked with `python3 -m ruff` there. A fresh isolated
venv created with the installation commands above avoids unrelated system-package
version conflicts. The native library tested for offline work reports libpcap
1.11.0 with TPACKET_V3. See the evaluation document for the privileged-test blocker.
