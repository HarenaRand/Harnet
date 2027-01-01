# libpcap binding evaluation — milestones 3.1 and 3.2

## Decision

Use the third-party **`libpcap==1.11.0b29`** Python binding for the Linux prototype.
It exposes the C API through ctypes, including `create`/`activate`, capture
configuration, `next_ex`, BPF compilation, offline reading, statistics, and closure.
Harnet uses the binding's declarations rather than maintaining its own ABI structs.

This release is explicitly marked beta. The upstream project says its full test
coverage is primarily on Windows, so the Linux adapter is covered locally with
real offline integration tests and an opt-in live smoke test. The exact binding
version is pinned pending further evaluation. Performance is not yet established.

Other options remain possible behind the capture contract. We did not benchmark
them or claim that this binding is the fastest. A direct AF_PACKET implementation
or a custom ctypes binding would add low-level code to maintain at this stage.

## Environment and dependencies

- Kali Linux 2026.4, x86-64; Python 3.13.9.
- Python binding 1.11.0b29 installed successfully into the project's venv.
- System library loaded as `libpcap.so.0.8`.
- Runtime version: `libpcap version 1.11.0 (64-bit time_t, with TPACKET_V3)`.
- No libpcap development headers or local C compilation required for this binding.
- Install the system libpcap runtime using the distribution's package manager if
  absent. Debian/Kali package names include `libpcap0.8t64` and older `libpcap0.8`.
- Live opening requires capture privileges, normally CAP_NET_RAW on Linux;
  process enumeration permissions will be considered separately in milestone 4.
  Do not grant capabilities globally to the Python interpreter.

The supplied venv inherits system packages. Installing the binding introduced a
local `packaging` version incompatible with the unrelated inherited Streamlit
installation. Harnet's tests run successfully, but a fresh isolated project venv
is the documented installation route. No system package was uninstalled.

## Verified behavior

| Area | Evidence | Remaining limitation |
| --- | --- | --- |
| Installation/loading | Installed binding; queried native version and library path | Fresh-environment installation still needs verification |
| Offline reading | Actual libpcap opens synthetic PCAP, returns timestamps, link type and lengths, then EOF | No production capture files used |
| BPF | Actual filter keeps IPv4 TCP/UDP, IPv4 fragments, IPv6 TCP/UDP, extension/fragment headers and VLAN tags; excludes ARP | Detailed transport decoding is milestone 3.3 |
| Truncation | Original length and captured length remain distinct; Python copy limit enforced | Snap length cannot guarantee headers only |
| Live configuration | Test doubles verify pre-activation snaplen, buffer, timeout, promiscuity disabled, nonblocking mode and filter installation | Real live activation not yet verified |
| Statistics | Adapter accesses received/drop/interface-drop counters; separate bounded-queue losses; unavailable offline stats stay null | Real live statistics not yet verified |
| Lifecycle | Idle reads, concurrent close, startup/filter failures, repeated close, worker error propagation and queue saturation tested | Live OS shutdown behavior awaits privileged test |

The normal test suite requires libpcap, but no capture privileges. It generates
all packet fixtures locally from documentation IP ranges; fixtures contain no
user traffic. No bytes are written by the live collector.

Latest verification: **78 tests passed, 1 opt-in live test skipped**. Ruff lint
and formatting checks passed, and the project wheel built successfully. Signal
handling is exercised with controlled SIGINT/SIGTERM callbacks; real OS signal
delivery during a privileged capture remains part of the host smoke test.

## Live test blocker and reproduction

The sandbox did not expose the requested workstation interface to the socket API.
A subsequent out-of-sandbox privileged two-second probe could not run because
`sudo -n` reported that a password was required. This is **not a passing live
capture test**. Milestone 3.1's live validation remains open in the checklist.

On the workstation, with an existing non-loopback interface:

```sh
sudo .venv/bin/python -m harnet.cli capture-probe --interface wlan0 --duration 5
sudo env HARNET_LIVE_INTERFACE=wlan0 .venv/bin/python -m pytest -m live -q
```

The probe prints one JSON diagnostic report. Verify a real link type, native
statistics, bounded completion, and frames when traffic is present. Try SIGINT or
SIGTERM during a longer run to check cleanup on the actual host. No packet content
is printed or persisted. Use a transfer you control if the interface is idle;
throughput, offload effects and attribution accuracy are later validation tasks.

## Design details

- The Ethernet filter is `(ip or ip6) or (vlan and ((ip or ip6) or (vlan and
  (ip or ip6))))`. Other link types use `ip or ip6`. Unsupported decoder formats
  will be classified at milestone 3.3.
- A broader IP filter avoids losing non-initial fragments and IPv6 extension
  chains through transport/port-only filtering. Non-TCP/UDP packets will later be
  classified explicitly rather than silently counted as application traffic.
- Default snaplen: 256 bytes; default native buffer: 2 MiB; buffer timeout: 50 ms.
- Nonblocking `next_ex` calls are interleaved with interruptible waits of at most
  10 ms when idle. Read deadlines therefore do not depend on new packet arrival
  or on the native buffer timeout. CPU/throughput benchmarking remains pending.
- The capture worker never waits for a slow consumer: its 1024-frame queue drops
  new arrivals when full and counts those separately from libpcap drops.
- The worker owns its source, captures final statistics, closes it, and propagates
  errors. Pending frames discarded at shutdown also have a separate counter.
- No application payload parsing occurs, but a fixed-length capture prefix can
  contain payload. Raw bytes are transient, bounded and excluded from `repr`.
- The existing decoded `PacketSource` contract is retained. The new raw
  `CaptureSource` contract supplies frames to the decoder that will follow.

## Primary references

- [Python binding documentation and release metadata](https://pypi.org/project/libpcap/1.11.0b29/)
- [Binding source](https://github.com/karpierz/libpcap)
- [libpcap nonblocking behavior](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap_setnonblock.3pcap)
- [libpcap capture API and timeout behavior](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap.3pcap.in)
- [BPF filter grammar and IPv6 protocol chains](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-filter.manmisc.in)
