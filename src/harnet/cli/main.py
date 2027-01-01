"""Command-line entry point and capture smoke test."""

import argparse
import math
from importlib.metadata import version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="harnet",
        description="Harnet — Linux-first network monitoring backend.",
        epilog="Packet decoding and per-application traffic reporting are not implemented yet.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('harnet')}")
    commands = parser.add_subparsers(dest="command")
    probe = commands.add_parser(
        "capture-probe", help="Run a bounded capture and report diagnostics"
    )
    probe.add_argument("--interface", required=True, help="One explicit non-loopback interface")
    probe.add_argument(
        "--duration", type=float, default=5.0, help="Duration in seconds (default: 5)"
    )
    probe.add_argument("--snaplen", type=int, default=256, help="Capture limit in bytes (64–4096)")
    probe.add_argument("--queue-size", type=int, default=1024, help="Maximum pending frames")
    args = parser.parse_args(argv)
    if args.command == "capture-probe":
        if not math.isfinite(args.duration) or not 0 < args.duration <= 3600:
            parser.error("duration must be finite and between 0 (exclusive) and 3600 seconds")
        if not 1 <= args.queue_size <= 65536:
            parser.error("queue-size must be between 1 and 65536")
        from harnet.cli.probe import run_probe

        try:
            return run_probe(args.interface, args.duration, args.snaplen, args.queue_size)
        except (RuntimeError, ValueError, OSError) as exc:
            parser.exit(1, f"harnet: {exc}\n")
    parser.print_help()
    return 0
