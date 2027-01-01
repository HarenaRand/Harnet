"""CLI de préparation ; la collecte sera ajoutée au prochain jalon."""

import argparse
from importlib.metadata import version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="harnet",
        description="Harnet — noyau de monitoring réseau Linux en préparation.",
        epilog="La capture réseau n'est pas encore implémentée.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('harnet')}")
    parser.parse_args(argv)
    parser.print_help()
    return 0
