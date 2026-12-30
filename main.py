"""Entrypoint for the Network Packet Analyzer application."""

import sys

from packet_analyzer.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
