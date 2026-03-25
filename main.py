#!/usr/bin/env python3
"""
TCP Packet Analyzer - main.py
Entry point for the TCP Packet Analyzer tool.
Parses CLI arguments and launches the capture session.
"""

import argparse
import sys
from analyzer import TCPAnalyzer
from utils import (
    print_banner,
    print_error,
    print_info,
    get_available_interfaces,
    validate_interface,
)


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="🔬 TCP Packet Analyzer — A Wireshark-like TCP inspection tool",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py\n"
            "  python main.py --interface eth0\n"
            "  python main.py --interface eth0 --port 443\n"
            "  python main.py --port 80 --log packets.json\n"
        ),
    )

    parser.add_argument(
        "--interface", "-i",
        type=str,
        default=None,
        help="Network interface to capture on (e.g., eth0, wlan0).\n"
             "If not specified, Scapy will auto-detect.",
    )

    parser.add_argument(
        "--port", "-p",
        type=int,
        default=None,
        help="Filter packets by TCP port (e.g., 80, 443).\n"
             "Captures both source and destination traffic on that port.",
    )

    parser.add_argument(
        "--log", "-l",
        type=str,
        default="captured_packets.json",
        help="Path to the log file for saving captured packets.\n"
             "Defaults to 'captured_packets.json'.",
    )

    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List all available network interfaces and exit.",
    )

    return parser.parse_args()


def main():
    print_banner()

    args = parse_arguments()

    # Handle --list-interfaces flag
    if args.list_interfaces:
        ifaces = get_available_interfaces()
        print_info("Available network interfaces:")
        for iface in ifaces:
            print(f"   • {iface}")
        sys.exit(0)

    # Validate interface if provided
    if args.interface:
        if not validate_interface(args.interface):
            print_error(
                f"Interface '{args.interface}' not found. "
                "Use --list-interfaces to see available options."
            )
            sys.exit(1)

    # Validate port range
    if args.port is not None:
        if not (1 <= args.port <= 65535):
            print_error("Port must be between 1 and 65535.")
            sys.exit(1)

    # Launch the analyzer
    analyzer = TCPAnalyzer(
        interface=args.interface,
        port_filter=args.port,
        log_file=args.log,
    )

    try:
        analyzer.start()
    except PermissionError:
        print_error(
            "Permission denied. Packet capture requires root/administrator privileges.\n"
            "   Try running with: sudo python main.py"
        )
        sys.exit(1)
    except KeyboardInterrupt:
        # Handled gracefully inside analyzer.start()
        pass


if __name__ == "__main__":
    main()
