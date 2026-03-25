"""
TCP Packet Analyzer - analyzer.py
Core engine: captures packets, filters TCP, extracts fields,
detects the 3-way handshake, and renders rich output.
"""

import json
import os
import time
from datetime import datetime
from collections import defaultdict

from scapy.all import sniff, conf
from scapy.layers.inet import IP, TCP

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

from utils import (
    print_info,
    print_success,
    print_warning,
    print_error,
    format_flags,
    interpret_flags,
    get_handshake_message,
    HandshakeTracker,
)

console = Console()


class TCPAnalyzer:
    """
    Main analyzer class.
    Manages packet sniffing, TCP extraction, handshake detection,
    rich display, and JSON logging.
    """

    def __init__(self, interface=None, port_filter=None, log_file="captured_packets.json"):
        """
        Initialize the analyzer.

        Args:
            interface  (str|None): Network interface name, or None for auto-detect.
            port_filter(int|None): Only process packets on this TCP port.
            log_file   (str)     : Path to the JSON log file.
        """
        self.interface   = interface
        self.port_filter = port_filter
        self.log_file    = log_file

        self.packet_count = 0          # Total TCP packets seen
        self.start_time   = None       # Session start (epoch)
        self.log_buffer   = []         # Accumulated log entries
        self.handshake    = HandshakeTracker()  # 3-way handshake state machine

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def start(self):
        """Begin live capture.  Blocks until Ctrl+C."""
        self.start_time = time.time()

        iface_label = self.interface or "auto-detected"
        port_label  = str(self.port_filter) if self.port_filter else "all ports"

        print_info(f"Interface : [bold cyan]{iface_label}[/bold cyan]")
        print_info(f"Port filter: [bold cyan]{port_label}[/bold cyan]")
        print_info(f"Log file  : [bold cyan]{self.log_file}[/bold cyan]")
        console.print()
        print_info("[bold yellow]Sniffing started — press Ctrl+C to stop.[/bold yellow]")
        console.print()

        # Build Scapy BPF filter string
        bpf = self._build_bpf_filter()

        try:
            sniff(
                iface=self.interface,
                filter=bpf,
                prn=self._handle_packet,
                store=False,          # Don't accumulate in RAM
            )
        except OSError as exc:
            # Raised by Scapy for bad interface names
            raise OSError(str(exc)) from exc
        except KeyboardInterrupt:
            self._on_exit()

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    def _build_bpf_filter(self):
        """Return a BPF filter string for Scapy."""
        if self.port_filter:
            return f"tcp port {self.port_filter}"
        return "tcp"

    def _handle_packet(self, packet):
        """Callback invoked by Scapy for every captured packet."""
        # Safety check — we only care about TCP/IP
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return

        self.packet_count += 1
        self._display_packet(packet)
        self._log_packet(packet)

    def _display_packet(self, packet):
        """Extract fields and render a rich panel for the packet."""
        ip_layer  = packet[IP]
        tcp_layer = packet[TCP]

        src_ip   = ip_layer.src
        dst_ip   = ip_layer.dst
        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        seq      = tcp_layer.seq
        ack      = tcp_layer.ack
        window   = tcp_layer.window
        flags    = tcp_layer.flags

        # --- Flag decoding -------------------------------------------
        flag_dict    = format_flags(flags)
        flag_meaning = interpret_flags(flag_dict)
        hs_msg       = get_handshake_message(flag_dict, src_ip, dst_ip, src_port, dst_port, self.handshake)

        # --- Build info table ----------------------------------------
        table = Table(
            box=box.SIMPLE_HEAD,
            show_header=True,
            header_style="bold magenta",
            expand=True,
            padding=(0, 1),
        )
        table.add_column("Field",  style="bold cyan",   no_wrap=True, min_width=22)
        table.add_column("Value",  style="bold white",  no_wrap=False)

        # IP layer
        table.add_row("Source IP",       f"[green]{src_ip}[/green]")
        table.add_row("Destination IP",  f"[red]{dst_ip}[/red]")
        table.add_row("", "")   # visual spacer

        # TCP layer
        table.add_row("Source Port",     f"[yellow]{src_port}[/yellow]")
        table.add_row("Destination Port",f"[yellow]{dst_port}[/yellow]")
        table.add_row("Sequence No.",    str(seq))
        table.add_row("Acknowledgment",  str(ack))
        table.add_row("Window Size",     str(window))
        table.add_row("", "")

        # Flags row
        flag_str = self._build_flag_string(flag_dict)
        table.add_row("TCP Flags",       flag_str)
        table.add_row("Flag Meaning",    f"[bold white]{flag_meaning}[/bold white]")

        # Handshake status
        if hs_msg:
            table.add_row("", "")
            table.add_row("Handshake",   f"[bold green]{hs_msg}[/bold green]")

        # --- Panel title ---------------------------------------------
        ts    = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        title = (
            f"[bold white]#{self.packet_count}[/bold white]  "
            f"[dim]{ts}[/dim]  "
            f"[green]{src_ip}[/green]:[yellow]{src_port}[/yellow]"
            f" [white]→[/white] "
            f"[red]{dst_ip}[/red]:[yellow]{dst_port}[/yellow]"
        )

        panel = Panel(
            table,
            title=title,
            title_align="left",
            border_style="bright_blue",
            padding=(0, 1),
        )
        console.print(panel)

    @staticmethod
    def _build_flag_string(flag_dict):
        """Return a coloured string showing which flags are set."""
        parts = []
        colour_map = {
            "SYN": "bold green",
            "ACK": "bold cyan",
            "FIN": "bold yellow",
            "RST": "bold red",
            "PSH": "bold magenta",
            "URG": "bold white",
        }
        for flag, is_set in flag_dict.items():
            colour = colour_map.get(flag, "white")
            if is_set:
                parts.append(f"[{colour}]{flag}[/{colour}]")
            else:
                parts.append(f"[dim]{flag}[/dim]")
        return "  ".join(parts)

    def _log_packet(self, packet):
        """Append packet details to the in-memory buffer and flush to disk."""
        ip_layer  = packet[IP]
        tcp_layer = packet[TCP]
        flag_dict = format_flags(tcp_layer.flags)

        entry = {
            "packet_no":   self.packet_count,
            "timestamp":   datetime.now().isoformat(),
            "src_ip":      ip_layer.src,
            "dst_ip":      ip_layer.dst,
            "src_port":    tcp_layer.sport,
            "dst_port":    tcp_layer.dport,
            "seq":         tcp_layer.seq,
            "ack":         tcp_layer.ack,
            "window":      tcp_layer.window,
            "flags":       flag_dict,
            "flag_meaning": interpret_flags(flag_dict),
        }
        self.log_buffer.append(entry)
        self._flush_log()

    def _flush_log(self):
        """Write the current log buffer to the JSON log file."""
        try:
            with open(self.log_file, "w", encoding="utf-8") as fh:
                json.dump(self.log_buffer, fh, indent=2)
        except IOError as exc:
            print_warning(f"Could not write log: {exc}")

    def _on_exit(self):
        """Print session summary on Ctrl+C."""
        elapsed = time.time() - self.start_time
        console.print()
        console.print(
            Panel(
                f"[bold cyan]Total TCP packets captured:[/bold cyan] [bold white]{self.packet_count}[/bold white]\n"
                f"[bold cyan]Session duration           :[/bold cyan] [bold white]{elapsed:.1f}s[/bold white]\n"
                f"[bold cyan]Log saved to               :[/bold cyan] [bold white]{self.log_file}[/bold white]",
                title="[bold yellow]📊 Session Summary[/bold yellow]",
                border_style="yellow",
                padding=(1, 2),
            )
        )
