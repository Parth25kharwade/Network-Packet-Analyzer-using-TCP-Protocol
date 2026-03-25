"""
TCP Packet Analyzer - utils.py
Utility functions and classes:
  • Rich-based print helpers
  • TCP flag decoding and interpretation
  • 3-way handshake state tracker
  • Network interface discovery
  • ASCII banner
"""

from rich.console import Console
from rich.text import Text

# Single shared console
console = Console()


# ------------------------------------------------------------------ #
#  Rich print helpers                                                  #
# ------------------------------------------------------------------ #

def print_banner():
    """Print the ASCII art banner."""
    banner = r"""
 ████████╗ ██████╗██████╗     █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗ 
    ██╔══╝██╔════╝██╔══██╗   ██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗
    ██║   ██║     ██████╔╝   ███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  ██████╔╝
    ██║   ██║     ██╔═══╝    ██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗
    ██║   ╚██████╗██║        ██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗██║  ██║
    ╚═╝    ╚═════╝╚═╝        ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝
    """
    console.print(f"[bold bright_blue]{banner}[/bold bright_blue]")
    console.print(
        "  [bold white]TCP Packet Analyzer[/bold white]  "
        "[dim]— A simplified Wireshark-like tool powered by Scapy & Rich[/dim]\n"
    )
    console.print(
        "  [dim]Author: TCP Analyzer Project  |  "
        "Python 3.x + Scapy + Rich  |  Requires root/admin privileges[/dim]\n"
    )
    console.rule(style="bright_blue")
    console.print()


def print_info(message: str):
    console.print(f"  [bold bright_blue]ℹ[/bold bright_blue]  {message}")


def print_success(message: str):
    console.print(f"  [bold green]✔[/bold green]  {message}")


def print_warning(message: str):
    console.print(f"  [bold yellow]⚠[/bold yellow]  {message}")


def print_error(message: str):
    console.print(f"  [bold red]✖[/bold red]  {message}")


# ------------------------------------------------------------------ #
#  Network interface discovery                                         #
# ------------------------------------------------------------------ #

def get_available_interfaces() -> list[str]:
    """Return a list of available network interface names."""
    try:
        from scapy.all import get_if_list
        return get_if_list()
    except Exception:
        return []


def validate_interface(iface: str) -> bool:
    """Return True if `iface` is a valid interface on this machine."""
    return iface in get_available_interfaces()


# ------------------------------------------------------------------ #
#  TCP Flag helpers                                                    #
# ------------------------------------------------------------------ #

# Scapy stores TCP flags as a FlagValue object that supports bitwise ops.
# We decode the six most common control flags.
FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
}


def format_flags(flags) -> dict[str, bool]:
    """
    Convert a Scapy FlagValue (or raw int) into a plain dict.

    Returns:
        { "SYN": True, "ACK": False, ... }
    """
    int_flags = int(flags)
    return {name: bool(int_flags & bit) for name, bit in FLAG_BITS.items()}


def interpret_flags(flag_dict: dict[str, bool]) -> str:
    """
    Return a human-readable description of the active TCP flags.

    Examples:
        SYN only       → "Connection Request (SYN)"
        SYN + ACK      → "Server Response (SYN-ACK)"
        ACK only       → "Data / Acknowledgment (ACK)"
        FIN + ACK      → "Connection Termination (FIN-ACK)"
        RST            → "Connection Reset (RST)"
        PSH + ACK      → "Data Push (PSH-ACK)"
    """
    syn = flag_dict.get("SYN", False)
    ack = flag_dict.get("ACK", False)
    fin = flag_dict.get("FIN", False)
    rst = flag_dict.get("RST", False)
    psh = flag_dict.get("PSH", False)
    urg = flag_dict.get("URG", False)

    if rst:
        return "Connection Reset (RST)"
    if syn and ack:
        return "Server Response (SYN-ACK)"
    if syn:
        return "Connection Request (SYN)"
    if fin and ack:
        return "Connection Termination (FIN-ACK)"
    if fin:
        return "Connection Termination (FIN)"
    if psh and ack:
        return "Data Push (PSH-ACK)"
    if ack:
        return "Data / Acknowledgment (ACK)"
    if urg:
        return "Urgent Data (URG)"

    active = [name for name, val in flag_dict.items() if val]
    if active:
        return f"Other ({'+'.join(active)})"
    return "No flags set"


# ------------------------------------------------------------------ #
#  3-Way Handshake Tracker                                             #
# ------------------------------------------------------------------ #

class HandshakeState:
    """Tracks the state of a single TCP connection attempt."""
    NONE       = "NONE"
    SYN_SENT   = "SYN_SENT"
    SYN_ACK    = "SYN_ACK"
    ESTABLISHED = "ESTABLISHED"


class HandshakeTracker:
    """
    Tracks multiple simultaneous TCP 3-way handshakes.

    A connection is identified by the 4-tuple:
        (client_ip, client_port, server_ip, server_port)

    State transitions:
        SYN          → SYN_SENT
        SYN-ACK      → SYN_ACK
        ACK (post SYN-ACK) → ESTABLISHED
    """

    def __init__(self):
        # key = (client_ip, client_port, server_ip, server_port) — canonical
        self._states: dict[tuple, str] = {}

    def _canonical_key(self, src_ip, src_port, dst_ip, dst_port) -> tuple:
        """Normalise so we always use (lower_ip, …) as client side."""
        a = (src_ip, src_port, dst_ip, dst_port)
        b = (dst_ip, dst_port, src_ip, src_port)
        return min(a, b)

    def process(
        self,
        flag_dict: dict[str, bool],
        src_ip: str, dst_ip: str,
        src_port: int, dst_port: int,
    ) -> str | None:
        """
        Feed a packet into the tracker.

        Returns a human-readable handshake message, or None if this
        packet isn't part of any handshake sequence.
        """
        syn = flag_dict.get("SYN", False)
        ack = flag_dict.get("ACK", False)
        rst = flag_dict.get("RST", False)
        fin = flag_dict.get("FIN", False)

        key = self._canonical_key(src_ip, src_port, dst_ip, dst_port)
        state = self._states.get(key, HandshakeState.NONE)

        # RST / FIN — tear down tracking
        if rst or fin:
            if key in self._states:
                del self._states[key]
            return None

        # SYN (no ACK) → connection initiation
        if syn and not ack:
            self._states[key] = HandshakeState.SYN_SENT
            return "🤝 Connection initiation detected (SYN sent)"

        # SYN-ACK → server response
        if syn and ack:
            self._states[key] = HandshakeState.SYN_ACK
            return "🔄 Handshake in progress (SYN-ACK received)"

        # ACK after SYN-ACK → handshake complete
        if ack and not syn and state == HandshakeState.SYN_ACK:
            self._states[key] = HandshakeState.ESTABLISHED
            return "✅ Connection established (Handshake complete)"

        return None


def get_handshake_message(
    flag_dict: dict[str, bool],
    src_ip: str, dst_ip: str,
    src_port: int, dst_port: int,
    tracker: HandshakeTracker,
) -> str | None:
    """Convenience wrapper around HandshakeTracker.process()."""
    return tracker.process(flag_dict, src_ip, dst_ip, src_port, dst_port)
