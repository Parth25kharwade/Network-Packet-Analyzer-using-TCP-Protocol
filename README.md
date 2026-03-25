# 🔬 TCP Packet Analyzer

A **production-ready**, simplified **Wireshark-like** TCP packet inspection tool built with **Python 3**, **Scapy**, and **Rich**.

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [How to Run](#how-to-run)
- [CLI Options](#cli-options)
- [Example Output](#example-output)
- [Log File](#log-file)
- [How It Works](#how-it-works)
- [Troubleshooting](#troubleshooting)

---

## Overview

TCP Packet Analyzer captures **live network traffic** and displays detailed information about every **TCP packet** it encounters — in real-time, in your terminal, with colours.

It also:
- Detects the **TCP 3-way handshake** (SYN → SYN-ACK → ACK)
- Interprets TCP **flags** in plain English
- Optionally filters traffic to a **specific port**
- Saves every packet to a structured **JSON log file**

---

## Features

| Feature | Details |
|---|---|
| Live packet capture | Powered by Scapy's `sniff()` |
| TCP-only filtering | All non-TCP packets are silently ignored |
| IP layer | Src IP, Dst IP |
| TCP layer | Src/Dst Port, Seq, Ack, Window Size |
| Flag display | SYN, ACK, FIN, RST, PSH, URG |
| Flag interpretation | Human-readable meaning per packet |
| 3-way handshake | Detects SYN → SYN-ACK → ACK across multiple flows |
| Port filter | `--port 443` captures only HTTPS |
| JSON logging | Auto-saved after every packet |
| Packet counter | Running total in every panel header |
| Session summary | Stats printed on Ctrl+C |
| Colour UI | Rich panels, colour-coded IPs, ports, flags |

---

## Project Structure

```
tcp_packet_analyzer/
│
├── main.py          ← Entry point; argument parsing; launches analyzer
├── analyzer.py      ← Core capture loop; packet display; log writer
├── utils.py         ← Flag decoder; handshake tracker; Rich helpers; banner
├── requirements.txt ← Python dependencies
└── README.md        ← This file
```

---

## Installation

### 1. Clone / download the project

```bash
git clone https://github.com/yourname/tcp_packet_analyzer.git
cd tcp_packet_analyzer
```

### 2. (Recommended) Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate        # Linux / macOS
venv\Scripts\activate.bat       # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

> **Linux users:** Scapy also needs `libpcap`:
> ```bash
> sudo apt install libpcap-dev   # Debian/Ubuntu
> sudo dnf install libpcap-devel # Fedora
> ```

---

## How to Run

> ⚠️ **Root / administrator privileges are required** for raw packet capture.

### Basic (auto-detect interface, all TCP ports)

```bash
sudo python main.py
```

### Specify a network interface

```bash
sudo python main.py --interface eth0
sudo python main.py --interface wlan0
```

### Filter to a single port

```bash
sudo python main.py --port 80          # HTTP
sudo python main.py --port 443         # HTTPS
sudo python main.py --interface eth0 --port 443
```

### Custom log file

```bash
sudo python main.py --log my_session.json
```

### List available interfaces

```bash
sudo python main.py --list-interfaces
```

### Stop

Press **Ctrl+C** — a session summary is printed and the log is saved.

---

## CLI Options

| Flag | Short | Default | Description |
|---|---|---|---|
| `--interface` | `-i` | auto | Network interface (e.g. `eth0`, `wlan0`) |
| `--port` | `-p` | all | TCP port filter (1–65535) |
| `--log` | `-l` | `captured_packets.json` | JSON log output path |
| `--list-interfaces` | — | — | Print interfaces and exit |

---

## Example Output

```
  ℹ  Interface : auto-detected
  ℹ  Port filter: all ports
  ℹ  Log file  : captured_packets.json

  ℹ  Sniffing started — press Ctrl+C to stop.

╭─ #1  14:23:01.457  192.168.1.5:54321 → 93.184.216.34:443 ────────────────────╮
│  Field                   Value                                                 │
│ ─────────────────────── ──────────────────────────────────────────────────── │
│  Source IP               192.168.1.5                                          │
│  Destination IP          93.184.216.34                                        │
│                                                                                │
│  Source Port             54321                                                 │
│  Destination Port        443                                                   │
│  Sequence No.            1234567890                                            │
│  Acknowledgment          0                                                     │
│  Window Size             65535                                                 │
│                                                                                │
│  TCP Flags               SYN  ACK  FIN  RST  PSH  URG                        │
│  Flag Meaning            Connection Request (SYN)                              │
│                                                                                │
│  Handshake               🤝 Connection initiation detected (SYN sent)         │
╰────────────────────────────────────────────────────────────────────────────────╯

╭─ #2  14:23:01.512  93.184.216.34:443 → 192.168.1.5:54321 ────────────────────╮
│  TCP Flags               SYN  ACK  ...                                        │
│  Flag Meaning            Server Response (SYN-ACK)                            │
│  Handshake               🔄 Handshake in progress (SYN-ACK received)          │
╰────────────────────────────────────────────────────────────────────────────────╯

╭─ #3  14:23:01.513  192.168.1.5:54321 → 93.184.216.34:443 ────────────────────╮
│  TCP Flags               ACK  ...                                             │
│  Flag Meaning            Data / Acknowledgment (ACK)                          │
│  Handshake               ✅ Connection established (Handshake complete)        │
╰────────────────────────────────────────────────────────────────────────────────╯

^C

╭──────────────── 📊 Session Summary ──────────────────╮
│  Total TCP packets captured: 42                       │
│  Session duration           : 18.3s                   │
│  Log saved to               : captured_packets.json   │
╰───────────────────────────────────────────────────────╯
```

---

## Log File

Each captured packet is appended to the JSON log in real-time.

**Example `captured_packets.json`:**

```json
[
  {
    "packet_no": 1,
    "timestamp": "2024-06-01T14:23:01.457812",
    "src_ip": "192.168.1.5",
    "dst_ip": "93.184.216.34",
    "src_port": 54321,
    "dst_port": 443,
    "seq": 1234567890,
    "ack": 0,
    "window": 65535,
    "flags": {
      "FIN": false,
      "SYN": true,
      "RST": false,
      "PSH": false,
      "ACK": false,
      "URG": false
    },
    "flag_meaning": "Connection Request (SYN)"
  }
]
```

---

## How It Works

### Packet Capture
Scapy's `sniff()` places the network card in **promiscuous mode** and captures all frames. A BPF filter (`tcp` or `tcp port N`) is applied at the kernel level for efficiency.

### TCP 3-Way Handshake Detection
The `HandshakeTracker` maintains a state machine per connection (identified by the 4-tuple `src_ip:src_port ↔ dst_ip:dst_port`):

```
Client                    Server
  │──── SYN ────────────►│   → "Connection initiation detected"
  │◄─── SYN-ACK ─────────│   → "Handshake in progress"
  │──── ACK ────────────►│   → "Connection established"
```

### Flag Decoding
Each TCP flag is extracted by bitmasking the `flags` field from the Scapy `TCP` layer, then matched to a human-readable description.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` | Run with `sudo` / as Administrator |
| `Interface not found` | Use `--list-interfaces` to see valid names |
| No packets shown | Check your interface; try without `--port` first |
| Scapy not found | `pip install scapy` |
| Rich not found | `pip install rich` |
| Windows users | Use Npcap instead of WinPcap; run as Administrator |

---

## License

MIT — free to use, modify, and distribute.
