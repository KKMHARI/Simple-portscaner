# Simple Port Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-brightgreen.svg)](https://www.python.org/downloads/)
[![Open Source](https://img.shields.io/badge/Open%20Source-Yes-brightgreen)](LICENSE)

A fast, lightweight, and open-source TCP/UDP port scanner and service banner grabber built with **Python's standard library**. It runs out-of-the-box on Linux, Windows, and macOS without requiring any third-party dependencies.

> **Disclaimer**: Only scan systems that you own or have explicit authorization to test.

---

## Features

- **Zero External Dependencies**: Runs entirely on Python's standard library.
- **TCP & Best-Effort UDP Scanning**: Supports standard TCP connect scans as well as `--udp` datagram probes.
- **Service & TLS Banner Grabbing**: Detects server software versions (e.g. OpenSSH, Apache, Nginx, and HTTPS/TLS servers) on open ports (`-b`, `--banner`).
- **Parallel Multi-Host CIDR & Subnet Scanning**: Pools `(host, port)` tasks across targets for fast scanning of CIDR blocks (`192.168.1.0/24`), IPv4/IPv6 ranges (`10.0.0.1-50`), or `-iL targets.txt`.
- **Flexible Port Selection**: Specify custom lists/ranges (`-p 22,80,8000-8080`), `--top-ports N`, or `--all-ports` (`-p -` / `-p all`).
- **Export Formats & Filtering**: Save clean output directly to **JSON**, **CSV**, or formatted text tables (`-o results.json`), with `--open-only` filtering.
- **Live Output, Rate Limiting & ANSI Colors**: Instant terminal streaming, `--rate-limit`, `-q`/`--quiet`, `-4`/`-6` IP family selection, and `--no-color`.
- **Graceful Interrupts**: Cleanly handles `Ctrl+C` without dumping tracebacks or hanging on pending tasks.
- **Open Source**: Licensed under the permissive **MIT License**.

---

## Installation & Setup

Clone the repository:

```bash
git clone https://github.com/KKMHARI/Simple-portscaner.git
cd Simple-portscaner
```

No package installation is necessary to run the scanner. If you wish to run unit tests or linting tools, install development dependencies:

```bash
pip install -r requirements.txt
```

You can also install it as a command-line tool:

```bash
pip install .
```

---

## Quick Start

### 1. Basic Scan
Scan common ports on a single host:
```bash
python portscan.py 127.0.0.1
```

### 2. Custom Port Range or Top Ports
Scan specific ports, top N ports, or all 65,535 ports:
```bash
python portscan.py example.com -p 22,80,443,8000-8080
python portscan.py example.com --top-ports 50
python portscan.py 127.0.0.1 --all-ports
```

### 3. Banner Grabbing (TCP & HTTPS/TLS)
Inspect service banners and software versions on open ports:
```bash
python portscan.py 192.168.1.1 -p 21,22,80,443 --banner
```

### 4. Subnet / CIDR Scan
Scan an entire subnet or IP range across all workers:
```bash
python portscan.py 192.168.1.0/24 -p 22,80,443
python portscan.py 10.0.0.1-50 -p 80,443
```

### 5. Multi-Target File & Filtered JSON Export
Read targets from a file and export only open ports to JSON:
```bash
python portscan.py -iL targets.txt -p 80,443,8080 --open-only -o results.json
```

---

## Command Options

```text
usage: portscan.py [-h] [-iL TARGETS_FILE]
                   [-p PORTS | --all-ports | --top-ports TOP_PORTS] [--udp]
                   [-4 | -6] [-t TIMEOUT] [-w WORKERS]
                   [--rate-limit RATE_LIMIT] [-b] [--show-closed]
                   [--open-only] [-o OUTPUT] [-f {json,csv,table}] [-q]
                   [--no-color] [-V]
                   [hosts ...]
```

| Flag | Name | Description |
| :--- | :--- | :--- |
| `hosts` | Positional | One or more hostnames, IPs, CIDR blocks, or IP ranges |
| `-iL` | `--targets-file` | Load target list from a file (one host per line) |
| `-p` | `--ports` | Ports list (e.g. `22,80,443`), range (`1-1024`), or `all`/`-` |
| | `--all-ports` | Scan all 65,535 ports |
| | `--top-ports` | Scan the top `N` common ports (`1-100`) |
| | `--udp` | Perform best-effort UDP scan instead of TCP connect scan |
| `-4` / `-6` | `--ipv4` / `--ipv6` | Force IPv4 or IPv6 address resolution |
| `-t` | `--timeout` | Socket connection timeout in seconds (default: `0.75`) |
| `-w` | `--workers` | Maximum parallel threads (default: `64`) |
| | `--rate-limit` | Max probes per second across workers (`0` = unlimited) |
| `-b` | `--banner` | Attempt service banner grabbing (including TLS) on open ports |
| | `--show-closed` | Display closed and filtered/timed-out ports in output |
| | `--open-only` | Only include open ports when exporting to a file |
| `-o` | `--output` | Save results to file (auto-detects `.json`, `.csv`, `.txt`) |
| `-f` | `--format` | Output format: `json`, `csv`, or `table` |
| `-q` | `--quiet` | Minimal terminal output (only show discovered open ports) |
| | `--no-color` | Disable ANSI color highlighting in terminal |
| `-V` | `--version` | Show program version and exit |

---

## Running Tests

Run the built-in test suite:

```bash
python -m unittest discover -s tests -v
```

---

## License

This project is open-source and released under the [MIT License](LICENSE). Feel free to use, modify, and distribute it.
