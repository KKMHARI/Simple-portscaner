# Port Scanner Detailed Usage Guide

## Basic Command Syntax

```bash
python portscan.py [HOSTS...] [OPTIONS]
```

Or when installed with `pip install .`:

```bash
portscan [HOSTS...] [OPTIONS]
```

---

## Specifying Targets

You can pass single hosts, hostnames, CIDR network blocks, IP ranges, or a file list:

### 1. Hostnames and Single IPs
```bash
python portscan.py 127.0.0.1
python portscan.py scanme.nmap.org -4
python portscan.py 192.168.1.1 192.168.1.254
```

### 2. CIDR Subnets
Scan all hosts in a subnet (up to 65,536 hosts per target):
```bash
python portscan.py 192.168.1.0/24 -p 22,80,443
```

### 3. IP Ranges
Scan a continuous range of IPv4 or IPv6 addresses:
```bash
python portscan.py 10.0.0.1-10.0.0.50 -p 80,443
# Or using IPv4 suffix notation:
python portscan.py 192.168.1.10-50 -p 22,80
```

### 4. Reading Targets from a File (`-iL`)
Create a file, e.g., `targets.txt`:
```text
# Internal servers
192.168.1.1
192.168.1.100
# External web servers
example.com
```

Scan all targets in the file:
```bash
python portscan.py -iL targets.txt -p 80,443,8080
```

---

## Selecting Ports (`-p`, `--top-ports`, `--all-ports`)

If omitted, the scanner checks a default list of 22 standard services (SSH, HTTP, HTTPS, MySQL, RDP, etc.).

### Comma-separated list & ranges:
```bash
python portscan.py example.com -p 21,22,80,443,3306,8080
python portscan.py example.com -p 1-1024
python portscan.py example.com -p 22,80,443,8000-8080
```

### Top N or All Ports:
```bash
python portscan.py example.com --top-ports 50
python portscan.py 127.0.0.1 --all-ports
```

---

## UDP Scanning (`--udp`)

Run a best-effort UDP scan (sends protocol probes on common ports like DNS/53 and NTP/123):
```bash
python portscan.py 192.168.1.1 --udp -p 53,123,161 --show-closed
```

---

## Service & TLS Banner Grabbing (`-b`, `--banner`)

Add `-b` or `--banner` to interrogate open ports (including TLS/HTTPS ports like 443 and 8443):

```bash
python portscan.py 192.168.1.1 -p 21,22,80,443 --banner
```

Example output with banner grabbing:
```text
PORT       STATE          SERVICE       BANNER                      DETAIL
-----------------------------------------------------------------------------------
22/tcp     open           ssh           SSH-2.0-OpenSSH_8.9p1       0.8 ms
80/tcp     open           http          Server: nginx/1.18.0        1.2 ms
443/tcp    open           https         Server: nginx/1.18.0 [TLSv1.3] 4.5 ms
```

---

## Exporting Results (`-o`, `-f`, `--open-only`)

### Export only open ports to JSON:
```bash
python portscan.py example.com -p 80,443 --banner --open-only -o results.json
```

### Export to CSV or Table:
```bash
python portscan.py 192.168.1.0/24 -p 22,80,443 -o results.csv
python portscan.py 192.168.1.0/24 -p 22,80,443 -f table -o results.txt
```

---

## Performance, Rate Limiting & Output

### Timeout (`-t`), Workers (`-w`), and Rate Limit (`--rate-limit`)
```bash
python portscan.py 192.168.1.1 -t 0.3 -w 128
python portscan.py example.com -p 1-1000 --rate-limit 100
```

### Quiet & Plain-Text Mode
```bash
python portscan.py 192.168.1.0/24 -p 22,80 --quiet --no-color
```
Or set the environment variable `NO_COLOR=1`.
