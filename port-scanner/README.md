# portscan: an asyncio TCP port scanner

A small, dependency-free TCP connect port scanner written in Python. It scans hundreds of
ports concurrently with `asyncio`, classifies each port as **open**, **closed** or
**filtered**, can grab service banners, and prints results as a table, JSON or CSV.

It was built as a portfolio project to show how port scanning works under the hood and
how to build a security tool with guardrails, not as a replacement for Nmap.

> ## ⚠️ Authorized use only
>
> Only scan systems you own or have **explicit, written permission** to test. Scanning
> networks without authorization can be illegal (for example under the U.S. Computer
> Fraud and Abuse Act or the UK Computer Misuse Act) and usually breaks your ISP's or
> cloud provider's terms of service.
>
> To make accidents less likely, `portscan` **refuses public IP addresses by default**.
> Loopback (`127.0.0.1`, `::1`), private (RFC 1918, IPv6 ULA) and link-local addresses
> work out of the box. To scan a public host you are authorized to test, add
> `--i-have-permission`. Each run is also capped at 256 hosts.

## Features

- Full TCP handshake ("connect") scanning, so no root or raw sockets needed
- Concurrent scanning with a configurable connection limit shared across all hosts
- Targets as hostnames, IPv4/IPv6 addresses or CIDR blocks (`192.168.1.0/28`)
- Port specs like `22,80,443,8000-8100`, or `--top` for 32 common ports
- Open / closed / filtered classification and connection latency
- Optional banner grabbing (`-b`) to identify services such as SSH or SMTP
- Table, JSON and CSV output
- Standard library only; Python 3.10+; works on Linux, macOS and Windows

## Quick start

```bash
cd port-scanner
python -m portscan 127.0.0.1 --top
```

Or install it as a command:

```bash
pip install -e ".[dev]"
portscan 127.0.0.1 -p 1-1024
```

## Usage

```text
portscan [-h] [-p PORTS | --top] [-t TIMEOUT] [-c CONCURRENCY] [-b]
         [-o {csv,json,table}] [-a] [--i-have-permission] [--version]
         targets [targets ...]
```

| Option | Description |
| --- | --- |
| `-p, --ports` | Ports to scan, e.g. `22,80,8000-8100`. Default: the `--top` list |
| `--top` | Scan a built-in list of 32 common ports |
| `-t, --timeout` | Seconds to wait for each connection (default `1.0`, or `3.0` on Windows) |
| `-c, --concurrency` | Maximum simultaneous connections (default `200`) |
| `-b, --banner` | Read up to 256 bytes from open ports to identify the service |
| `-o, --output` | `table` (default), `json` or `csv` |
| `-a, --all` | Also list closed and filtered ports |
| `--i-have-permission` | Allow public targets you are authorized to scan |

Exit codes: `0` success, `2` bad arguments, `3` target refused by the authorization guard.

### Examples

Start a local web server, then scan for it:

```bash
python -m http.server 8000 --bind 127.0.0.1 &
python -m portscan 127.0.0.1 -p 20-25,8000,8080 -b -a
```

```text
Scan report for 127.0.0.1
  PORT      STATE     SERVICE       BANNER
  20/tcp    closed    ftp-data
  21/tcp    closed    ftp
  22/tcp    closed    ssh
  23/tcp    closed    telnet
  24/tcp    closed    -
  25/tcp    closed    smtp
  8000/tcp  open      -
  8080/tcp  closed    http-alt

Done: 1 host(s), 8 port(s) each, 1 open, in 1.00s
```

Scan a small home lab subnet and save JSON:

```bash
python -m portscan 192.168.1.0/28 --top -o json > lab-scan.json
```

A public target is refused unless you confirm you are authorized:

```text
$ python -m portscan 8.8.8.8
refused: 8.8.8.8 (8.8.8.8) is a public address. Only scan systems you own or have
written permission to test, then re-run with --i-have-permission.
```

## How it works

For every `(host, port)` pair the scanner calls `asyncio.open_connection`, which performs
a full TCP three-way handshake:

| What happens | Result |
| --- | --- |
| Handshake completes (SYN, SYN-ACK, ACK) | **open**: a service is listening |
| Host replies with a RST (connection refused) | **closed**: host is up, nothing listening |
| No reply before the timeout, or the network is unreachable | **filtered**: likely a firewall dropping packets |

An `asyncio.Semaphore` limits how many connections are in flight at once, so a scan of
thousands of ports stays fast without exhausting file descriptors. With `-b`, the scanner
waits briefly for the service to speak first (SSH, SMTP, FTP and many others send a
greeting) and records the first line.

On Windows, the TCP stack retries a connection that was refused (answered with RST) for
about two seconds before giving up. That is why the default timeout is 3 seconds there:
with a shorter timeout, closed ports would be reported as filtered.

A connect scan is easy to detect and is logged by most services, unlike the "half-open"
SYN scans that tools like Nmap can do with raw sockets. That trade-off keeps this tool
simple and usable without administrator rights.

## Project layout

```text
port-scanner/
├── portscan/
│   ├── cli.py       # argument parsing, exit codes, ethics notice
│   ├── scanner.py   # asyncio probing and result models
│   ├── targets.py   # port/target parsing and the authorization guard
│   └── output.py    # table, JSON and CSV formatters
├── tests/           # pytest suite using a local test server, no network needed
└── pyproject.toml
```

## Running the tests

```bash
pip install pytest
python -m pytest
```

The tests start a throwaway TCP server on `127.0.0.1` and simulate firewalled ports, so
they never touch the network.

## Ideas for future work

- UDP scanning
- Service fingerprinting beyond banners (HTTP `HEAD`, TLS certificate details)
- Rate limiting in packets per second
- Comparing two scans to spot newly opened ports

## License

Apache 2.0, the same as the rest of this repository (see `LICENSE.txt`).
