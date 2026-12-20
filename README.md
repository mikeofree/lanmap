# lanmap

A single-file Python CLI for mapping and auditing the local networks a host is on: subnet/device
discovery, port scanning, passive recon, traffic analysis, and a set of local security checks,
driven by an interactive menu or by flags for scripting.

Only scan networks and hosts you own or have explicit permission to test.

<img width="1468" height="1246" alt="image" src="https://github.com/user-attachments/assets/8a82d2ad-68cd-45d1-9003-e2320f6edfbf" />


## Requirements

- Python 3.8+
- `nmap` on `PATH`
- `pip install psutil` (recommended)
- Root/sudo for MAC addresses, OS fingerprinting, packet capture, and anything that opens a raw
  socket

Most other tools (`tcpdump`, `snmpget`/`snmpwalk`, `iperf3`, `dig`, `curl`, etc.) are optional and
gate individual features rather than the whole script. Run the script once and it tells you
exactly what's missing and how to install it; see [Dependencies](#dependencies).

## Install

```sh
git clone https://github.com/mikeofree/lanmap.git
cd lanmap
chmod +x lanmap.py
```

No build step, no virtualenv requirement: it's one file.

## Usage

Interactive menu (recommended for first use):

```sh
sudo ./lanmap.py
```

Or drive it directly from the CLI for scripting/cron:

```sh
sudo ./lanmap.py --top 100              # discover hosts, scan top 100 ports
sudo ./lanmap.py -s 10.0.0.0/24 --versions --os
./lanmap.py --list                      # show detected subnets and exit
./lanmap.py --traceroute 8.8.8.8
sudo ./lanmap.py --top-traffic eth0 --seconds 60
```

Run `./lanmap.py --help` for the full flag list; every menu item has a CLI equivalent.

## Dependencies
 
`check_deps()` runs automatically at startup and tells you exactly what's missing. These are the
tools behind it:
 
**Required** (core scanning/recon with no fallback):
 
| Tool | Used for |
|---|---|
| `nmap` | Host/port scanning |
| `tcpdump` | Packet capture (Watch, Top Traffic, Protocol Statistics, Honeypot) |
| `ip`, `ss` | Interfaces, routes, ports, connections |
| `ping` | Ping Health, GeoIP Block Test |
| `openssl` | TLS/cert checks |
| `snmpget`, `snmpwalk` | SNMP Discover/Walk/Sweep |
| `traceroute` (or `tracepath`) | Tracert |
| `dig` | DNS Lookup |
| `curl` | WAN Bandwidth Test |
| `iperf3` | LAN Bandwidth Test |
| `psutil` (Python package) | Interface/connection details |
 
**Optional** (each gates one feature that already degrades gracefully without it):
 
| Tool | Used for |
|---|---|
| `ufw`, `nft`, `iptables` | Local Firewall Audit (any one is enough) |
| `nmcli`, `iw` | WiFi Scan |
| `dd` | Bandwidth Test (WAN upload) |
| `sysctl`, `uname`, `aa-status`, `getenforce` | System Hardening |
 
Install everything:
 
```sh
sudo apt install -y nmap tcpdump iproute2 iputils-ping openssl snmp traceroute dnsutils curl \
  iperf3 python3-psutil ufw network-manager coreutils procps apparmor-utils
```
 
## Features

### Scan & Discovery
| | |
|---|---|
| ICMP / Common / Verbose / All Ports / Single Port | Host and port discovery at increasing depth: ping sweep, top ~100 ports, +service versions, full 65535, or a single port/host check |
| SNMP Discover / Walk / Sweep | Find devices answering on 161/162, walk a device's OIDs, or test a community string across a subnet |

### Network & Passive Recon
| | |
|---|---|
| LAN Recon | VLAN/DHCP/ARP/mDNS recon, no packets sent |
| ARP | This host's ARP cache (device + vendor) |
| Capture | Save raw packets to a `.pcap` (optional BPF filter) |
| Watch/Listen | Live scrolling packet feed, notable ports highlighted |
| Honeypot | Alert on any traffic to an unused canary IP |
| Top Traffic | Live tally of bytes sent/received per host, from a live capture |
| Local Interfaces | This host's own interfaces + routing table |
| Local Ports | This host's own listening ports + active connections |
| Multicast/Broadcast | Live counter for storms/noisy traffic |
| Protocol Statistics | Tally traffic by protocol/port over a capture window (TCP/UDP/ICMP/ARP breakdown) |
| Connection Monitor | Live view of active connections, LAN/WAN tagged, labeled, ports in use; Docker/VM bridge peers filtered out |
| Ping Health | Loss %, min/avg/max/jitter over N pings |
| Tracert | Traceroute to one host (ICMP/UDP/TCP probe modes) |
| Gateway/DNS/DHCP | Default gateway sanity check, DNS resolution, DHCP server discovery |
| WiFi Scan | Nearby SSIDs/signal/security, flags possible rogue APs |
| MTU Test | Find path MTU to a host; flags fragmentation issues |
| DNS Lookup | A, AAAA, MX, TXT, NS, CNAME |
| Bandwidth Test | Upload/download throughput, LAN (iperf3) or WAN |
| SMTP Check | Banner-grab mail ports 25/465/587, checks STARTTLS |

### Security
*(opt-in: some of these send real login/auth attempts; only point them at hosts you own or are
authorized to test)*

| | |
|---|---|
| Local Port Audit | Flag potentially unnecessary exposed services on this host |
| Local Firewall Audit | ufw / nftables / iptables rules, default policies |
| DB Auth | Check if Redis/Mongo/Elasticsearch/Postgres/MySQL answer with no auth |
| Default Creds | ssh/ftp/http/redis/weblogin default logins |
| SSH Audit | Review local SSH configuration and algorithms |
| GeoIP Block Test | Ping servers in different regions, allowed/blocked, latency |
| System Hardening | Common security configuration weaknesses on this host |
##

### Screenshots

```
(Scan Verbose)
```
<img width="916" height="786" alt="image" src="https://github.com/user-attachments/assets/bf818c78-b609-40ab-ad3c-527fa75f6a6b" />

```
(BPF Filter for Scans)
```
<img width="633" height="288" alt="image" src="https://github.com/user-attachments/assets/ef0a7230-3194-42ab-9dcf-b976e8196d98" />
 
```
(Passive - Protocol Statistics)
```
<img width="933" height="197" alt="image" src="https://github.com/user-attachments/assets/39ddc572-875b-40d6-9a7c-b7a3f2990883" />
 
```
(LAN Reconnaissance)
```
<img width="622" height="726" alt="image" src="https://github.com/user-attachments/assets/5f1ececb-bf50-41c4-8abb-e202233b8c8e" />

```
(Top Traffic)
```
<img width="1303" height="424" alt="image" src="https://github.com/user-attachments/assets/e36961a2-2506-4535-b7fb-605f515f7638" />


##
### Reports
| | |
|---|---|
| Exposure Audit | Consolidated risky-findings report across saved scans |
| Inventory | Every known host: label, vendor, OS, ports, last seen |
| Full Report | Runs scan/SNMP/LAN recon/ARP/top traffic/ping/gateway/MTU/interfaces/ports/multicast in sequence, saves one transcript |

### Labels
Name or edit labels for devices found in scans, used throughout the output above.

## Output

Scan data and reports are written to two separate directories, each file named for the option
that produced it:

```
lanmap-scans/
  scan-common-20261219-142544.json
  scan-common-20261219-142544.csv
  snmp-discover-20261219-142611.json
  captures/capture-20261219-143002.pcap

lanmap-reports/
  inventory-report-20261219-142544.txt
  exposure-audit-report-20261219-142611.txt
  full-report-20261219-150233.txt
```

Scans and reports are both JSON/CSV/text, nothing proprietary, safe to diff, grep, or feed into
other tooling.

## Notes

- Secret-bearing checks (SNMP community strings, default-credential pairs) are interactive-menu
  only and never appear as CLI arguments, so they don't end up in shell history or `ps`.
- Active scanning options send real traffic (and in some cases real login attempts) to the
  targets you point them at. Passive options only read what's already on the wire or already
  configured on this host.
