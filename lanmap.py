#!/usr/bin/env python3
"""lanmap: map the local networks this machine is on (subnets, devices, open ports).

Only scan networks you own or have permission to test.

Requires: Python 3.8+, nmap on PATH, and (recommended) `pip install psutil`.
Run with sudo / an Administrator shell to get MAC addresses, vendors and --os.

  sudo lanmap.py                   interactive menu
  lanmap.py --list                 show detected subnets
  sudo lanmap.py --top 100         discover hosts + scan top 100 ports
  sudo lanmap.py -s 192.168.1.0/24 --versions --os
  sudo lanmap.py --discover-only
  sudo lanmap.py --listen eth0    passive VLAN tag check (needs tcpdump)
  lanmap.py --traceroute 8.8.8.8  traceroute to a host
  sudo lanmap.py --capture --iface eth0 --bpf "port 443"   save a .pcap file
  sudo lanmap.py --watch eth0     live scrolling packet feed, notable ports highlighted
  lanmap.py --arp                 show this host's ARP cache (device + vendor)
  lanmap.py --port-check 10.0.0.5 --check-ports 22,80,443
  lanmap.py --ping-health --hosts 10.0.0.1,10.0.0.5 --count 10
  lanmap.py --exposure-audit      risky findings across all saved scans
  lanmap.py --inventory           every known host across all saved scans
  lanmap.py --gateway-check       sanity-check the default gateway and DNS
  sudo lanmap.py --top-traffic eth0   live tally of bytes sent/received per host
  lanmap.py --db-check 10.0.0.5 --db-ports 6379,27017,9200
  sudo lanmap.py --honeypot 10.0.0.250 --iface eth0
  lanmap.py --wifi-scan           nearby SSIDs/signal/security
  (default-credential checks are interactive-menu only, to keep passwords off the CLI/ps list)
"""
import argparse, csv, ipaddress, json, os, re, select, shutil, socket, struct, subprocess, sys, tempfile, \
    threading, time
import html, html.parser, http.client, ssl, urllib.parse
import xml.etree.ElementTree as ET
from collections import deque, Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
VIRTUAL = ("docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "tun", "tap", "utun", "wg", "tailscale", "zt")

# Allow-list (not VIRTUAL's deny-list) of 'real' NIC name prefixes, for the menu's startup banner:
# physical ethernet (legacy eth*, and the predictable eno*/ens*/enp*/enx* names udev assigns),
# wifi (wlo*/wlan*/wlp*), bonds, and Tailscale - which VIRTUAL excludes elsewhere (it behaves like
# a tunnel for traffic-classification purposes) but which hands out a genuinely routable address
# worth seeing here. Deliberately narrow - add more prefixes (zt for ZeroTier, etc.) if needed.
REAL_NIC_PREFIXES = ("eth", "eno", "ens", "enp", "enx", "wlo", "wlan", "wlp", "bond", "tailscale")

# Where raw scan data (scan-*.json/csv, snmp-discover-*.json, .pcap captures, etc.) lives, and
# where the human-readable report files (exposure audit, inventory, full report) get written.
SCANS_DIR = Path("lanmap-scans")
REPORTS_DIR = Path("lanmap-reports")


def is_private(net):
    return any(net.subnet_of(p) for p in PRIVATE)


def ip_is_private(ip):
    """True/False for a plain IP string, None if it doesn't parse (e.g. IPv6, a hostname)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return any(addr in net for net in PRIVATE)


def clean(text):
    """Names and banners come from other devices: strip control characters."""
    return "".join(c for c in str(text) if c.isprintable())


def interface_addresses():
    """Yield (interface, ip, netmask_or_prefix) for IPv4 interfaces that are up."""
    try:
        import psutil
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            if name in stats and stats[name].isup:
                for a in addrs:
                    if a.family == socket.AF_INET and a.netmask:
                        yield name, a.address, a.netmask
    except ImportError:
        if not shutil.which("ip"):
            sys.exit("Install psutil (pip install psutil) or pass --subnet.")
        out = subprocess.run(["ip", "-j", "-4", "addr", "show", "up"],
                             capture_output=True, text=True, check=True).stdout
        for iface in json.loads(out):
            for a in iface.get("addr_info", []):
                yield iface["ifname"], a["local"], a["prefixlen"]


def detect_subnets(include_virtual, max_prefix):
    found = {}
    for name, ip, mask in interface_addresses():
        net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
        if not is_private(net) or net.prefixlen >= 31:
            continue
        if not include_virtual and name.lower().startswith(VIRTUAL):
            continue
        note = ""
        if net.prefixlen < max_prefix:  # avoid accidentally sweeping 65k+ addresses
            note = f"narrowed from /{net.prefixlen}"
            net = ipaddress.ip_network(f"{ip}/{max_prefix}", strict=False)
        found[net] = {"interface": name, "local_ip": ip, "note": note}
    return found


def run_nmap(args):
    # --noninteractive (nmap's own documented flag) + stdin=DEVNULL: nmap puts the terminal into
    # raw/no-echo mode by default to catch runtime keystrokes (v/V for verbosity, etc.) whenever
    # stdin is a tty - and since here its output is piped (-oX -, capture_output), it can fail to
    # restore that on exit, leaving the parent shell's terminal unusable afterward (even to
    # Ctrl+C) until `stty sane`/a fresh terminal. Both belt-and-suspenders: --noninteractive turns
    # the feature off outright, and stdin=DEVNULL means there's no tty for it to touch even if not.
    proc = subprocess.run(["nmap", "--noninteractive", *args, "-oX", "-"], capture_output=True,
                          text=True, errors="replace", stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        sys.exit(f"nmap failed: {proc.stderr.strip()}")
    return ET.fromstring(proc.stdout)


NMAP_LIVE_REFRESH_SECS = 2.0
NMAP_STATS_RE = re.compile(r"Stats: (\d+:\d+:\d+) elapsed;.*?(\d+) hosts completed \((\d+) up\)")
NMAP_TIMING_RE = re.compile(r"About ([\d.]+)% done")


def run_nmap_live(args, label):
    """Same job as run_nmap(), but for a scan that can take a while: asks nmap for a periodic
    progress line (--stats-every) and shows whatever it reports, or at minimum a plain
    elapsed-time tick if nmap hasn't said anything yet - so the terminal never goes quiet and
    looks stalled. Falls back to one final table only when output isn't a live terminal.

    stdout (the XML result) and stderr (progress text) are drained on their own threads the whole
    time nmap runs, not just at the end - a scan with a lot of hosts/ports produces XML well past
    a pipe's OS buffer size, and reading it only after the process exits would deadlock against
    nmap blocking on a full pipe while we block waiting for it to exit."""
    live = sys.stdout.isatty()
    # --noninteractive + stdin=DEVNULL: see run_nmap() - same terminal-corruption risk, same fix.
    proc = subprocess.Popen(["nmap", "--noninteractive", *args, "--stats-every", "2s", "-oX", "-"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                            stdin=subprocess.DEVNULL)
    state = {"done": None, "up": None, "pct": None}
    stdout_chunks = []

    def drain_stdout():
        for chunk in iter(lambda: proc.stdout.read(65536), ""):
            stdout_chunks.append(chunk)

    def tail_stderr():
        for line in proc.stderr:
            m = NMAP_STATS_RE.search(line)
            if m:
                state["done"], state["up"] = int(m.group(2)), int(m.group(3))
            m2 = NMAP_TIMING_RE.search(line)
            if m2:
                state["pct"] = float(m2.group(1))

    t_out = threading.Thread(target=drain_stdout, daemon=True)
    t_err = threading.Thread(target=tail_stderr, daemon=True)
    t_out.start()
    t_err.start()

    start = last_draw = time.monotonic()
    try:
        while proc.poll() is None:
            time.sleep(0.2)
            now = time.monotonic()
            if live and now - last_draw >= NMAP_LIVE_REFRESH_SECS:
                bits = [f"{int(now - start)}s elapsed"]
                if state["pct"] is not None:
                    bits.append(f"{state['pct']:.0f}% done")
                if state["done"] is not None:
                    bits.append(f"{state['done']} host(s) checked ({state['up']} up)")
                sys.stdout.write("\r\033[K" + paint(f"[*] {label}: " + ", ".join(bits) + " ...", BRAND_DIM))
                sys.stdout.flush()
                last_draw = now
    except KeyboardInterrupt:
        proc.terminate()
        proc.wait()
        t_out.join(timeout=2)
        t_err.join(timeout=1)
        if live:
            sys.stdout.write("\r\033[K")
        raise
    proc.wait()
    t_out.join(timeout=2)
    t_err.join(timeout=1)
    if live:
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()
    if proc.returncode != 0:
        sys.exit(f"nmap failed (exit {proc.returncode})")
    return ET.fromstring("".join(stdout_chunks))


def parse_hosts(root):
    hosts = {}
    for h in root.findall("host"):
        if h.find("status").get("state") != "up":
            continue
        info = {"ip": "", "mac": "", "vendor": "", "hostname": "", "os": "", "ports": []}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                info["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                info["mac"] = a.get("addr")
                info["vendor"] = clean(a.get("vendor", ""))
        name = h.find("hostnames/hostname")
        if name is not None:
            info["hostname"] = clean(name.get("name"))
        match = h.find("os/osmatch")
        if match is not None:
            info["os"] = clean(f"{match.get('name')} ({match.get('accuracy')}%)")
        for p in h.findall("ports/port"):
            if p.find("state").get("state") != "open":
                continue
            s = p.find("service")
            s = s if s is not None else {}
            if s.get("tunnel") == "ssl" and s.get("name") == "http":
                s = dict(s.attrib, name="https")
            version = " ".join(filter(None, (s.get("product"), s.get("version"))))
            info["ports"].append({"port": int(p.get("portid")), "proto": p.get("protocol"),
                                  "service": clean(s.get("name", "")), "version": clean(version)})
        hosts[info["ip"]] = info
    return hosts


def common_ports(top):
    """nmap's top N TCP ports plus the ones used for device hints."""
    info = run_nmap(["--top-ports", str(top)]).find("scaninfo")
    extra = sorted(set(HINTS) | set(WEB_PORTS))
    return info.get("services") + "," + ",".join(map(str, extra))


def scan(net, a, privileged):
    banner(f"SCANNING {net}")
    print(f"[*] Discovering hosts on {net} ...")
    hosts = parse_hosts(run_nmap_live(["-sn", str(net)], "Discovering hosts"))
    print(f"    {len(hosts)} host(s) up")
    for h in hosts.values():
        h["scanned"] = ""
    if a.discover_only or not hosts:
        return hosts
    args = ["-Pn", f"-T{a.timing}", "--host-timeout", a.host_timeout]
    if a.ports:
        args += ["-p", a.ports]
    elif a.udp:
        args += ["--top-ports", str(a.top)]
    else:
        args += ["-p", common_ports(a.top)]
    args.append("-sS" if privileged else "-sT")
    if a.udp:
        args += ["-sU"]
    if a.versions:
        args.append("-sV")
    if a.os:
        args.append("-O")
    print(f"[*] Scanning ports on {len(hosts)} host(s); this can take a while ...")
    for ip, result in parse_hosts(run_nmap_live(args + list(hosts), "Scanning ports")).items():
        old = hosts.get(ip, {})
        # keep discovery data the second pass did not return
        hosts[ip] = {k: v or old.get(k, v) for k, v in result.items()}
        hosts[ip]["scanned"] = a.ports or (f"udp-top{a.top}" if a.udp else f"top{a.top}+hints")
    check_web(hosts)
    check_redfish(hosts)
    check_banners(hosts)
    return hosts


def default_gateways():
    if not shutil.which("ip"):
        return set()
    out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
    return {line.split()[2] for line in out.splitlines() if line.startswith("default via ")}


NAMES_FILE = Path(__file__).resolve().with_name("lanmap-names.csv")
MAC_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")


def load_names():
    """MAC -> your label, from lanmap-names.csv next to the script."""
    if not NAMES_FILE.exists():
        return {}
    with open(NAMES_FILE, newline="", encoding="utf-8-sig") as f:
        return {r[0].strip().lower(): clean(r[1].strip()) for r in csv.reader(f) if len(r) >= 2}


def save_name(mac, label):
    """Add or change a label; an empty label removes it."""
    names = load_names()
    if label:
        names[mac.lower()] = label
    else:
        names.pop(mac.lower(), None)
    with open(NAMES_FILE, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(sorted(names.items()))
    if os.environ.get("SUDO_UID"):  # keep the file editable without sudo
        os.chown(NAMES_FILE, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


MAC_PREFIX_PATHS = ("/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes")
_oui = None


def mac_vendor(mac):
    """OUI -> vendor name, from nmap's own local database (no network lookup). '' if unknown."""
    global _oui
    if _oui is None:
        _oui = {}
        for path in MAC_PREFIX_PATHS:
            p = Path(path)
            if not p.exists():
                continue
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line or line.startswith("#"):
                    continue
                prefix, _, name = line.partition(" ")
                if len(prefix) == 6:
                    _oui[prefix.upper()] = name.strip()
            break
    if not mac:
        return ""
    return _oui.get(re.sub(r"[^0-9a-fA-F]", "", mac)[:6].upper(), "")


def paint(text, code):
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{code}m{text}\033[0m"


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
REPORT_FILE_ENV = "LANMAP_REPORT_FILE"


def install_report_tee(path):
    """Wrap sys.stdout so everything printed also lands in `path` (ANSI codes stripped),
    appended - the normal, possibly colorized output on screen is untouched (this only adds a
    second, plain-text destination). Used for the Full Report (menu item Report - Full Report):
    some of its steps run in this same process (direct function calls), others as run_self()
    subprocesses - a plain child inherits LANMAP_REPORT_FILE from the environment and installs
    this same tee at its own startup (see main()), so every step's output - whichever way it
    runs - ends up in one combined transcript file, in order. Returns a restore() callable that
    undoes the wrap and closes the file; a one-shot child process can skip calling it (process
    exit cleans it up), but a long-lived caller (the report driver itself) must call it when done."""
    f = open(path, "a", encoding="utf-8")
    real_stdout = sys.stdout

    class _Tee:
        def write(self, s):
            real_stdout.write(s)
            if s:
                f.write(ANSI_RE.sub("", s))
                f.flush()
            return len(s)

        def flush(self):
            real_stdout.flush()

        def isatty(self):
            return real_stdout.isatty()

    sys.stdout = _Tee()

    def restore():
        sys.stdout = real_stdout
        f.close()

    return restore


def ding(text, color):
    """Print an alert line and ring the terminal bell."""
    print(paint(text, color))
    sys.stdout.write("\a")
    sys.stdout.flush()


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


# One consistent palette used throughout the tool, instead of a different color per section.
# Structure (banners, labels, identifiers) stays in the brand/muted family; color is reserved
# for what it actually means (red = alert, yellow = caution, green = healthy/success).
BRAND = "1;36"        # bold cyan   - section banners, the logo, primary headers
BRAND_DIM = "36"      # plain cyan  - identifiers inside a section (IPs, hostnames)
BRAND_FAINT = "2;36"  # dim cyan    - decorative flourish, menu item numbers
ACCENT = "1;35"       # bold magenta   - detected software/versions ("Software:")
ACCENT_DIM = "35"     # plain magenta  - detected device/vendor tags ("Likely:")
MUTED = "2"           # dim         - secondary/structural text, "no data" markers
NEUTRAL = "0"         # terminal default - nothing noteworthy either way
NEUTRAL_BOLD = "1"    # bold default - subheadings, row counts, plain emphasis
GOOD = "1;32"         # bold green   - healthy status (valid TLS, SSHv2, VLANs seen)
GOOD_BRIGHT = "1;92"  # vivid green  - explicit success confirmations
WARN = "33"           # yellow       - caution / informational notices
WARN_BOLD = "1;33"    # bold yellow  - stronger caution (soon-to-expire, changed since last scan)
ALERT = "1;31"        # bold red     - security alerts (weak TLS/SSH, ARP conflicts, rogue DHCP)
LINK = "4;34"         # underlined blue - clickable URLs


def banner(title, color=BRAND):
    """A section header that fills the terminal width, so output reads in clear blocks."""
    width = max(shutil.get_terminal_size((80, 24)).columns - len(title) - 4, 0)
    print("\n" + paint(f"── {title} " + "─" * width, color))


def fit(text, width):
    return (text if len(text) <= width else text[:width - 1] + "~").ljust(width)


# single open port -> what it suggests; these are hints, not proof
HINTS = {
    21: "FTP server", 23: "Telnet (insecure, unencrypted)",
    25: "mail server (SMTP)", 110: "mail server (POP3)", 143: "mail server (IMAP)",
    465: "mail server (SMTP submission)", 587: "mail server (SMTP submission)",
    993: "mail server (IMAPS)", 995: "mail server (POP3S)",
    53: "DNS server", 81: "camera (alt-http, Hikvision/Dahua)",
    88: "Windows Domain Controller (Kerberos)", 389: "LDAP directory (AD)", 636: "LDAPS directory (AD)",
    135: "Windows RPC", 139: "Windows/SMB (NetBIOS)", 445: "file server/NAS", 548: "file server/NAS",
    2049: "file server/NAS", 515: "printer (LPR)", 631: "printer", 9100: "printer",
    554: "camera/video (RTSP)", 7447: "camera/video (RTSP)", 8554: "camera/video (RTSP alt)",
    8000: "camera/video (common alt)", 34567: "camera (XMEye/generic DVR)", 37777: "camera (Dahua)",
    3389: "Windows/RDP", 5900: "VNC remote desktop", 5985: "Windows Remote Management (WinRM)",
    8291: "MikroTik (WinBox)", 1883: "MQTT broker (IoT)", 8883: "MQTT broker (TLS)",
    8123: "Home Assistant", 502: "Modbus (industrial control)", 44818: "EtherNet/IP (industrial)",
    5060: "VoIP (SIP)", 2000: "VoIP phone (Cisco SCCP)", 3478: "VoIP/STUN",
    1433: "Microsoft SQL Server", 1521: "Oracle DB", 3306: "MySQL/MariaDB", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 8086: "InfluxDB",
    2375: "Docker API (unauthenticated!)", 2376: "Docker API (TLS)", 6443: "Kubernetes API",
    9000: "Portainer / container mgmt", 9090: "Cockpit (Linux web admin)", 10000: "Webmin (Linux admin)",
    3000: "Grafana", 19999: "Netdata (monitoring)",
    8006: "Proxmox VE", 8007: "Proxmox Backup",
    32400: "Plex media server", 8096: "Jellyfin media server", 8920: "Emby media server",
    8989: "Sonarr (TV manager)", 7878: "Radarr (movie manager)", 8686: "Lidarr (music manager)",
    9091: "Transmission (torrent)", 51413: "Transmission (torrent, alt)",
    62078: "Apple device sync (iTunes/iOS)", 25565: "Minecraft server",
    # enterprise storage / directory / infra
    3260: "iSCSI target (SAN)", 111: "RPCbind (NFS)", 873: "rsync daemon",
    464: "Kerberos kpasswd (AD)", 3268: "AD Global Catalog", 3269: "AD Global Catalog (SSL)",
    5986: "Windows Remote Management (WinRM, TLS)", 1494: "Citrix ICA", 2598: "Citrix CGP",
    8500: "HashiCorp Consul", 8200: "HashiCorp Vault",
    5672: "RabbitMQ (AMQP)", 15672: "RabbitMQ management", 9092: "Kafka broker", 2181: "ZooKeeper",
    5601: "Kibana", 10050: "Zabbix agent", 10051: "Zabbix server", 8089: "Splunk management",
    8530: "WSUS", 8531: "WSUS (SSL)", 50000: "IBM Db2", 9042: "Cassandra (CQL)",
    # network/security appliances, VoIP, UPS/PDU - ports with no reliable product fingerprint
    4786: "Cisco Smart Install (exposed - CVE-prone, should be disabled)",
    3443: "Cisco ASA/ASDM management", 1720: "VoIP (H.323 call signaling)",
    3052: "APC UPS Network Management Card", 6547: "APC PowerChute Network Shutdown",
    6101: "Zebra label printer (ZPL)",
}
# combos of open ports that together suggest a device type no single port proves on its own
COMBOS = [
    ({80, 554}, "IP camera (web UI + RTSP)"),
    ({139, 445}, "Windows SMB file sharing"),
    ({88, 389, 445}, "Windows Domain Controller"),
    ({1883, 8123}, "smart home hub (Home Assistant + MQTT)"),
    ({32400, 8324}, "Plex media server"),
    ({389, 3268}, "AD Global Catalog server"),
    ({2181, 9092}, "Kafka + ZooKeeper cluster node"),
]
# substrings to match (lowercased) against nmap's product+version string, to flag enterprise
# software versions as their own line, same spot as the SSH/TLS detail lines
SOFTWARE_KEYWORDS = [
    ("apache tomcat", "Apache Tomcat"), ("coyote", "Apache Tomcat"),
    ("apache httpd", "Apache httpd"), ("apache/", "Apache httpd"),
    ("nginx", "nginx"), ("microsoft iis", "Microsoft IIS"), ("iis httpd", "Microsoft IIS"),
    ("microsoft sql server", "Microsoft SQL Server"), ("ms sql", "Microsoft SQL Server"),
    ("mariadb", "MariaDB"), ("mysql", "MySQL"), ("postgresql", "PostgreSQL"),
    ("oracle database", "Oracle DB"), ("oracle tns", "Oracle DB"), ("mongodb", "MongoDB"),
    ("openldap", "OpenLDAP"), ("samba smbd", "Samba (SMB)"), ("jenkins", "Jenkins"),
    ("gitlab", "GitLab"), ("elasticsearch", "Elasticsearch"), ("redis", "Redis"),
    ("jboss", "JBoss/WildFly"), ("wildfly", "JBoss/WildFly"),
    ("weblogic", "Oracle WebLogic"), ("websphere", "IBM WebSphere"),
    ("ibm db2", "IBM Db2"), ("cassandra", "Cassandra"), ("rabbitmq", "RabbitMQ"),
]
# network/security appliances and vendor hardware with no single distinctive port - matched
# against both nmap's product+version string and scraped web page titles instead
APPLIANCE_KEYWORDS = [
    ("sonicwall", "SonicWall firewall"), ("sonicos", "SonicWall firewall"),
    ("cisco adaptive security", "Cisco ASA firewall"), ("cisco asa", "Cisco ASA firewall"),
    ("cisco ios", "Cisco network device"), ("catalyst", "Cisco switch"),
    ("barracuda", "Barracuda appliance"),
    ("powerstore", "Dell PowerStore storage"), ("idrac", "Dell iDRAC (out-of-band mgmt)"),
    ("integrated dell remote access", "Dell iDRAC (out-of-band mgmt)"),
    ("ilo ", "HPE iLO (out-of-band mgmt)"), ("integrated lights-out", "HPE iLO (out-of-band mgmt)"),
    ("avaya", "Avaya VoIP system"), ("grandstream", "Grandstream VoIP device"),
    ("kyocera", "Kyocera printer"), ("xerox", "Xerox printer"),
    ("zebra", "Zebra label printer"), ("dymo", "DYMO label printer"),
    ("hikvision", "Hikvision NVR/camera"), ("dahua", "Dahua NVR/camera"),
    ("network video recorder", "NVR (video recorder)"),
    ("apc web/snmp", "APC UPS/PDU"), ("powerchute", "APC UPS (PowerChute)"),
    ("uninterruptible power", "UPS"), ("power distribution unit", "PDU"),
]
WEB_PORTS = {80: "http", 443: "https", 5000: "http", 5001: "https", 8006: "https", 8007: "https",
             8080: "http", 8443: "https", 9443: "https", 9999: "http", 81: "http", 3000: "http",
             8123: "http", 9000: "http", 9090: "http", 10000: "https", 32400: "http", 8096: "http",
             8920: "https", 8989: "http", 7878: "http", 8686: "http", 19999: "http"}


def ssh_line(banner):
    if banner.startswith("SSH-1."):
        return paint(f"SSH: {banner}  ! SSHv1 - deprecated and insecure", ALERT)
    return paint(f"SSH: {banner}", GOOD)


def tls_line(cert):
    bits = [cert["subject"]]
    if cert["sans"]:
        bits.append("SAN: " + ", ".join(cert["sans"]))
    if cert["self_signed"]:
        bits.append("self-signed")
    days = cert.get("days_left")
    if days is None:
        color, expiry = NEUTRAL, ""
    elif days < 0:
        color, expiry = ALERT, f"EXPIRED {cert['expires']}"
    elif days < 30:
        color, expiry = WARN_BOLD, f"expires {cert['expires']} ({days}d)"
    else:
        color, expiry = GOOD, f"expires {cert['expires']} ({days}d)"
    if expiry:
        bits.append(expiry)
    return paint("TLS: " + "  |  ".join(bits), color)


def software_hits(h):
    """Enterprise app/DB software + version, matched from nmap's product+version string -
    one (port, text) pair per open port that names something recognized. Uses nmap's own
    version text as-is (it already names the product); SOFTWARE_KEYWORDS is just the filter."""
    hits = []
    for p in h["ports"]:
        v = p["version"].lower()
        if not v:
            continue
        if any(key in v for key, _ in SOFTWARE_KEYWORDS):
            hits.append((p["port"], p["version"]))
    return hits


def software_line(port, text):
    return paint(f"Software: {text} (port {port})", ACCENT)


def device_types(h):
    """Likely device/vendor labels, each paired with the port(s) that triggered it."""
    open_tcp = {p["port"] for p in h["ports"] if p["proto"] == "tcp"}
    found = [(HINTS[port], str(port)) for port in sorted(open_tcp) if port in HINTS]
    found += [(label, ",".join(str(p) for p in sorted(ports)))
              for ports, label in COMBOS if ports.issubset(open_tcp)]
    for p in h["ports"]:
        v = p["version"].lower()
        if not v:
            continue
        for key, label in APPLIANCE_KEYWORDS:
            if key in v:
                found.append((label, str(p["port"])))
                break
    for url, title in h.get("web", []):
        t = title.lower()
        for key, label in APPLIANCE_KEYWORDS:
            if key in t:
                port = urllib.parse.urlsplit(url).port or (443 if url.startswith("https") else 80)
                found.append((label, str(port)))
                break
    if h.get("redfish"):
        found.append(("Redfish out-of-band mgmt (iDRAC/iLO/BMC)", str(h["redfish"])))
    seen, unique = set(), []
    for label, port in found:
        if label not in seen:
            seen.add(label)
            unique.append((label, port))
    return unique


def web_urls(ip, h):
    urls = []
    for p in h["ports"]:
        if p["proto"] != "tcp":
            continue
        scheme = WEB_PORTS.get(p["port"])
        if p["service"].startswith("https"):
            scheme = "https"
        elif p["service"].startswith("http"):
            scheme = scheme or "http"
        if scheme:
            default = {"http": 80, "https": 443}[scheme]
            urls.append(f"{scheme}://{ip}" + ("" if p["port"] == default else f":{p['port']}"))
    return urls


def probe(url):
    """GET a URL once. Return a short description if a page is there, else None."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        # LAN devices mostly use self-signed certificates; nothing secret is sent
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=4,
                                           context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=4)
    try:
        conn.request("GET", "/", headers={"User-Agent": "lanmap"})
        r = conn.getresponse()
        status, target = r.status, r.getheader("Location", "")
        if 300 <= status < 400 and target:  # reported, not followed
            return f"redirects to {clean(target)[:60]}"
        body = r.read(65536).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()
    if status == 401:
        return "login required"
    if not body.strip() or not (200 <= status < 300 or status == 403):
        return None  # empty replies and error codes are usually APIs, not pages
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if title:
        name = " ".join(html.unescape(title.group(1)).split())
        return clean(name)[:60] or "page"
    return "page (no title)" if "<html" in body.lower() else None


def check_web(hosts):
    """Add the URLs that really serve something to each host."""
    jobs = [(ip, url) for ip, h in hosts.items() for url in web_urls(ip, h)]
    if not jobs:
        return
    print(f"[*] Checking {len(jobs)} possible web page(s) ...")
    with ThreadPoolExecutor(max_workers=10) as pool:
        for (ip, url), found in zip(jobs, pool.map(probe, [u for _, u in jobs])):
            if found:
                hosts[ip].setdefault("web", []).append([url, found])


def probe_redfish(ip, timeout=4):
    """Redfish (DMTF standard for BMC/out-of-band mgmt - iDRAC, iLO, PowerStore, etc.) answers
    GET /redfish/v1/ with a small JSON ServiceRoot document, on 443 or sometimes 8443."""
    for port in (443, 8443):
        try:
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout,
                                               context=ssl._create_unverified_context())
            conn.request("GET", "/redfish/v1/", headers={"User-Agent": "lanmap", "Accept": "application/json"})
            r = conn.getresponse()
            body = r.read(4096).decode("utf-8", "replace")
            conn.close()
        except (OSError, http.client.HTTPException, ValueError):
            continue
        if r.status == 200 and ("RedfishVersion" in body or "#ServiceRoot" in body):
            return port
    return None


def check_redfish(hosts):
    """Flag out-of-band management interfaces (iDRAC/iLO/PowerStore/etc.) via Redfish."""
    jobs = [ip for ip, h in hosts.items() if any(u.startswith("https://") for u in web_urls(ip, h))]
    if not jobs:
        return
    print(f"[*] Checking {len(jobs)} host(s) for Redfish (BMC/iDRAC/iLO) ...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        for ip, port in zip(jobs, pool.map(probe_redfish, jobs)):
            if port:
                hosts[ip]["redfish"] = port


# standard MIB-II scalars, walked (as a get) on every responding host
SNMP_STD_OIDS = [
    ("1.3.6.1.2.1.1.1.0", "sysDescr"), ("1.3.6.1.2.1.1.5.0", "sysName"),
    ("1.3.6.1.2.1.1.6.0", "sysLocation"), ("1.3.6.1.2.1.1.4.0", "sysContact"),
    ("1.3.6.1.2.1.1.3.0", "sysUpTime"), ("1.3.6.1.2.1.1.2.0", "sysObjectID"),
]
# keyword (matched against MAC-OUI vendor text + port-based "Likely" labels) -> a vendor
# enterprise OID worth walking on a match, so a port/vendor hint picks the right MIB tree
VENDOR_OIDS = [
    ("cisco", "Cisco", "1.3.6.1.4.1.9.9.109.1.1.1.1.5", "CPU utilization (per core, 5s)"),
    ("apc", "APC", "1.3.6.1.4.1.318.1.1.1.2.2.1", "UPS battery status"),
    ("dell", "Dell", "1.3.6.1.4.1.674.10892", "Dell OpenManage/iDRAC status"),
    ("hpe", "HPE/HP", "1.3.6.1.4.1.232", "HP enterprise MIB root"),
    ("mikrotik", "MikroTik", "1.3.6.1.4.1.14988.1.1.3", "RouterOS health (voltage/temp)"),
    ("ubiquiti", "Ubiquiti", "1.3.6.1.4.1.41112", "Ubiquiti enterprise MIB root"),
    ("sonicwall", "SonicWall", "1.3.6.1.4.1.8741", "SonicWall enterprise MIB root"),
    ("barracuda", "Barracuda", "1.3.6.1.4.1.20632", "Barracuda enterprise MIB root"),
    ("synology", "Synology", "1.3.6.1.4.1.6574", "Synology NAS MIB root"),
    ("qnap", "QNAP", "1.3.6.1.4.1.24681", "QNAP NAS MIB root"),
    ("zebra", "Zebra", "1.3.6.1.4.1.10642", "Zebra printer MIB root"),
    ("juniper", "Juniper", "1.3.6.1.4.1.2636", "Juniper enterprise MIB root"),
    ("vmware", "VMware", "1.3.6.1.4.1.6876", "VMware enterprise MIB root"),
    ("avaya", "Avaya", "1.3.6.1.4.1.6889", "Avaya enterprise MIB root"),
    ("kyocera", "Kyocera", "1.3.6.1.2.1.43.11.1.1.6", "Printer-MIB supply levels (toner/ink)"),
    ("xerox", "Xerox", "1.3.6.1.2.1.43.11.1.1.6", "Printer-MIB supply levels (toner/ink)"),
    ("printer", "Printer (standard MIB)", "1.3.6.1.2.1.43.11.1.1.6", "Printer-MIB supply levels (toner/ink)"),
]


def snmp_base_args(creds):
    """-v/-c (community) or -u/-l/-a/-A/-x/-X (v3) args from the chosen credentials."""
    if creds["version"] == "3":
        args = ["-v3", "-u", creds["user"], "-l", creds["level"]]
        if creds["level"] in ("authNoPriv", "authPriv"):
            args += ["-a", creds["auth_proto"], "-A", creds["auth_pass"]]
        if creds["level"] == "authPriv":
            args += ["-x", creds["priv_proto"], "-X", creds["priv_pass"]]
        return args
    return ["-v", creds["version"], "-c", creds["community"]]


def snmp_get(ip, oid, creds, timeout=3):
    """A single scalar value, or None if the host didn't answer (SNMP off, wrong creds, filtered)."""
    cmd = ["snmpget"] + snmp_base_args(creds) + ["-t", "1", "-r", "1", "-Oqv", ip, oid]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
    except (subprocess.TimeoutExpired, OSError):
        return None
    out = clean(r.stdout.strip())
    return out if out and "No Such" not in out and "Timeout" not in r.stderr else None


def snmp_walk_oid(ip, oid, creds, timeout=6, limit=20):
    """Rows under an OID subtree, numeric OIDs (no MIB files required), capped so one vendor
    tree with hundreds of rows (e.g. a big interface table) can't flood the terminal."""
    cmd = ["snmpwalk"] + snmp_base_args(creds) + ["-t", "1", "-r", "1", "-Oqn", ip, oid]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
    except (subprocess.TimeoutExpired, OSError):
        return []
    # net-snmp emits plain diagnostic text, not an error exit code, when an OID doesn't exist
    # or the agent's view excludes it - filter that out instead of showing it as if it were data
    bad = ("No Such", "No more variables left", "end of the MIB", "Timeout")
    lines = [clean(line) for line in r.stdout.splitlines()
             if line.strip() and not any(b in line for b in bad)]
    return lines[:limit]


SCAN_STAMP_RE = re.compile(r"^scan-(?:(?P<label>.+)-)?(?P<y>\d{4})(?P<mo>\d{2})(?P<d>\d{2})-"
                            r"(?P<h>\d{2})(?P<mi>\d{2})(?P<s>\d{2})$")


def sorted_scan_files(outdir):
    """Saved scan-*.json files, oldest to newest, ordered by the timestamp embedded in the
    filename rather than a plain filename sort - a Scan option's label (icmp/common/verbose/
    all-ports) sits between 'scan-' and the timestamp and would otherwise scramble chronological
    order whenever two different scan types were run."""
    def key(path):
        m = SCAN_STAMP_RE.match(path.stem)
        return (m["y"], m["mo"], m["d"], m["h"], m["mi"], m["s"]) if m else ("0",) * 6
    return sorted(outdir.glob("scan-*.json"), key=key)


def last_scan_hosts(outdir):
    """ip -> host dict, merged across saved scans (newest scan wins per IP)."""
    found = {}
    for path in sorted_scan_files(outdir):
        for hosts in json.loads(path.read_text(encoding="utf-8")).values():
            found.update(hosts)
    return found


def show_inventory(outdir):
    """Every host that's shown up in any saved scan: label, vendor, OS guess, open-port
    count, and when it was last seen. Reads only saved scan files - no new scanning. Saves
    its own transcript to lanmap-reports/inventory-report-<timestamp>.txt."""
    paths = sorted_scan_files(outdir)
    if not paths:
        banner("INVENTORY")
        print("└── no saved scans yet - run a Scan first")
        return
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / f"inventory-report-{datetime.now():%Y%m%d-%H%M%S}.txt"
    restore = install_report_tee(report_path)
    try:
        _show_inventory_body(paths)
    finally:
        restore()
    print(paint(f"[+] saved to {report_path}", GOOD))


def _show_inventory_body(paths):
    banner("INVENTORY")
    names = load_names()
    inv = {}  # ip -> {**host, "last_seen": "YYYY-MM-DD HH:MM"}
    for path in paths:
        m = SCAN_STAMP_RE.match(path.stem)
        seen = f"{m['y']}-{m['mo']}-{m['d']} {m['h']}:{m['mi']}" if m else path.stem
        for hosts in json.loads(path.read_text(encoding="utf-8")).values():
            for ip, h in hosts.items():
                inv[ip] = {**h, "last_seen": seen}
    rows = []
    for ip, h in inv.items():
        label = names.get((h.get("mac") or "").lower(), "") or h.get("hostname", "") or ""
        open_tcp = sum(1 for p in h.get("ports", []) if p.get("proto") == "tcp")
        rows.append((ip, label, h.get("vendor") or "", h.get("os") or "", open_tcp, h.get("last_seen", "")))
    rows.sort(key=lambda r: ip_sort_key(r[0]))
    print(f"    {'IP':<16}{'Label':<18}{'Vendor':<20}{'OS':<16}{'Ports':<7}Last seen")
    for ip, label, vendor, os_guess, open_tcp, seen in rows:
        print(f"    {fit(ip, 16)}{fit(label, 18)}{fit(vendor, 20)}{fit(os_guess, 16)}{str(open_tcp):<7}{seen}")
    print()
    print(paint(f"[+] {len(rows)} known host(s) across {len(paths)} saved scan(s)", GOOD))


def show_snmp(ip, std, vendor_hits):
    name = std.get("sysName") or ""
    print(paint(f"\n{ip}" + (f"  ({name})" if name else ""), BRAND))
    if not any(std.values()):
        print(paint("    no response (SNMP disabled, wrong community/credentials, or filtered)", WARN))
        return
    for label, value in std.items():
        if value:
            print(f"    {label:<12}{value}")
    for vendor_label, oid_label, lines in vendor_hits:
        if lines:
            print(paint(f"    {vendor_label} - {oid_label}:", ACCENT_DIM))
            for line in lines:
                print(f"        {line}")


def ask_snmp_creds():
    """Prompt for SNMP version + credentials (shared by the walk and sweep tools).
    Returns a creds dict, or None if the input didn't make sense."""
    version = ask("SNMP version (1/2c/3)", "2c")
    if version not in ("1", "2c", "3"):
        print("Version must be 1, 2c or 3.")
        return None
    if version == "3":
        user = ask("SNMPv3 username")
        if not user:
            print("SNMPv3 needs a username.")
            return None
        level = ask("Security level (noAuthNoPriv/authNoPriv/authPriv)", "noAuthNoPriv")
        if level not in ("noAuthNoPriv", "authNoPriv", "authPriv"):
            print("Security level must be noAuthNoPriv, authNoPriv or authPriv.")
            return None
        creds = {"version": "3", "user": user, "level": level}
        if level in ("authNoPriv", "authPriv"):
            creds["auth_proto"] = ask("Auth protocol (MD5/SHA)", "SHA")
            creds["auth_pass"] = ask("Auth passphrase")
        if level == "authPriv":
            creds["priv_proto"] = ask("Privacy protocol (DES/AES)", "AES")
            creds["priv_pass"] = ask("Privacy passphrase")
        return creds
    return {"version": version, "community": ask("Community", "public")}


SNMP_PORTS = (161, 162)


def last_snmp_hosts(outdir):
    """ip -> host dict, merged across saved SNMP Discovery scans (newest wins per IP) - unlike
    last_scan_hosts(), this is only ever hosts that actually answered open on 161 and/or 162."""
    found = {}
    for path in sorted(outdir.glob("snmp-discover-*.json")):
        for hosts in json.loads(path.read_text(encoding="utf-8")).values():
            found.update(hosts)
    return found


def save_snmp_scan(results, outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    stem = outdir / f"snmp-discover-{datetime.now():%Y%m%d-%H%M%S}.json"
    stem.write_text(json.dumps(results, indent=2), encoding="utf-8")


def snmp_discover(target, outdir):
    """Scan a host or subnet for devices that actually answer on SNMP (161) or SNMP-trap (162).
    --open keeps only nmap's confirmed-open state (never UDP's ambiguous 'open|filtered'), and
    -sV's probe sends a real SNMP GetRequest, so a hit means something genuinely answered, not
    just didn't respond with ICMP port-unreachable. Saves its own scan file (separate from the
    general network scans) so SNMP Walk can target exactly these hosts afterward."""
    args = ["-sU", "-p", ",".join(map(str, SNMP_PORTS)), "--open", "-sV", "--host-timeout", "30s", target]
    hosts = parse_hosts(run_nmap_live(args, "Probing for SNMP"))
    hosts = {ip: h for ip, h in hosts.items() if any(p["port"] in SNMP_PORTS for p in h["ports"])}
    if hosts:
        save_snmp_scan({target: hosts}, outdir)
    return hosts


def show_snmp_discover(hosts):
    banner("SNMP DISCOVERY")
    if not hosts:
        print(paint("[*] no devices answered on 161/162.", MUTED))
        return
    print(f"    {'IP':<16}{'Hostname':<26}{'Vendor':<24}{'MAC':<18}SNMP PORTS")
    for ip, h in sorted(hosts.items(), key=lambda kv: ip_sort_key(kv[0])):
        ports = ",".join(str(p["port"]) for p in h["ports"] if p["port"] in SNMP_PORTS)
        print(f"    {fit(ip, 16)}{fit(h.get('hostname') or '', 26)}"
              f"{fit(h.get('vendor') or '', 24)}{fit(h.get('mac') or '', 18)}{ports}")
    print(paint(f"\n[+] {len(hosts)} device(s) with SNMP open.", GOOD))


def snmp_discover_menu(nets, outdir):
    """Interactive SNMP discovery: probes a subnet or single host for 161/162 and shows only the
    devices that actually answered. Saved so SNMP Walk's blank-target option can target exactly
    these hosts next, instead of every host from an unrelated general scan."""
    if not shutil.which("nmap"):
        print(paint("[!] nmap not found: sudo apt install nmap", WARN))
        return
    target = ask("Subnet or host, e.g. 10.0.0.0/24 or 10.0.0.5 (Enter = auto-detect subnet)")
    if target:
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError as e:
                print(f"Not a valid subnet: {e}")
                return
            if net.version != 4 or not is_private(net):
                print("Only private IPv4 ranges are allowed.")
                return
        elif ip_is_private(target) is not True:
            print("Only private IPv4 hosts/ranges are allowed.")
            return
    else:
        net = next(iter(nets), None)
        if net is None:
            print("No subnet auto-detected. Enter one manually.")
            return
        target = str(net)
    print(f"[*] Probing {target} for SNMP (161) / SNMP-trap (162) ...")
    hosts = snmp_discover(target, outdir)
    show_snmp_discover(hosts)


def snmp_walk_menu(outdir):
    """Interactive SNMP walk: prompts for target/version/credentials, then walks standard
    MIB-II scalars on every target plus any vendor-specific OID tree its port/vendor hints
    suggest (e.g. a host whose Likely: label says Cisco gets the Cisco CPU OID walked too)."""
    if not (shutil.which("snmpget") and shutil.which("snmpwalk")):
        print(paint("[!] snmpget/snmpwalk not found: sudo apt install snmp", WARN))
        return
    target = ask("Target IP (blank = every host with SNMP open from the last SNMP Discovery scan)")
    creds = ask_snmp_creds()
    if creds is None:
        return

    if target:
        # a single IP typed directly doesn't need to have shown up in any saved scan - still
        # pull its vendor/port hints from a general scan if one exists, for the vendor-OID hints
        saved = last_scan_hosts(outdir)
        targets = {target: saved.get(target, {"vendor": "", "ports": [], "web": []})}
    else:
        targets = last_snmp_hosts(outdir)
        if not targets:
            print("No saved SNMP Discovery scan found - run SNMP Discovery first, or enter a target IP directly.")
            return
    banner(f"SNMP WALK ({len(targets)} host(s), v{creds['version']})")
    for ip, h in targets.items():
        h = h if "ports" in h else {**h, "ports": [], "web": h.get("web", [])}
        std = {label: snmp_get(ip, oid, creds) for oid, label in SNMP_STD_OIDS}
        vendor_hits = []
        if any(std.values()):
            text = (h.get("vendor", "") + " " + " ".join(lbl for lbl, _ in device_types(h))).lower()
            for keyword, vendor_label, oid, oid_label in VENDOR_OIDS:
                if keyword in text:
                    vendor_hits.append((vendor_label, oid_label, snmp_walk_oid(ip, oid, creds)))
        show_snmp(ip, std, vendor_hits)


SNMP_SWEEP_REFRESH_SECS = 0.3


def show_snmp_sweep(net, creds, ips, timeout=2, workers=32):
    """Tests every IP for SNMP with these credentials (sysDescr get) in parallel. While it runs,
    a single status line ticks over in place and a host that answers is flagged the moment it's
    found; the full per-host Y/N table still prints once at the end, same as before."""
    live = sys.stdout.isatty()
    results = {}

    def tick():
        if not live:
            return
        found = sum(1 for v in results.values() if v)
        sys.stdout.write("\r\033[K" + paint(f"[*] {len(results)}/{len(ips)} checked, {found} answered - "
                                            "live, Ctrl+C to stop ...", BRAND_DIM))
        sys.stdout.flush()

    banner(f"SNMP SWEEP {net} (v{creds['version']})")
    last_draw = time.monotonic()
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(snmp_get, ip, SNMP_STD_OIDS[0][0], creds, timeout): ip for ip in ips}
            tick()
            for fut in as_completed(futures):
                ip = futures[fut]
                descr = fut.result()
                results[ip] = descr
                if descr and live:
                    sys.stdout.write("\r\033[K")
                    print(f"    {ip:<16} {paint('Y', GOOD_BRIGHT)}  {descr}")
                now = time.monotonic()
                if now - last_draw >= SNMP_SWEEP_REFRESH_SECS:
                    tick()
                    last_draw = now
    except KeyboardInterrupt:
        pass
    if live:
        sys.stdout.write("\r\033[K")
    print()
    found = 0
    for ip in ips:
        if ip not in results:
            print(f"    {ip:<16} {paint('(not checked - interrupted)', MUTED)}")
            continue
        descr = results[ip]
        if descr:
            found += 1
            print(f"    {ip:<16} {paint('Y', GOOD_BRIGHT)}  {descr}")
        else:
            print(f"    {ip:<16} {paint('N', MUTED)}")
    print(paint(f"\n[{found}/{len(results)}] host(s) answered with these credentials.", NEUTRAL_BOLD))
    return results


def snmp_sweep_menu(nets, outdir):
    """Interactive SNMP subnet sweep: tries one set of credentials against every host in a
    range and prints a plain Y/N per IP, so an admin can see where a community string works.
    Blank target uses the last SNMP Discovery scan's hosts when one exists (a targeted retest of
    exactly the devices already known to have 161/162 open), falling back to auto-detecting a
    subnet only when there's no SNMP Discovery scan to use."""
    if not (shutil.which("snmpget") and shutil.which("snmpwalk")):
        print(paint("[!] snmpget/snmpwalk not found: sudo apt install snmp", WARN))
        return
    snmp_hosts = last_snmp_hosts(outdir)
    prompt = ("Subnet to sweep, e.g. 10.0.0.0/24 (Enter = hosts from the last SNMP Discovery scan)"
              if snmp_hosts else "Subnet to sweep, e.g. 10.0.0.0/24 (Enter = auto-detect)")
    target = ask(prompt)
    if target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError as e:
            print(f"Not a valid subnet: {e}")
            return
        if net.version != 4 or not is_private(net):
            print("Only private IPv4 ranges are allowed.")
            return
        ips, label = [str(ip) for ip in net.hosts()], str(net)
    elif snmp_hosts:
        ips, label = list(snmp_hosts), f"{len(snmp_hosts)} host(s) from the last SNMP Discovery scan"
    else:
        net = next(iter(nets), None)
        if net is None:
            print("No subnet auto-detected. Enter one manually.")
            return
        ips, label = [str(ip) for ip in net.hosts()], str(net)
    creds = ask_snmp_creds()
    if creds is None:
        return
    if len(ips) > 1024:
        print(paint(f"[!] {label} has {len(ips)} addresses - this will take a while.", WARN))
    print(f"[*] Testing {len(ips)} host(s) for SNMP ...")
    show_snmp_sweep(label, creds, ips)


def grab_ssh_banner(ip, port, timeout=3):
    """Read the first line a server sends on connect; SSH announces itself unprompted."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            line = s.recv(256).split(b"\n", 1)[0]
        text = clean(line.decode("utf-8", "replace")).strip()
        return text if text.startswith("SSH-") else None
    except OSError:
        return None


def tls_cert_info(ip, port, timeout=4):
    """Subject, issuer, expiry and SANs via openssl - works against self-signed LAN certs,
    which Python's ssl module won't hand back details for without full verification."""
    try:
        s_client = subprocess.run(["openssl", "s_client", "-connect", f"{ip}:{port}", "-servername", ip],
                                  input=b"", capture_output=True, timeout=timeout)
        if b"BEGIN CERTIFICATE" not in s_client.stdout:
            return None
        x509 = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate",
                               "-ext", "subjectAltName"], input=s_client.stdout,
                              capture_output=True, timeout=timeout)
        text = x509.stdout.decode("utf-8", "replace")
    except (subprocess.TimeoutExpired, OSError):
        return None
    subject = re.search(r"subject=\s*(.+)", text)
    issuer = re.search(r"issuer=\s*(.+)", text)
    expiry = re.search(r"notAfter=(.+)", text)
    sans = re.findall(r"DNS:([\w.-]+)|IP Address:([\d.]+)", text)
    info = {"subject": clean(subject.group(1)) if subject else "?",
            "issuer": clean(issuer.group(1)) if issuer else "?",
            "sans": [clean(a or b) for a, b in sans][:6]}
    info["self_signed"] = info["subject"] == info["issuer"]
    if expiry:
        try:
            exp = datetime.strptime(expiry.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            exp = exp.replace(tzinfo=timezone.utc)  # cert dates are always GMT; %Z doesn't set tzinfo
            info["expires"] = exp.strftime("%Y-%m-%d")
            info["days_left"] = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return info


def tls_weak_protocols(ip, port, timeout=4):
    """Which obsolete TLS versions the server still accepts. SECLEVEL=0 is required: OpenSSL 3's
    default security policy refuses to even attempt TLS 1.0/1.1 from the client side, which would
    silently hide a weak server instead of reporting it."""
    weak = []
    for flag, label in (("-tls1", "TLS 1.0"), ("-tls1_1", "TLS 1.1"), ("-ssl3", "SSLv3")):
        try:
            r = subprocess.run(["openssl", "s_client", "-connect", f"{ip}:{port}", flag,
                               "-cipher", "DEFAULT:@SECLEVEL=0"], input=b"",
                              capture_output=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            continue
        out = r.stdout.decode("utf-8", "replace")
        if "Cipher is" in out and "Cipher is (NONE)" not in out:
            weak.append(label)
    return weak


SSH_WEAK_ALGOS = ("arcfour", "cbc", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "hmac-md5")


def ssh_weak_algos(ip, port, timeout=12):
    """Key exchange, cipher and MAC algorithms the server still offers, via nmap's ssh2-enum-algos.
    Flags only well-known-weak entries (RC4, CBC-mode ciphers, SHA-1/MD5-based, 768-bit DH)."""
    try:
        proc = subprocess.run(["nmap", "--noninteractive", "-p", str(port), "--script", "ssh2-enum-algos", "-Pn",
                               "--host-timeout", "15s", "-oX", "-", ip],
                              capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        root = ET.fromstring(proc.stdout)
    except (subprocess.TimeoutExpired, ET.ParseError, OSError):
        return []
    found = {e.text.strip() for e in root.iter("elem") if e.text
             and any(w in e.text.lower() for w in SSH_WEAK_ALGOS)}
    return sorted(found)[:6]


def check_banners(hosts):
    """Grab SSH banners and TLS certificate details for open ports that offer them, and flag
    obsolete protocols/algorithms on anything that answered."""
    ssh_jobs = [(ip, p["port"]) for ip, h in hosts.items() for p in h["ports"]
                if p["proto"] == "tcp" and (p["port"] == 22 or p["service"].lower() == "ssh")]
    tls_jobs = [(ip, urllib.parse.urlsplit(url).port or 443)
                for ip, h in hosts.items() for url in web_urls(ip, h) if url.startswith("https://")]
    if not (ssh_jobs or tls_jobs):
        return
    print(f"[*] Checking {len(ssh_jobs)} SSH banner(s) and {len(tls_jobs)} TLS certificate(s) ...")
    with ThreadPoolExecutor(max_workers=10) as pool:
        for (ip, port), banner_text in zip(ssh_jobs, pool.map(lambda j: grab_ssh_banner(*j), ssh_jobs)):
            if banner_text:
                hosts[ip].setdefault("ssh", []).append(banner_text)
        for (ip, port), cert in zip(tls_jobs, pool.map(lambda j: tls_cert_info(*j), tls_jobs)):
            if cert:
                hosts[ip].setdefault("tls", []).append(cert)
    if ssh_jobs or any(h.get("tls") for h in hosts.values()):
        print("[*] Checking for obsolete TLS/SSH protocols and algorithms ...")
    with ThreadPoolExecutor(max_workers=6) as pool:
        for (ip, port), weak in zip(ssh_jobs, pool.map(lambda j: ssh_weak_algos(*j), ssh_jobs)):
            if weak:
                hosts[ip].setdefault("ssh_weak", []).extend(weak)
        tls_live = [(ip, port) for ip, port in tls_jobs if hosts[ip].get("tls")]
        for (ip, port), weak in zip(tls_live, pool.map(lambda j: tls_weak_protocols(*j), tls_live)):
            if weak:
                hosts[ip].setdefault("tls_weak", []).extend(weak)


def show(net, hosts):
    """Draw the subnet as an aligned tree, gateway first."""
    gateways, names = default_gateways(), load_names()
    order = sorted(hosts, key=lambda ip: (ip not in gateways, *ip_sort_key(ip)))
    room = max(shutil.get_terminal_size((100, 24)).columns - 61, 10)  # vendor column
    unknown = 0
    print("\n" + paint(f"[{net}]  {len(hosts)} device(s)", NEUTRAL_BOLD))
    print(paint(f"    {'IP':<16}{'NAME':<23}{'MAC':<18}VENDOR", MUTED))
    for i, ip in enumerate(order):
        h, last = hosts[ip], i == len(order) - 1
        mac = h["mac"].lower()
        label = names.get(mac)
        name = label or h["hostname"].removesuffix(".localdomain") or "-"
        if ip in gateways:
            name = "[gw] " + name
        color = GOOD if label else NEUTRAL
        if names and mac and not label:
            name, color, unknown = "? " + name, WARN, unknown + 1
        print(("└── " if last else "├── ") + paint(f"{ip:<16}", BRAND_DIM) + paint(fit(name, 22), color)
              + f" {h['mac']:<17} {fit(h['vendor'], room).rstrip()}")
        details = [f"OS: {h['os']}"] if h["os"] else []
        types = device_types(h)
        if types:
            details.insert(0, paint("Likely: " + ", ".join(f"{label} [{port}]" for label, port in types), ACCENT_DIM))
        details += [paint(f"{p['port']}/{p['proto']}", WARN) + f" {p['service']} {p['version']}".rstrip()
                    for p in h["ports"]]
        details += [paint(url, LINK) + f"  {found}" for url, found in h.get("web", [])]
        details += [ssh_line(b) for b in h.get("ssh", [])]
        details += [tls_line(c) for c in h.get("tls", [])]
        if h.get("tls_weak"):
            details.append(paint("! TLS also accepts: " + ", ".join(sorted(set(h["tls_weak"]))), ALERT))
        if h.get("ssh_weak"):
            details.append(paint("! SSH offers weak algorithms: " + ", ".join(h["ssh_weak"]), ALERT))
        details += [software_line(port, text) for port, text in software_hits(h)]
        for j, d in enumerate(details):
            print(("    " if last else "│   ") + ("└── " if j == len(details) - 1 else "├── ") + d)
    if unknown:
        print(paint(f"? = {unknown} device(s) not in {NAMES_FILE.name}", WARN))


def name_devices(outdir):
    """Walk through devices from saved scans that have no label yet."""
    found = {}
    for path in sorted_scan_files(outdir):
        for hosts in json.loads(path.read_text(encoding="utf-8")).values():
            for ip, h in hosts.items():
                if h["mac"]:
                    found[h["mac"].lower()] = (ip, h["hostname"] or h["vendor"])
    names = load_names()
    todo = sorted(((ipaddress.ip_address(ip), mac, hint) for mac, (ip, hint) in found.items() if mac not in names),
                  key=lambda t: (t[0].version, t[0]))  # version first - IPv4/IPv6 can't compare directly
    if not todo:
        print("Nothing to name. Run a scan first (with sudo), or all devices are labeled.")
        return
    print("Type a label, Enter to skip, or q to stop.")
    for ip, mac, hint in todo:
        label = ask(f"  {str(ip):<15} {mac}  {hint}")
        if label.lower() == "q":
            break
        if label:
            save_name(mac, clean(label))


def parse_vlans(text):
    """Count frames and source MACs per 802.1Q tag in `tcpdump -e` output."""
    total, vlans = 0, {}
    for line in text.splitlines():
        head = re.match(r"\S+ ([0-9a-f:]{17}) > ", line)
        if not head:
            continue
        total += 1
        for vid in set(re.findall(r"\bvlan (\d+), p \d", line)):
            v = vlans.setdefault(int(vid), {"frames": 0, "macs": set()})
            v["frames"] += 1
            v["macs"].add(head.group(1))
    return total, vlans


def arp_ips(text):
    """Map (vlan or 0, MAC) -> IPs the sender claimed for itself in ARP."""
    ips = {}
    for line in text.splitlines():
        head = re.match(r"\S+ ([0-9a-f:]{17}) > ", line)
        claim = re.search(r"Request who-has \S+(?: \([0-9a-f:]+\))? tell ([\d.]+)|Reply ([\d.]+) is-at", line)
        if not head or not claim:
            continue
        ip = claim.group(1) or claim.group(2)
        tag = re.search(r"\bvlan (\d+), p \d", line)
        if ip != "0.0.0.0":
            ips.setdefault((int(tag.group(1)) if tag else 0, head.group(1)), set()).add(ip)
    return ips


def scanned_ips(outdir):
    """MAC -> IP from saved scans; newer scans win."""
    known = {}
    for path in sorted_scan_files(outdir):
        for hosts in json.loads(path.read_text(encoding="utf-8")).values():
            for ip, h in hosts.items():
                if h["mac"]:
                    known[h["mac"].lower()] = ip
    return known


def pcap_frames(data):
    """Yield raw Ethernet frames from a classic pcap capture."""
    if len(data) < 24:
        return
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    pos = 24
    while pos + 16 <= len(data):
        size = struct.unpack_from(order + "I", data, pos + 8)[0]
        yield data[pos + 16:pos + 16 + size]
        pos += 16 + size


def text_of(raw):
    return clean(raw.decode("utf-8", "replace"))


def parse_lldp(body):
    info, pos = {"protocol": "LLDP"}, 0
    while pos + 2 <= len(body):
        head = int.from_bytes(body[pos:pos + 2], "big")
        kind, size = head >> 9, head & 0x1FF
        v = body[pos + 2:pos + 2 + size]
        pos += 2 + size
        if kind == 0:
            break
        if kind == 2 and len(v) > 1:
            mac_subtype = v[0] == 3 and len(v) == 7
            info["port"] = v[1:].hex(":") if mac_subtype else text_of(v[1:])
        elif kind == 4:
            info["port description"] = text_of(v)
        elif kind == 5:
            info["switch"] = text_of(v)
        elif kind == 8 and len(v) >= 6 and v[1] == 1:
            info["management IP"] = socket.inet_ntoa(v[2:6])
        elif kind == 127 and v[:4] == b"\x00\x80\xc2\x01" and len(v) >= 6:
            info["native VLAN"] = int.from_bytes(v[4:6], "big")
        elif kind == 127 and v[:4] == b"\x00\x12\xbb\x02" and len(v) >= 8 and v[4] == 1:
            info["voice VLAN"] = (int.from_bytes(v[5:8], "big") >> 9) & 0xFFF
    return info


def parse_cdp(body):
    info, pos = {"protocol": "CDP"}, 4  # skip version, TTL, checksum
    while pos + 4 <= len(body):
        kind, size = struct.unpack_from("!HH", body, pos)
        if size < 4:
            break
        v = body[pos + 4:pos + size]
        pos += size
        if kind == 1:
            info["switch"] = text_of(v)
        elif kind == 3:
            info["port"] = text_of(v)
        elif kind == 6:
            info["platform"] = text_of(v)
        elif kind == 10 and len(v) >= 2:
            info["native VLAN"] = int.from_bytes(v[:2], "big")
        elif kind == 14 and len(v) >= 3:
            info["voice VLAN"] = int.from_bytes(v[1:3], "big")
    return info


def neighbors(data):
    """Unique LLDP/CDP announcements found in a capture."""
    found = []
    for f in pcap_frames(data):
        kind, start = f[12:14], 14
        if kind == b"\x81\x00":
            kind, start = f[16:18], 18
        if kind == b"\x88\xcc":
            info = parse_lldp(f[start:])
        elif f[:6] == b"\x01\x00\x0c\xcc\xcc\xcc" and f[start:start + 8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            info = parse_cdp(f[start + 8:])
        else:
            continue
        info["from MAC"] = f[6:12].hex(":")
        if info not in found:
            found.append(info)
    return found


def show_neighbors(found):
    banner("SWITCH NEIGHBORS (LLDP/CDP)")
    if not found:
        print(paint("No LLDP/CDP seen (VM bridges often drop LLDP; announcements may be 30-60s apart).", WARN))
    for n in found:
        print(paint(f"\n{n['protocol']} neighbor:", NEUTRAL_BOLD))
        for key, value in n.items():
            if key != "protocol":
                print(f"    {key:<18}{paint(str(value), BRAND_DIM)}")


def udp_frame(f):
    """VLAN-aware parse down to (src_ip, dst_ip, sport, dport, payload) for a UDP/IPv4 frame."""
    kind, pos = f[12:14], 14
    if kind == b"\x81\x00":
        kind, pos = f[16:18], 18
    if kind != b"\x08\x00" or len(f) < pos + 20:
        return None
    ihl = (f[pos] & 0x0F) * 4
    if f[pos + 9] != 17 or len(f) < pos + ihl + 8:  # proto 17 = UDP
        return None
    src, dst = socket.inet_ntoa(f[pos + 12:pos + 16]), socket.inet_ntoa(f[pos + 16:pos + 20])
    u = pos + ihl
    sport, dport, ulen = struct.unpack_from("!HHH", f, u)
    return src, dst, sport, dport, f[u + 8:u + ulen]


def parse_dhcp(payload):
    if len(payload) < 240 or payload[236:240] != bytes((99, 130, 83, 99)):
        return None
    info, pos = {}, 240
    kinds = {1: "DHCPDISCOVER", 2: "DHCPOFFER", 3: "DHCPREQUEST", 5: "DHCPACK", 6: "DHCPNAK"}
    while pos < len(payload) and payload[pos] != 255:
        if payload[pos] == 0:
            pos += 1
            continue
        code, size = payload[pos], payload[pos + 1]
        v = payload[pos + 2:pos + 2 + size]
        pos += 2 + size
        if code == 53 and v:
            info["type"] = kinds.get(v[0], v[0])
        elif code == 54 and len(v) == 4:
            info["server"] = socket.inet_ntoa(v)
        elif code == 3 and len(v) >= 4:
            info["router"] = socket.inet_ntoa(v[:4])
        elif code == 6 and len(v) >= 4:
            info["dns"] = socket.inet_ntoa(v[:4])
        elif code == 15:
            info["domain"] = text_of(v)
    info["offered IP"] = socket.inet_ntoa(payload[16:20]) if payload[16:20] != b"\0\0\0\0" else ""
    return info or None


def parse_ssdp(payload):
    """SSDP is plain text, so a direct regex on the UDP payload is reliable."""
    head = payload.split(b"\r\n", 1)[0]
    fields = dict(re.findall(rb"^(SERVER|ST|USN|LOCATION): ?(.+)$", payload, re.M | re.I))
    bits = [text_of(head)] + [f"{text_of(k)}: {text_of(v)[:60]}" for k, v in fields.items()]
    return " | ".join(bits)


def mdns_names_from_text(text):
    """mDNS names are DNS-encoded (length-prefixed labels, not literal dots), so pull them
    from tcpdump's own decode (run with -v) instead of regexing the raw bytes."""
    found = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})\.5353 > ", line)
        if m:
            names = set(re.findall(r"([\w-]+(?:\.[\w-]+)*\.local)\.", line))
            if names:
                found.setdefault(m.group(1), set()).update(names)
    return found


def passive_findings(data):
    dhcp, ssdp = [], {}
    for f in pcap_frames(data):
        u = udp_frame(f)
        if not u:
            continue
        src, dst, sport, dport, payload = u
        if dport in (67, 68) or sport in (67, 68):
            d = parse_dhcp(payload)
            if d and d.get("server"):
                dhcp.append(d)
        elif dport == 1900 and payload:
            ssdp[src] = parse_ssdp(payload)
    return dhcp, ssdp


def arp_conflicts(ip_map):
    """ip_map: (vlan, mac) -> {ips}. Flag one IP claimed by more than one MAC on the same VLAN."""
    owners = {}
    for (vlan, mac), ips in ip_map.items():
        for ip in ips:
            owners.setdefault((vlan, ip), set()).add(mac)
    return {k: v for k, v in owners.items() if len(v) > 1}


def show_passive(dhcp, mdns, ssdp, conflicts):
    banner("PASSIVE TRAFFIC ANALYSIS")
    servers = {d["server"] for d in dhcp}
    if dhcp:
        print(paint("DHCP traffic:", NEUTRAL_BOLD))
        for d in dhcp:
            extra = ", ".join(f"{k}: {v}" for k, v in d.items() if k not in ("type", "server"))
            print(f"    server {paint(d['server'], BRAND_DIM)}  {d.get('type', '')}  {extra}")
        if len(servers) > 1:
            print(paint(f"    ! {len(servers)} different DHCP servers answered - check for a rogue server: "
                        + ", ".join(sorted(servers)), ALERT))
    if conflicts:
        print(paint("\nARP conflicts:", ALERT))
        for (vlan, ip), macs in sorted(conflicts.items()):
            tag = f"vlan {vlan}: " if vlan else ""
            print(paint(f"    ! {tag}{ip} claimed by {len(macs)} MACs: ", ALERT) + ", ".join(sorted(macs)))
        print(paint("    Could be ARP spoofing, or normal HA/failover (routers, firewalls) - verify before acting.", WARN))
    if mdns or ssdp:
        print(paint("\nmDNS / SSDP broadcasts:", NEUTRAL_BOLD))
        for ip in sorted(set(mdns) | set(ssdp)):
            names = ", ".join(sorted(mdns.get(ip, ()))[:5])
            print(f"    {paint(ip, BRAND_DIM):<25}" + " | ".join(filter(None, [names, ssdp.get(ip, "")]))[:120])
    if not (dhcp or conflicts or mdns or ssdp):
        print("Nothing seen (normal for a short capture, or a switch port that only passes your own traffic).")


def wireless_interfaces():
    net_dir = Path("/sys/class/net")
    if not net_dir.exists():
        return []
    return [p.name for p in net_dir.iterdir() if (p / "wireless").exists()]


def wifi_scan_nmcli():
    """Nearby networks via nmcli (NetworkManager) - works without picking an interface."""
    try:
        r = subprocess.run(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY,CHAN", "dev", "wifi", "list",
                           "--rescan", "yes"], capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        return None, "nmcli scan timed out"
    if r.returncode != 0:
        return None, (r.stderr.strip().splitlines() or ["nmcli failed"])[0][:150]
    nets = []
    for line in r.stdout.splitlines():
        fields = [f.replace("\\:", ":").replace("\\\\", "\\") for f in re.split(r"(?<!\\):", line)]
        if len(fields) < 5:
            continue
        ssid, bssid, signal, security, chan = fields[:5]
        nets.append({"ssid": ssid or "(hidden)", "bssid": bssid,
                     "signal": int(signal) if signal.isdigit() else None,
                     "security": "Open" if security in ("", "--") else security, "chan": chan})
    return nets, None


def wifi_scan_iw(iface, timeout=20):
    """Fallback for systems without NetworkManager: `iw dev IFACE scan` (usually needs root)."""
    try:
        r = subprocess.run(["iw", "dev", iface, "scan"], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, "iw scan failed or timed out"
    if r.returncode != 0:
        return None, (r.stderr.strip().splitlines() or ["iw scan failed (needs root?)"])[0][:150]
    nets, cur = [], None
    for raw in r.stdout.splitlines():
        line = raw.strip()
        m = re.match(r"^BSS ([0-9a-f:]{17})", line)
        if m:
            if cur:
                nets.append(cur)
            cur = {"bssid": m.group(1), "ssid": "", "signal": None, "security": "Open", "chan": ""}
            continue
        if cur is None:
            continue
        if line.startswith("SSID:"):
            cur["ssid"] = line.split("SSID:", 1)[1].strip() or "(hidden)"
        elif line.startswith("signal:"):
            sm = re.search(r"(-?[\d.]+) dBm", line)
            if sm:
                cur["signal"] = float(sm.group(1))
        elif "WPA" in line or "RSN" in line:
            cur["security"] = "WPA/WPA2"
        elif "channel" in line:
            cm = re.search(r"channel (\d+)", line)
            if cm:
                cur["chan"] = cm.group(1)
    if cur:
        nets.append(cur)
    return nets, None


def signal_color(sig):
    if sig is None:
        return MUTED
    if sig > 0:  # percentage scale (nmcli)
        return GOOD if sig >= 60 else WARN if sig >= 30 else MUTED
    return GOOD if sig >= -60 else WARN if sig >= -80 else MUTED  # dBm scale (iw)


def run_wifi_scan():
    """Nearby SSIDs/signal/security via nmcli (preferred) or `iw scan` as a fallback, plus a
    simple same-SSID/mixed-security heuristic flag for a possible rogue AP / evil twin."""
    banner("WIFI SCAN")
    ifaces = wireless_interfaces()
    if shutil.which("nmcli"):
        nets, err = wifi_scan_nmcli()
    elif ifaces:
        print(f"[*] No nmcli - scanning on {ifaces[0]} with `iw` (needs root) ...")
        nets, err = wifi_scan_iw(ifaces[0])
    else:
        nets, err = None, "no wireless interface found, and nmcli isn't available"
    if err:
        print(paint(f"[!] {err}", WARN))
        return
    if not nets:
        print("└── no networks seen")
        return
    by_ssid = {}
    for n in nets:
        by_ssid.setdefault(n["ssid"], []).append(n)
    nets.sort(key=lambda n: -(n["signal"] if n["signal"] is not None else -999))
    print(paint(f"    {'SSID':<28}{'BSSID':<19}{'SIGNAL':<9}{'CHAN':<6}SECURITY", MUTED))
    for n in nets:
        rogue = len(by_ssid[n["ssid"]]) > 1 and len({x["security"] for x in by_ssid[n["ssid"]]}) > 1
        sig_txt = str(n["signal"]) if n["signal"] is not None else "?"
        sec_color = ALERT if n["security"] == "Open" else GOOD
        line = (paint(f"{n['ssid'][:27]:<28}", BRAND_DIM) + paint(f"{n['bssid']:<19}", MUTED)
                + paint(f"{sig_txt:<9}", signal_color(n["signal"])) + paint(f"{n['chan']:<6}", MUTED)
                + paint(n["security"], sec_color))
        note = paint("  [possible rogue AP/evil twin - same SSID, mixed security]", ALERT) if rogue else ""
        print("    " + line + note)


RESOLV_NS_RE = re.compile(r"^\s*nameserver\s+(\S+)", re.M)
DIG_TIME_RE = re.compile(r"Query time:\s*(\d+)\s*msec")
DNS_SLOW_MS = 500


def default_gateway():
    """(gateway_ip, iface) from `ip route show default`, or (None, None)."""
    if not shutil.which("ip"):
        return None, None
    try:
        r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
    except Exception:
        return None, None
    m = re.search(r"default via (\S+)(?: dev (\S+))?", r.stdout)
    return (m.group(1), m.group(2)) if m else (None, None)


def resolv_nameservers():
    try:
        text = Path("/etc/resolv.conf").read_text(encoding="utf-8")
    except OSError:
        return []
    return RESOLV_NS_RE.findall(text)


def dns_lookup_check(server, domain="example.com", timeout=3):
    """Ask `server` to resolve `domain` via dig. Returns (ok, ms, note) or None if dig is absent."""
    if not shutil.which("dig"):
        return None
    try:
        r = subprocess.run(["dig", f"@{server}", domain, "+time=2", "+tries=1"],
                            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, None, "timed out"
    if r.returncode != 0 or "ANSWER: 0" in r.stdout:
        return False, None, "no answer / refused"
    m = DIG_TIME_RE.search(r.stdout)
    return True, int(m.group(1)) if m else None, ""


def nmcli_field(iface, field):
    """One nmcli terse field, as a list of non-empty lines - or [] on any failure."""
    try:
        r = subprocess.run(["nmcli", "-t", "-g", field, "device", "show", iface],
                           capture_output=True, text=True, timeout=5)
    except Exception:
        return []
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()] if r.returncode == 0 else []


def nmcli_dns_gateway(iface):
    """Best-effort DHCP-assigned (dns_list, gateway) for `iface` via nmcli, or (None, None) if
    nmcli/the interface isn't available. Two separate single-field queries, since a multi-value
    field like IP4.DNS can't be reliably split back out of a combined -g query."""
    if not iface or not shutil.which("nmcli"):
        return None, None
    return nmcli_field(iface, "IP4.DNS"), (nmcli_field(iface, "IP4.GATEWAY") or [None])[0]


DHCP_SERVER_ID_RE = re.compile(r"Server Identifier:\s*(\S+)")


def bond_slaves(iface):
    """Physical slave interfaces of a Linux bonding master, or [] if `iface` isn't one (or has
    none). broadcast-dhcp-discover opens a raw L2 socket directly on whatever interface it's
    given - that's unreliable against a bonding master itself on some kernels/NIC drivers (the
    master has no link layer of its own to open), so retrying against each physical slave is a
    much more dependable fallback."""
    p = Path(f"/sys/class/net/{iface}/bonding_slaves")
    if not p.exists():
        return []
    return p.read_text(encoding="utf-8").split()


def iface_mac(iface):
    """This host's own MAC address for `iface`, or None if it can't be determined."""
    for row in local_interfaces() or []:
        if row.get("name") == iface and row.get("mac"):
            return row["mac"]
    return None


def _dhcp_discover_once(iface, timeout):
    """One invocation of nmap's broadcast-dhcp-discover against a single interface (or every
    'up' ethernet interface, if iface is falsy). Returns (lines, servers, raw_stdout).

    Uses this host's own real MAC for the DHCPDISCOVER instead of the script's default static
    placeholder (DE:AD:C0:DE:CA:FE) - a switch/AP with DHCP snooping or ARP/IP source-guard
    enabled (common on prosumer gear, e.g. UniFi) can silently drop a broadcast from a source MAC
    it doesn't recognize, which looks identical to "no DHCP server on this segment" from here.
    The real MAC is already a trusted, currently-leased address, so it isn't filtered the same
    way. No extra IP-pool-exhaustion risk versus the default: it's still one fixed MAC per run,
    not a new random one each time (that's a separate, opt-in mode the script offers)."""
    cmd = ["nmap", "--noninteractive", "--script", "broadcast-dhcp-discover", "--script-timeout", f"{timeout}s"]
    if iface:
        cmd += ["-e", iface]
        mac = iface_mac(iface)
        if mac:
            cmd += ["--script-args", f"broadcast-dhcp-discover.mac={mac}"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return [], [], ""
    lines = [ln[2:].rstrip() if ln.startswith("|_") else ln[1:].rstrip()
             for ln in r.stdout.splitlines() if ln.startswith("|")]
    servers = DHCP_SERVER_ID_RE.findall("\n".join(lines))
    return lines, servers, r.stdout


def dhcp_discover_check(iface, timeout=8):
    """Broadcast a real DHCPDISCOVER (via nmap's broadcast-dhcp-discover NSE script) and collect
    every DHCP server that answers, with whatever lease details each one offered. Needs root (raw
    packet send/listen) and ~`timeout` seconds per interface tried; returns None if nmap is
    missing, or (script_lines, server_ips, attempts) - script_lines is empty if nothing answered
    in time, and attempts lists every (interface, raw_stdout) actually tried, for troubleshooting.

    broadcast-dhcp-discover is a "prerule" script: it runs with no target at all (its own @usage
    is literally `sudo nmap --script broadcast-dhcp-discover`), and -e is the one thing that
    actually tells it which interface to use (the script reads nmap.get_interface(), i.e. -e,
    falling back to listening on every "up" ethernet interface if none is given) - a dummy target
    plus -sn/-Pn only gets in the way: confirmed that combination can silently come back empty
    against a real DHCP server, while this plain, documented invocation runs for the full
    timeout and works.

    If `iface` is a bonding master and the first attempt turns up nothing, retries against each
    physical slave in turn (see bond_slaves()) and merges whatever answered - stops as soon as
    one attempt finds a server, rather than paying the full timeout on every slave regardless."""
    if not shutil.which("nmap"):
        return None
    attempts = [iface] + [s for s in bond_slaves(iface) if s != iface] if iface else [None]
    all_lines, all_servers, tried = [], [], []
    for try_iface in attempts:
        lines, servers, raw = _dhcp_discover_once(try_iface, timeout)
        all_lines += lines
        all_servers += servers
        tried.append((try_iface, raw))
        if servers:
            break
    return all_lines, all_servers, tried


def check_gateway_dns(iface=None):
    """Sanity-check the basics everything else depends on: is the default gateway up, do the
    configured DNS servers actually answer, (best-effort) does what DHCP handed out match what's
    configured, and which DHCP server(s) answer a real DHCPDISCOVER broadcast. Reads local config
    and sends pings/DNS queries/a DHCP broadcast; no scanning."""
    banner("GATEWAY / DNS / DHCP CHECK")
    gw, gw_iface = default_gateway()
    iface = iface or gw_iface or default_interface()
    if not gw:
        print(paint("[!] no default route found - this host has no configured gateway", ALERT))
    else:
        print(f"[*] default gateway: {paint(gw, BRAND_DIM)}  (dev {gw_iface or '?'})")
        stats = ping_stats(gw, count=4, timeout=1)
        if not stats or not stats.get("rtt"):
            print(paint(f"    [!] gateway did not reply to ping ({(stats or {}).get('loss', 100)}% loss)", ALERT))
        else:
            rtt = stats["rtt"]
            color = GOOD if stats["loss"] == 0 else WARN
            print(paint(f"    [+] reachable, {stats['loss']}% loss, avg {rtt['avg']:.1f}ms "
                        f"(jitter {rtt['jitter']:.1f}ms)", color))

    print()
    nameservers = resolv_nameservers()
    if not nameservers:
        print(paint("[!] no nameserver lines found in /etc/resolv.conf", ALERT))
    else:
        print(f"[*] configured DNS server(s): {', '.join(nameservers)}")
        if not shutil.which("dig"):
            print(paint("    (install dnsutils/bind-tools for dig to test resolution)", MUTED))
        for ns in nameservers:
            result = dns_lookup_check(ns)
            if result is None:
                continue
            ok, ms, note = result
            if not ok:
                print(paint(f"    [!] {ns}: resolution failed ({note})", ALERT))
            elif ms is not None and ms > DNS_SLOW_MS:
                print(paint(f"    [!] {ns}: resolved but slow ({ms}ms)", WARN))
            else:
                print(paint(f"    [+] {ns}: resolving fine" + (f" ({ms}ms)" if ms is not None else ""), GOOD))

    dhcp_dns, dhcp_gw = nmcli_dns_gateway(iface)
    if dhcp_dns is not None:
        print()
        if dhcp_gw and gw and dhcp_gw != gw:
            print(paint(f"[!] DHCP-assigned gateway ({dhcp_gw}) differs from the active route ({gw})", WARN))
        if dhcp_dns and set(dhcp_dns) != set(nameservers):
            print(paint(f"[!] DHCP-assigned DNS ({', '.join(dhcp_dns)}) differs from "
                        f"/etc/resolv.conf ({', '.join(nameservers) or 'none'})", WARN))
        if (not dhcp_gw or dhcp_gw == gw) and (not dhcp_dns or set(dhcp_dns) == set(nameservers)):
            print(paint("[+] DHCP-assigned gateway/DNS match what's configured", GOOD))

    print()
    print(f"[*] broadcasting a DHCPDISCOVER on {iface or '(auto)'} to see which server(s) answer "
          "(takes a few seconds) ...")
    result = dhcp_discover_check(iface)
    if result is None:
        print(paint("    nmap not found - can't run this part", MUTED))
    else:
        lines, servers, attempts = result
        unique = sorted(set(servers))
        if not unique:
            tried = ", ".join(t or "(every up ethernet interface)" for t, _ in attempts)
            print(paint(f"    no DHCP server answered via {tried} (normal if this segment doesn't "
                        "use DHCP, if broadcast is filtered, or if this wasn't run as root)", MUTED))
            # "Starting Nmap"/"Nmap done"/"WARNING: No targets were specified" are boilerplate
            # that print on every run of this prerule script, success or not - strip just those
            # lines rather than hiding the whole block whenever one of them shows up (which was
            # effectively always), so an actual error underneath still gets surfaced.
            boring = ("Starting Nmap", "Nmap done:", "WARNING: No targets were specified")
            raw_lines = [ln for _, raw in attempts for ln in raw.splitlines()
                         if ln.strip() and not any(b in ln for b in boring)]
            if raw_lines:
                print(paint("    nmap said:", MUTED))
                for ln in raw_lines:
                    print(paint(f"      {ln}", MUTED))
        elif len(unique) > 1:
            print(paint(f"[!] {len(unique)} different DHCP server(s) answered: " + ", ".join(unique), WARN))
            for line in lines:
                print(f"    {line}")
        else:
            print(paint(f"[+] DHCP server: {unique[0]}", GOOD))
            for line in lines:
                print(f"    {line}")


STANDARD_ETHERNET_MTU = 1500
MTU_PROBE_CEILING = 1472  # ICMP payload bytes; +28 (IP+ICMP headers) = 1500 on the wire


def _df_ping_ok(host, size, timeout):
    """True if a single DF-set (don't-fragment) ping of this ICMP payload size reaches `host`."""
    try:
        r = subprocess.run(["ping", "-M", "do", "-c", "1", "-W", str(timeout), "-s", str(size), host],
                           capture_output=True, text=True, timeout=timeout + 2)
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0


def mtu_test(host, timeout=1):
    """Binary-search the largest ICMP payload that reaches `host` with the don't-fragment bit set,
    to find the effective path MTU (payload + 28 bytes of IP/ICMP header). Returns None if `host`
    doesn't even answer a minimal-size ping (nothing meaningful to measure), or (mtu, probes)."""
    if not shutil.which("ping"):
        return None
    probes = 0
    def probe(size):
        nonlocal probes
        probes += 1
        return _df_ping_ok(host, size, timeout)
    if not probe(28):  # ~56 bytes on the wire; about as small as a real ping gets
        return None
    lo, hi, best = 28, MTU_PROBE_CEILING, 28
    while lo <= hi:
        mid = (lo + hi) // 2
        if probe(mid):
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return best + 28, probes


def show_mtu_test(host, timeout=1):
    """Find the path MTU to `host` by binary-searching DF-set ping sizes, and flag anything below
    the standard 1500-byte Ethernet MTU as a sign of a tunnel/VPN/PPPoE hop or a misconfiguration
    somewhere on the path. Sends ICMP echo requests only; nothing is saved or scanned."""
    banner(f"MTU / FRAGMENTATION TEST to {host}")
    if not shutil.which("ping"):
        print(paint("[!] ping not found", ALERT))
        return
    print("[*] sending DF (don't-fragment) pings of increasing size to find where it breaks ...")
    result = mtu_test(host, timeout)
    if result is None:
        print(paint(f"[!] {host} did not answer even a minimal ping - check reachability first", ALERT))
        return
    mtu, probes = result
    print(f"    ({probes} probe(s) sent)")
    if mtu >= STANDARD_ETHERNET_MTU:
        print(paint(f"[+] path MTU to {host}: {mtu} bytes - standard Ethernet MTU or larger, "
                    "no fragmentation issue", GOOD))
    else:
        print(paint(f"[!] path MTU to {host}: {mtu} bytes - below the standard {STANDARD_ETHERNET_MTU}. "
                    "Something on the path is dropping larger DF-set packets instead of fragmenting "
                    "them: a VPN/tunnel hop, PPPoE link, or a misconfigured interface MTU somewhere "
                    "between here and the host.", WARN))


def arp_table():
    """This host's own ARP/neighbor cache: ip -> {mac, state, dev}. Reads it; sends nothing."""
    if not shutil.which("ip"):
        return None
    try:
        r = subprocess.run(["ip", "-j", "neigh", "show"], capture_output=True, text=True, timeout=5)
        rows = json.loads(r.stdout or "[]")
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return None
    table = {}
    for row in rows:
        ip = row.get("dst", "")
        if ip:
            table[ip] = {"mac": (row.get("lladdr") or "").lower(),
                         "state": " ".join(row.get("state") or []), "dev": row.get("dev", "")}
    return table


ARP_STATE_COLOR = {"REACHABLE": GOOD, "PERMANENT": BRAND_DIM, "STALE": MUTED, "DELAY": WARN,
                   "PROBE": WARN, "FAILED": ALERT, "INCOMPLETE": ALERT, "NOARP": MUTED}


def ip_sort_key(ip):
    """Sort key for a list of IP strings that may mix IPv4 and IPv6 (e.g. `ip neigh` returns both
    ARP and NDP entries in one table) - ipaddress.IPv4Address and IPv6Address raise TypeError if
    compared directly, so the address family goes in the key ahead of the address itself, keeping
    same-family addresses sorted together without the two instance types ever being compared.
    Unparseable entries sort last, by their raw string."""
    try:
        addr = ipaddress.ip_address(ip)
        return (0, addr.version, addr)
    except ValueError:
        return (1, 0, ip)


LAN_WAN_COLOR = {"LOCAL": MUTED, "LAN": GOOD, "WAN": ACCENT, "MCAST": BRAND_DIM}


def classify_lan_wan(ip):
    """LOCAL / LAN / WAN / MCAST for an IP, from the address's own properties alone - not tied
    to whatever subnet(s) this host happens to be scanning right now. '?' if unparseable."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if addr.is_loopback:
        return "LOCAL"
    if addr.is_multicast:
        return "MCAST"
    if addr.is_private or addr.is_link_local:
        return "LAN"
    return "WAN"


_rdns_cache = {}


def reverse_dns(ip, timeout=0.8):
    """Best-effort PTR lookup, cached for the life of the process so repeated hits on the same
    IP (common for talkers/connections) don't each pay the DNS round trip. None on any failure."""
    if ip in _rdns_cache:
        return _rdns_cache[ip]
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        name = None
    finally:
        socket.setdefaulttimeout(old)
    _rdns_cache[ip] = name
    return name


def label_for_ip(ip, names, known, arp=None):
    """Best available human label for `ip`: your saved label (via its MAC, from ARP or the last
    scan) > the last scan's hostname > reverse DNS PTR > OUI vendor. '' if nothing is known."""
    mac = (((arp or {}).get(ip) or {}).get("mac") or known.get(ip, {}).get("mac") or "").lower()
    if mac and names.get(mac):
        return names[mac]
    host = known.get(ip, {})
    if host.get("hostname"):
        return host["hostname"]
    ptr = reverse_dns(ip)
    if ptr:
        return ptr
    return mac_vendor(mac) if mac else ""


_asn_cache = {}
CYMRU_TXT_RE = re.compile(r'"([^"]+)"')

# A short, deliberately conservative list of ASNs publicly documented as a VPN provider's own
# infrastructure, or as a hosting company VPN providers commonly lease relay IPs from (Tzulo and
# 31173 Services AB both host real Mullvad relays, for instance - confirmed against Mullvad's own
# published server list). This is a hint, not proof - always check the provider's own relay/exit
# list for certainty. Deliberately leaves out plain cloud/VPS providers (DigitalOcean, Hetzner,
# ...) that host all sorts of ordinary servers, not just VPN exits - those get the lighter,
# keyword-based "hosting/datacenter" hint below instead.
KNOWN_VPN_ASNS = {
    "11878": "Tzulo - hosts relays for Mullvad VPN",
    "39351": "31173 Services AB - Mullvad VPN's own ASN",
    "9009": "M247 - hosts relays for several VPN providers (Mullvad, NordVPN, and others)",
    "60068": "CDN77 (Datacamp Limited) - hosting frequently used for VPN/proxy exits",
    "212238": "Datacamp Limited - hosting frequently used for VPN/proxy exits",
}
HOSTING_KEYWORD_RE = re.compile(r"\b(hosting|vps|dedicated|datacenter|data center|colo(?:cation)?|cloud)\b", re.I)


def hosting_hint(asn_num, org):
    """Best-effort 'this looks like hosting, not a residential ISP' hint for a WAN peer's ASN -
    useful context, never proof of anything (a VPN provider's own infrastructure and a plain VPS
    host both show up here the same way, and a residential ISP's name might coincidentally match
    the keyword list)."""
    known = KNOWN_VPN_ASNS.get(str(asn_num))
    if known:
        return known
    if org and HOSTING_KEYWORD_RE.search(org):
        return "hosting/datacenter, not a residential ISP"
    return None


def asn_lookup(ip, timeout=2):
    """Best-effort ASN / BGP prefix / network-owner lookup for a public IP via Team Cymru's free
    IP-to-ASN DNS service - no API key or account, same technique nmap's own asn-query.nse script
    uses. Two chained DNS TXT queries: the IP (octets reversed) under origin.asn.cymru.com gives
    "ASN | prefix | country | registry | allocated"; AS<n> under asn.cymru.com then gives
    "ASN | country | registry | allocated | AS name" for the organization behind that ASN.
    Also sets result["hint"] to a best-effort "this looks like hosting/VPN, not a residential
    ISP" note (see hosting_hint()), or None if nothing matched.
    None for private/loopback/multicast/link-local IPs, IPv6 (origin6 zone not implemented here),
    if `dig` is missing, or on any lookup failure/timeout - this never blocks on a dead network."""
    if ip in _asn_cache:
        return _asn_cache[ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4 or addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local:
        _asn_cache[ip] = None
        return None
    if not shutil.which("dig"):
        _asn_cache[ip] = None
        return None

    def dig_txt(name):
        try:
            r = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        m = CYMRU_TXT_RE.search(r.stdout)
        return m.group(1) if m else None

    result = None
    origin_name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    origin = dig_txt(origin_name)
    if origin:
        parts = [p.strip() for p in origin.split("|")]
        if len(parts) >= 4:
            asn_num = parts[0].split()[0]  # a multi-homed prefix can list several space-separated ASNs
            result = {"asn": asn_num, "prefix": parts[1], "country": parts[2], "registry": parts[3], "org": ""}
            as_info = dig_txt(f"AS{asn_num}.asn.cymru.com")
            if as_info:
                as_parts = [p.strip() for p in as_info.split("|")]
                if len(as_parts) >= 5:
                    result["org"] = as_parts[4]
            result["hint"] = hosting_hint(asn_num, result["org"])
    _asn_cache[ip] = result
    return result


SS_PROC_RE = re.compile(r'\(\("([^"]+)",pid=(\d+)')


def _ss_rows(args):
    """Run `ss` with the given extra args and parse its table into dicts. Purely local
    introspection - reads this host's own socket table; sends nothing."""
    if not shutil.which("ss"):
        return None
    try:
        r = subprocess.run(["ss"] + args, capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        return []
    rows = []
    for line in r.stdout.splitlines()[1:]:
        parts = line.split()
        # Netid State Recv-Q Send-Q Local-Address:Port Peer-Address:Port [Process]
        if len(parts) < 6:
            continue
        netid, state, local, peer = parts[0], parts[1], parts[4], parts[5]
        proc_text = " ".join(parts[6:])
        laddr, _, lport = local.rpartition(":")
        paddr, _, pport = peer.rpartition(":")
        m = SS_PROC_RE.search(proc_text)
        rows.append({"proto": netid, "state": state, "laddr": laddr or local, "lport": lport,
                     "paddr": paddr or peer, "pport": pport,
                     "proc": m.group(1) if m else "", "pid": m.group(2) if m else ""})
    return rows


def local_listening_ports():
    return _ss_rows(["-tulpn"])


def local_connections():
    # -tu together (not just -t) keeps the Netid column in ss's output consistent with -tulpn above;
    # filtering state in Python avoids ss's "state established" filter dropping that column entirely.
    rows = _ss_rows(["-tunp"])
    return [r for r in rows if r["state"] == "ESTAB"] if rows is not None else None


def show_local_ports(outdir=SCANS_DIR):
    """This host's own listening ports and established connections via `ss`. Each remote peer on
    an established connection is tagged LAN/WAN/MCAST and labeled where possible (your saved
    label > last scan's hostname > reverse DNS PTR > OUI vendor). Purely local introspection plus
    read-only DNS lookups; process names need root."""
    banner("LOCAL OPEN PORTS & ACTIVE CONNECTIONS")
    if not shutil.which("ss"):
        print(paint("[!] `ss` not found", ALERT))
        return
    if os.geteuid() != 0:
        print(paint("[*] not running as root - process names/PIDs may be blank", MUTED))
    listening = local_listening_ports() or []
    print(paint(f"  LISTENING ({len(listening)})", NEUTRAL_BOLD))
    for row in sorted(listening, key=lambda r: (r["proto"], int(r["lport"]) if r["lport"].isdigit() else -1)):
        exposed = row["laddr"] in ("0.0.0.0", "*", "::")
        addr_color = WARN if exposed else GOOD
        who = f"{row['proc']} (pid {row['pid']})" if row["proc"] else paint("? (no permission to see)", MUTED)
        print(f"    {row['proto']:<5} " + paint(f"{row['laddr']}:{row['lport']}", addr_color).ljust(40)
              + f" {who}")
    print()
    conns = local_connections() or []
    print(paint(f"  ESTABLISHED CONNECTIONS ({len(conns)})", NEUTRAL_BOLD))
    if conns:
        arp, names, known = arp_table() or {}, load_names(), last_scan_hosts(outdir)
        print(paint(f"    {'':<5}{'LOCAL':<22}{'REMOTE':<23}{'':<7}{'LABEL':<22}PROCESS", MUTED))
    for row in conns:
        who = f"{row['proc']} (pid {row['pid']})" if row["proc"] else paint("? (no permission to see)", MUTED)
        tag = classify_lan_wan(row["paddr"])
        tag_disp = paint(f"{tag:<6}", LAN_WAN_COLOR.get(tag, NEUTRAL))
        label = label_for_ip(row["paddr"], names, known, arp) if tag != "LOCAL" else ""
        local_ep = f"{row['laddr']}:{row['lport']}"
        peer_ep = f"{row['paddr']}:{row['pport']}"
        print(f"    {row['proto']:<5}{local_ep:<19} -> {peer_ep:<20} {tag_disp}{fit(label, 22)} {who}")
        if tag == "WAN":
            info = asn_lookup(row["paddr"])
            if info and info.get("org"):
                line = f"           AS{info['asn']} {info['org']} ({info['country']})"
                print(paint(line, ACCENT_DIM) + (paint(f"  [{info['hint']}]", WARN) if info.get("hint") else ""))
    if not conns:
        print(paint("    (none)", MUTED))


def show_arp_table(outdir):
    """This host's ARP cache, with each MAC's vendor looked up locally and cross-referenced
    against your saved labels and the last scan's hostnames. No packets sent, no scanning."""
    banner("ARP TABLE (this host's cache)")
    table = arp_table()
    if table is None:
        print(paint("[!] couldn't read the ARP cache (needs the `ip` command)", WARN))
        return
    if not table:
        print("└── empty - ping or scan something first to populate it")
        return
    names = load_names()
    known = last_scan_hosts(outdir)

    print(paint(f"    {'IP':<28}{'MAC':<18}{'STATE':<12}{'VENDOR':<24}LABEL", MUTED))
    for ip in sorted(table, key=ip_sort_key):
        info = table[ip]
        mac = info["mac"]
        vendor = mac_vendor(mac) if mac else ""
        label = names.get(mac, "") or known.get(ip, {}).get("hostname", "")
        state = info["state"] or "?"
        mac_disp = mac or "(none)"
        line = (paint(f"{fit(ip, 28)}", BRAND_DIM) + paint(f"{mac_disp:<18}", BRAND_DIM if mac else MUTED)
                + paint(f"{state:<12}", ARP_STATE_COLOR.get(state, MUTED))
                + paint(f"{vendor:<24}", ACCENT_DIM) + label)
        print("    " + line.rstrip())


def check_port(ip, port, timeout=2):
    """Raw TCP connect, no nmap. Returns (open: bool, ms: float|None, note: str|None)."""
    start = datetime.now()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True, (datetime.now() - start).total_seconds() * 1000, None
    except (socket.timeout, TimeoutError):
        return False, None, "timed out (likely filtered)"
    except ConnectionRefusedError:
        return False, None, "connection refused (closed)"
    except OSError as e:
        return False, None, str(e)


def show_port_check(host, ports):
    banner(f"PORT CHECK {host}")
    for port in ports:
        is_open, ms, note = check_port(host, port)
        num = paint(f"{port:<6}", BRAND_DIM)
        if is_open:
            print(f"    {num} {paint('OPEN', GOOD):<17} {ms:.0f} ms")
        else:
            color = ALERT if note and "refused" in note else WARN
            print(f"    {num} {paint('CLOSED', color):<17} {note or ''}")


def port_check_menu():
    host = ask("Target host or IP")
    if not host:
        return
    ports_in = ask("Port(s), comma-separated", "80")
    ports = [int(p) for p in ports_in.split(",") if p.strip().isdigit()]
    if not ports:
        print("No valid ports given.")
        return
    show_port_check(host, ports)


def bson_doc(fields):
    """Minimal BSON document encoder - just enough (int32 + string fields) for a MongoDB probe."""
    body = b""
    for name, kind, value in fields:
        if kind == "int32":
            body += b"\x10" + name.encode() + b"\x00" + struct.pack("<i", value)
        elif kind == "string":
            s = value.encode() + b"\x00"
            body += b"\x02" + name.encode() + b"\x00" + struct.pack("<i", len(s)) + s
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def check_redis_auth(ip, port=6379, timeout=3):
    """True if a Redis server answers PING without credentials. None if unreachable/not Redis."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(b"PING\r\n")
            resp = s.recv(200)
    except OSError:
        return None
    if resp.startswith(b"+PONG"):
        return True
    if b"NOAUTH" in resp:
        return False
    return None


def check_mongo_auth(ip, port=27017, timeout=4):
    """True if a MongoDB server answers an isMaster probe without credentials (modern OP_MSG
    wire protocol, MongoDB 3.6+; older servers using the legacy protocol won't match)."""
    doc = bson_doc([("isMaster", "int32", 1), ("$db", "string", "admin")])
    body = struct.pack("<I", 0) + b"\x00" + doc  # flagBits=0, section kind 0 (a BSON document)
    msg = struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body  # opCode 2013 = OP_MSG
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(msg)
            resp = s.recv(4096)
    except OSError:
        return None
    if not resp:
        return None
    return b"ismaster" in resp.lower() or b"maxwireversion" in resp.lower()


def check_elasticsearch_auth(ip, port=9200, timeout=4):
    """True if Elasticsearch's root endpoint answers with cluster info, no credentials needed."""
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/")
        r = conn.getresponse()
        body = r.read(500)
        conn.close()
    except OSError:
        return None
    if r.status == 200 and (b"cluster_name" in body or b"You Know, for Search" in body):
        return True
    if r.status in (401, 403):
        return False
    return None


def check_postgres_auth(ip, port=5432, user="postgres", database="postgres", timeout=4):
    """True if PostgreSQL grants AuthenticationOk to `user` with zero credentials ever sent -
    what a `trust`-authenticated pg_hba.conf entry looks like. Never sends a password; if the
    server asks for one (cleartext/md5/SASL), that's a normal pass, not a failure."""
    try:
        params = f"user\x00{user}\x00database\x00{database}\x00\x00".encode()
        msg = struct.pack("!ii", len(params) + 8, 196608) + params  # len, protocol 3.0
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(msg)
            resp = s.recv(4096)
    except OSError:
        return None
    if len(resp) < 9 or resp[0:1] != b"R":
        return False  # error / rejected outright / not postgres
    auth_type = int.from_bytes(resp[5:9], "big")
    return auth_type == 0  # 0 = AuthenticationOk


def mysql_read_packet(sock):
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            return None, None
        hdr += chunk
    length = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            break
        payload += chunk
    return hdr[3], payload


def mysql_write_packet(sock, seq, payload):
    length = len(payload)
    hdr = bytes([length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF, seq & 0xFF])
    sock.sendall(hdr + payload)


def check_mysql_auth(ip, port=3306, user="root", timeout=4):
    """True if MySQL/MariaDB accepts `user` with a blank password. Sends a zero-length
    auth-response - the protocol's own encoding for "empty password" - rather than guessing
    one, so no password hashing/crypto is needed for this specific check."""
    caps = 0x00000001 | 0x00000200 | 0x00008000 | 0x00080000  # LONG_PW|PROTO41|SECURE_CONN|PLUGIN_AUTH
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            seq, greeting = mysql_read_packet(s)
            if not greeting or len(greeting) < 2:
                return None
            resp = struct.pack("<I", caps) + struct.pack("<I", 1 << 24) + bytes([33]) + b"\x00" * 23
            resp += user.encode() + b"\x00" + b"\x00" + b"mysql_native_password\x00"
            mysql_write_packet(s, (seq or 0) + 1, resp)
            seq2, reply = mysql_read_packet(s)
            if not reply:
                return False
            if reply[0:1] == b"\x00":
                return True  # OK packet - blank password accepted
            if reply[0:1] == b"\xfe":  # AuthSwitchRequest - retry blank response for new plugin
                mysql_write_packet(s, (seq2 or 0) + 1, b"\x00")
                _, reply2 = mysql_read_packet(s)
                return bool(reply2 and reply2[0:1] == b"\x00")
            return False  # ERR packet
    except (OSError, struct.error):
        return False


DB_CHECKS = {6379: ("Redis", check_redis_auth), 27017: ("MongoDB", check_mongo_auth),
             9200: ("Elasticsearch", check_elasticsearch_auth),
             5432: ("PostgreSQL", check_postgres_auth),
             3306: ("MySQL/MariaDB", check_mysql_auth)}


def show_db_auth_check(host, ports):
    """Read-only: confirms whether a DB answers without credentials. Never reads/writes data."""
    banner(f"DB AUTH CHECK {host}")
    for port in ports:
        name, fn = DB_CHECKS.get(port, (None, None))
        label = paint(f"{(name + f' ({port})') if name else port:<22}", BRAND_DIM)
        if not fn:
            note = ("no check for this port" if port != 1433 else
                     "no check for this port (MSSQL/TDS isn't implemented - protocol's too "
                     "heavy to safely hand-roll; a tool like pymssql could check it)")
            print(f"    {label} {paint(note, MUTED)}")
            continue
        result = fn(host, port)
        if result is True:
            print(f"    {label} {paint('UNAUTHENTICATED ACCESS', ALERT)}  - answered without credentials")
        elif result is False:
            print(f"    {label} {paint('auth required', GOOD)}")
        else:
            print(f"    {label} {paint('no response / not reachable', MUTED)}")


SMTP_PORTS = (25, 465, 587)


def smtp_probe(ip, port, timeout=4):
    """Connect to an SMTP(-ish) port, grab the greeting banner, and send EHLO to see what the
    server advertises - notably STARTTLS. Port 465 is SMTPS (implicit TLS), so that whole exchange
    happens inside a TLS wrapper. Nothing is authenticated and no mail is ever sent."""
    try:
        if port == 465:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(socket.create_connection((ip, port), timeout=timeout), server_hostname=ip)
        else:
            s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        greeting = s.recv(1024).decode(errors="replace").strip()
        if not greeting.startswith("220"):
            s.close()
            return {"banner": greeting, "caps": [], "starttls": False, "implicit_tls": port == 465}
        s.sendall(b"EHLO lanmap.local\r\n")
        resp = s.recv(4096).decode(errors="replace")
        s.close()
        caps = [ln.strip() for ln in resp.splitlines() if ln.strip()]
        starttls = any("STARTTLS" in ln.upper() for ln in caps)
        return {"banner": greeting, "caps": caps, "starttls": starttls, "implicit_tls": port == 465}
    except (OSError, ssl.SSLError):
        return None


def show_smtp_check(host, ports=SMTP_PORTS):
    """Banner-grab + capability check on mail ports - reachability and TLS support only, no
    authentication attempted and no mail sent."""
    banner(f"EMAIL / SMTP PORT CHECK {host}")
    for port in ports:
        label = paint(f"{host}:{port:<6}", BRAND_DIM)
        result = smtp_probe(host, port)
        if result is None:
            print(f"    {label} {paint('closed / not reachable / not SMTP', MUTED)}")
            continue
        print(f"    {label} {paint('open', GOOD)}  {result['banner']}")
        if result["implicit_tls"]:
            print(paint("        implicit TLS (SMTPS) - greeting read inside a TLS session", BRAND_DIM))
        if result["starttls"]:
            print(paint("        STARTTLS offered", GOOD))
        elif not result["implicit_tls"] and result["caps"]:
            print(paint("        no STARTTLS offered - traffic here would be in the clear", WARN))
        for cap in result["caps"][1:]:
            print(f"        {paint(cap, MUTED)}")


def smtp_check_menu():
    host = ask("Target host or IP")
    if not host:
        return None
    ports_in = ask("Port(s), comma-separated", ",".join(str(p) for p in SMTP_PORTS))
    ports = [int(p) for p in ports_in.split(",") if p.strip().isdigit()] or list(SMTP_PORTS)
    return ["--smtp-check", host, "--smtp-ports", ",".join(str(p) for p in ports)]


def db_check_menu():
    host = ask("Target host or IP")
    if not host:
        return
    print("Checked: Redis 6379, MongoDB 27017, Elasticsearch 9200, PostgreSQL 5432, MySQL/MariaDB 3306")
    ports_in = ask("Port(s), comma-separated", "6379,27017,9200,5432,3306")
    ports = [int(p) for p in ports_in.split(",") if p.strip().isdigit()]
    if not ports:
        print("No valid ports given.")
        return
    show_db_auth_check(host, ports)


# A short, well-known "people actually leave these" list - not a wordlist attack, just the
# handful of pairs that show up constantly in real default-credential audits.
DEFAULT_CRED_PAIRS = [
    ("admin", "admin"), ("admin", "password"), ("admin", ""), ("admin", "1234"), ("admin", "changeme"),
    ("root", "root"), ("root", "toor"), ("root", ""), ("root", "password"),
    ("user", "user"), ("guest", "guest"), ("", ""),
]


def parse_cred_pairs(text):
    """'admin:admin,root:toor' -> [(admin,admin),(root,toor)]. Blank falls back to the built-in list."""
    if not text.strip():
        return list(DEFAULT_CRED_PAIRS)
    pairs = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        user, _, pw = item.partition(":")
        pairs.append((user, pw))
    return pairs


def try_ftp_cred(ip, user, pw, port=21, timeout=4):
    import ftplib
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=timeout)
        ftp.login(user, pw)
        ftp.quit()
        return True
    except ftplib.all_errors:
        return False
    except OSError:
        return False


def try_redis_cred(ip, pw, port=6379, timeout=3):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(f"*2\r\n$4\r\nAUTH\r\n${len(pw)}\r\n{pw}\r\n".encode())
            resp = s.recv(256)
            return resp.startswith(b"+OK")
    except OSError:
        return False


def http_connection(scheme, ip, port, timeout=4):
    if scheme == "https":
        return http.client.HTTPSConnection(ip, port, timeout=timeout, context=ssl._create_unverified_context())
    return http.client.HTTPConnection(ip, port, timeout=timeout)


def try_http_basic_cred(ip, user, pw, port=80, timeout=4, path="/", scheme="http"):
    import base64
    try:
        conn = http_connection(scheme, ip, port, timeout)
        token = base64.b64encode(f"{user}:{pw}".encode()).decode()
        conn.request("GET", path, headers={"Authorization": f"Basic {token}"})
        resp = conn.getresponse()
        resp.read()
        return resp.status != 401 and resp.status < 500
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return False
    finally:
        try:
            conn.close()
        except Exception:
            pass


class LoginFormParser(html.parser.HTMLParser):
    """Finds every <form> on a page that contains a password input, recording its action,
    method, and the input names - enough to guess which field is the username and which is
    the password without any site-specific knowledge."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._cur = {"action": attrs.get("action", ""), "method": (attrs.get("method") or "post").lower(),
                         "inputs": []}
        elif tag == "input" and self._cur is not None:
            self._cur["inputs"].append({"type": (attrs.get("type") or "text").lower(),
                                        "name": attrs.get("name", ""), "value": attrs.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            if any(i["type"] == "password" for i in self._cur["inputs"]):
                self.forms.append(self._cur)
            self._cur = None


def classify_login_page(status, headers, body):
    """'basic' (HTTP Basic Auth challenge), 'form' (a page with a password field), or None."""
    if status == 401 and "basic" in headers.get("www-authenticate", "").lower():
        return "basic"
    if status and status < 500 and body:
        parser = LoginFormParser()
        try:
            parser.feed(body)
        except Exception:
            pass
        if parser.forms:
            return "form"
    return None


def discover_login_uis(host, ports, timeout=4):
    """For each port, try https then http: GET '/' and classify the response as a login UI.
    Returns a list of (scheme, port, kind, body) - body is the page text for a 'form' kind,
    None for 'basic'. Tries both schemes but stops at the first match per port."""
    found = []
    for port in ports:
        for scheme in ("https", "http"):
            try:
                conn = http_connection(scheme, host, port, timeout)
                conn.request("GET", "/", headers={"User-Agent": "lanmap"})
                resp = conn.getresponse()
                body = resp.read(65536).decode("utf-8", "replace")
                headers = {k.lower(): v for k, v in resp.getheaders()}
                status = resp.status
            except (OSError, http.client.HTTPException, ssl.SSLError):
                continue
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            kind = classify_login_page(status, headers, body)
            if kind:
                found.append((scheme, port, kind, body if kind == "form" else None))
                break  # don't also report the other scheme on the same port
    return found


def try_form_login(scheme, host, port, body, user, pw, timeout=4):
    """Best-effort only: parses the first password-bearing form, POSTs user/pw into the
    field names it guessed, and reports whether the login markers disappeared from the
    response. No CSRF-token handling, so a hardened login page will likely read as a miss
    even when the credential is correct - treat a hit as a strong lead, not proof."""
    parser = LoginFormParser()
    try:
        parser.feed(body)
    except Exception:
        return None
    if not parser.forms:
        return None
    form = parser.forms[0]
    user_field = next((i["name"] for i in form["inputs"]
                       if i["type"] in ("text", "email") and i["name"]), None) or "username"
    pw_field = next((i["name"] for i in form["inputs"] if i["type"] == "password" and i["name"]), "password")
    fields = {i["name"]: i["value"] for i in form["inputs"] if i["name"] and i["type"] not in ("submit", "button")}
    fields[user_field] = user
    fields[pw_field] = pw
    data = urllib.parse.urlencode(fields)
    action = form["action"] or "/"
    try:
        conn = http_connection(scheme, host, port, timeout)
        conn.request("POST", action, body=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp_body = resp.read(65536).decode("utf-8", "replace")
        status = resp.status
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass
    had_password_field = classify_login_page(200, {}, resp_body) == "form"
    looks_successful = status in (301, 302, 303) or not had_password_field
    return looks_successful, status


def try_ssh_cred(ip, user, pw, port=22, timeout=5):
    """True/False, or None if paramiko isn't installed (SSH check needs it - no hand-rolled
    SSH auth here; shelling out to `ssh`/`sshpass` would put the password in `ps aux`)."""
    try:
        import paramiko
    except ImportError:
        return None
    # paramiko logs failed-connection exceptions (e.g. a reset banner read) to its own
    # "paramiko.transport" logger at ERROR level; with no handler configured elsewhere,
    # Python's default last-resort handler prints the full traceback to stderr. We already
    # catch and handle these below, so silence paramiko's own noise instead of mine.
    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=port, username=user, password=pw, timeout=timeout,
                        banner_timeout=timeout, auth_timeout=timeout,
                        look_for_keys=False, allow_agent=False)
        return True
    except paramiko.AuthenticationException:
        return False
    except (paramiko.SSHException, OSError, EOFError):
        return False
    except Exception:
        # paramiko's exception surface is wide (BadHostKeyException, ProxyCommandFailure, ...);
        # this is a probe, not a client - any failure to connect/auth just means "not this one".
        return False
    finally:
        client.close()


CRED_PROTOCOLS = ("ssh", "ftp", "http", "redis", "weblogin")
CRED_DEFAULT_PORTS = {"ssh": 22, "ftp": 21, "http": 80, "redis": 6379}

# "ALL" at the port prompt expands to these instead of just the one default port - the usual
# alt/admin ports each protocol turns up on in practice, not an arbitrary full port sweep.
CRED_COMMON_PORTS = {
    "ssh": [22, 2222, 22220, 22222],
    "ftp": [21, 2121, 2221],
    "http": [80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 3000, 5000, 7001, 9000, 9090, 10000],
    "redis": [6379, 6380, 16379],
}
CRED_COMMON_PORTS["weblogin"] = CRED_COMMON_PORTS["http"]


CRED_CHECK_REFRESH_SECS = 0.15


def default_cred_check(host, protocols, pairs, ports=None):
    """Try a short list of credential pairs against the chosen protocol(s) on one host, across
    every port given for that protocol, and stop at the first hit per protocol. Active login
    attempts - only point this at hosts you own or are explicitly authorized to test; repeated
    failed logins can trip lockouts/alerting.

    This runs one attempt at a time (there's no safe way to parallelize login attempts without
    risking account lockouts), so instead of a redrawn table it shows a single live status line
    that updates in place with what's being tried and how many hits so far, clearing out of the
    way the instant there's something real to print."""
    ports = ports or {}
    banner(f"DEFAULT CREDENTIAL CHECK {host}")
    print(f"[*] protocol(s): {', '.join(protocols)}   pairs to try: {len(pairs)}")
    print(paint("[!] Active login attempts - only run this against hosts you own or are "
                "authorized to test.", WARN))
    hits = []
    tested = 0
    live = sys.stdout.isatty()
    last_draw = time.monotonic()

    def est(proto):
        if proto == "weblogin":
            return 0  # unknown until discovery; folded in once known
        pp = ports.get(proto) or [CRED_DEFAULT_PORTS[proto]]
        if isinstance(pp, int):
            pp = [pp]
        if proto == "ssh" and not _paramiko_available():
            return 0
        return len(pp) * len(pairs)

    total = sum(est(p) for p in protocols)

    def status(trying=""):
        nonlocal last_draw
        if not live:
            return
        now = time.monotonic()
        if now - last_draw < CRED_CHECK_REFRESH_SECS:
            return
        last_draw = now
        denom = f"/{total}" if total else ""
        tail = f" - trying {trying}" if trying else ""
        sys.stdout.write("\r\033[K" + paint(f"[*] checked {tested}{denom} attempt(s), "
                                            f"{len(hits)} hit(s) so far{tail} ...", BRAND_DIM))
        sys.stdout.flush()

    def clear():
        if live:
            sys.stdout.write("\r\033[K")

    for proto in protocols:
        if proto == "weblogin":
            proto_ports = ports.get(proto) or list(CRED_COMMON_PORTS["http"])
            clear()
            print(f"[*] weblogin: probing {len(proto_ports)} port(s) (http+https) for a login page ...")
            logins = discover_login_uis(host, proto_ports)
            if not logins:
                clear()
                print(paint("    weblogin: no login UI found on the probed ports", MUTED))
                continue
            total += len(logins) * len(pairs)
            found = False
            for scheme, port, kind, body in logins:
                clear()
                print(f"    found a {kind}-login UI at {scheme}://{host}:{port}")
                for user, pw in pairs:
                    tested += 1
                    status(f"{scheme}://{host}:{port} {user}:{pw or '(blank)'}")
                    if kind == "basic":
                        ok = try_http_basic_cred(host, user, pw, port, scheme=scheme)
                    else:
                        result = try_form_login(scheme, host, port, body, user, pw)
                        ok = bool(result and result[0])
                    if ok:
                        clear()
                        shown = pw if pw else "(blank)"
                        tag = "" if kind == "basic" else "  (heuristic match - verify manually)"
                        print(paint(f"    [!] weblogin {scheme}://{host}:{port}  {user}:{shown}  WORKS{tag}", ALERT))
                        hits.append(("weblogin", port, user, pw))
                        found = True
                        break
                if found:
                    break
            continue
        proto_ports = ports.get(proto) or [CRED_DEFAULT_PORTS[proto]]
        if isinstance(proto_ports, int):
            proto_ports = [proto_ports]
        port_list = ",".join(str(p) for p in proto_ports)
        if proto == "ssh" and not _paramiko_available():
            clear()
            print(paint(f"    ssh ({port_list}): paramiko not installed - skipping "
                        "(pip install paramiko to enable this check)", MUTED))
            continue
        found = False
        for port in proto_ports:
            for user, pw in pairs:
                if proto == "redis" and not pw:
                    continue  # Redis AUTH needs a password; a blank pair has nothing to try
                tested += 1
                status(f"{proto} {port} {user}:{pw or '(blank)'}")
                if proto == "ssh":
                    ok = try_ssh_cred(host, user, pw, port)
                elif proto == "ftp":
                    ok = try_ftp_cred(host, user, pw, port)
                elif proto == "http":
                    ok = try_http_basic_cred(host, user, pw, port)
                else:
                    ok = try_redis_cred(host, pw, port)
                if ok:
                    clear()
                    shown = pw if pw else "(blank)"
                    label = f"{user}:{shown}" if proto != "redis" else f"password '{pw}'"
                    print(paint(f"    [!] {proto} ({port})  {label}  WORKS", ALERT))
                    hits.append((proto, port, user, pw))
                    found = True
                    break
            if found:
                break
    clear()
    print()
    if hits:
        print(paint(f"[!] {len(hits)} working default credential(s) found - change these now", ALERT))
    else:
        print(paint(f"[+] none of {tested} credential attempt(s) worked", GOOD_BRIGHT))
    return hits


def _paramiko_available():
    try:
        import paramiko  # noqa: F401
        return True
    except ImportError:
        return False


def default_cred_menu():
    host = ask("Target host or IP")
    if not host:
        return
    print(f"Protocols: {', '.join(CRED_PROTOCOLS)}  "
          f"(weblogin = find & try admin/admin+ on any http/https login page across common ports)")
    protos_in = ask("Which protocol(s)? comma-separated", "ssh,ftp,http,redis")
    protocols = [p.strip().lower() for p in protos_in.split(",") if p.strip().lower() in CRED_PROTOCOLS]
    if not protocols:
        print("No recognized protocols given.")
        return
    ports = {}
    for proto in protocols:
        default_val = "all" if proto == "weblogin" else str(CRED_DEFAULT_PORTS[proto])
        p = ask(f"  {proto} port(s): comma-separated, or 'all' for "
                f"{len(CRED_COMMON_PORTS[proto])} common ports", default_val)
        if p.strip().lower() in ("all", "*"):
            ports[proto] = list(CRED_COMMON_PORTS[proto])
        else:
            plist = [int(x.strip()) for x in p.split(",") if x.strip().isdigit()]
            ports[proto] = plist or list(CRED_COMMON_PORTS[proto])
    creds_in = ask(f"Credential pairs as user:pass,user:pass (Enter = built-in list of "
                   f"{len(DEFAULT_CRED_PAIRS)} common ones)")
    pairs = parse_cred_pairs(creds_in)
    confirm = ask(f"This will attempt live logins against {host}. Type YES to confirm you're "
                  "authorized to test it")
    if confirm.strip().upper() != "YES":
        print("Cancelled.")
        return
    default_cred_check(host, protocols, pairs, ports)


PING_LOSS_RE = re.compile(r"(\d+)% packet loss")
PING_RTT_RE = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)")


def ping_stats(ip, count=5, timeout=1):
    """Shell out to `ping` and parse its own summary line: loss% and min/avg/max/jitter (mdev)."""
    if not shutil.which("ping"):
        return None
    try:
        r = subprocess.run(["ping", "-c", str(count), "-W", str(timeout), ip],
                           capture_output=True, text=True, timeout=count * timeout + 10)
    except subprocess.TimeoutExpired:
        return {"loss": 100, "rtt": None}
    loss_m = PING_LOSS_RE.search(r.stdout)
    rtt_m = PING_RTT_RE.search(r.stdout)
    rtt = ({"min": float(rtt_m.group(1)), "avg": float(rtt_m.group(2)),
            "max": float(rtt_m.group(3)), "jitter": float(rtt_m.group(4))} if rtt_m else None)
    return {"loss": int(loss_m.group(1)) if loss_m else 100, "rtt": rtt}


PING_REFRESH_SECS = 0.3


def show_ping_health(ips, outdir, count=5, timeout=1, workers=32):
    """Pings every host in parallel. While it runs, a single status line ticks over in place
    instead of redrawing the whole table each time - the full table prints once, at the end
    (any still-pinging hosts show as cut short, not as a crash, if stopped early with Ctrl+C)."""
    live = sys.stdout.isatty()
    known = last_scan_hosts(outdir)
    results = {}

    def render():
        banner("PING HEALTH")
        print(paint(f"    {'IP':<16}{'LOSS':<8}{'MIN':<9}{'AVG':<9}{'MAX':<9}{'JITTER':<9}NAME", MUTED))
        for ip in sorted(ips, key=ip_sort_key):
            name = known.get(ip, {}).get("hostname", "") or known.get(ip, {}).get("vendor", "")
            if ip not in results:
                print(f"    {paint(f'{ip:<16}', BRAND_DIM)}{paint('(not checked - interrupted)', MUTED)}")
                continue
            stats = results[ip]
            if not stats or not stats.get("rtt"):
                loss_txt = f"{stats['loss'] if stats else 100}%".ljust(8)
                print(f"    {paint(f'{ip:<16}', BRAND_DIM)}{paint(loss_txt, ALERT)}{paint('no reply', MUTED)}")
                continue
            loss, rtt = stats["loss"], stats["rtt"]
            loss_color = GOOD if loss == 0 else (WARN if loss < 50 else ALERT)
            line = (paint(f"{ip:<16}", BRAND_DIM) + paint(f"{loss}%".ljust(8), loss_color)
                    + paint(f"{rtt['min']:.1f}".ljust(9), MUTED) + paint(f"{rtt['avg']:.1f}".ljust(9), GOOD)
                    + paint(f"{rtt['max']:.1f}".ljust(9), MUTED) + paint(f"{rtt['jitter']:.1f}".ljust(9), MUTED)
                    + name)
            print("    " + line.rstrip())

    def tick():
        if not live:
            return
        sys.stdout.write("\r\033[K" + paint(f"[*] {len(results)}/{len(ips)} host(s) checked - "
                                            "live, Ctrl+C to stop ...", BRAND_DIM))
        sys.stdout.flush()

    last_draw = time.monotonic()
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(ping_stats, ip, count, timeout): ip for ip in ips}
            tick()
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                now = time.monotonic()
                if now - last_draw >= PING_REFRESH_SECS:
                    tick()
                    last_draw = now
    except KeyboardInterrupt:
        pass
    if live:
        sys.stdout.write("\r\033[K")
    render()
    return results


def ping_health_menu(outdir):
    """Returns a --ping-health CLI arg list for run_self, or None if there's nothing to ping."""
    target = ask("Host/IP, or comma-separated list (Enter = every host from the last scan)")
    if target:
        ips = [t.strip() for t in target.split(",") if t.strip()]
    else:
        ips = list(last_scan_hosts(outdir).keys())
        if not ips:
            print("No saved scan to pull hosts from - enter a host/IP instead.")
            return None
    count = ask("Pings per host", "5")
    count = count if count.strip().isdigit() else "5"
    return ["--ping-health", "--hosts", ",".join(ips), "--count", count]


def default_interface():
    try:
        nets = detect_subnets(False, 22)
    except SystemExit:
        nets = {}
    return next((m["interface"] for m in nets.values()), "eth0")


def local_interfaces():
    """This host's own interfaces (name, state, MAC, MTU, IPv4/v6 addrs) via `ip -j addr show`.
    Purely local introspection - no packets sent."""
    if not shutil.which("ip"):
        return None
    try:
        r = subprocess.run(["ip", "-j", "addr", "show"], capture_output=True, text=True, timeout=5)
        rows = json.loads(r.stdout or "[]")
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return None
    out = []
    for row in rows:
        addrs = [f"{a['local']}/{a['prefixlen']}" for a in row.get("addr_info", [])
                 if a.get("family") in ("inet", "inet6")]
        out.append({"name": row.get("ifname", "?"), "up": "UP" in (row.get("flags") or []),
                    "mtu": row.get("mtu"), "mac": row.get("address", ""), "addrs": addrs})
    return out


def real_nic_addrs():
    """This host's own (name, addr) pairs on 'real' NICs only - REAL_NIC_PREFIXES' allow-list,
    so it's limited to physical ethernet/wifi, bonds, and Tailscale, never docker0/br-*/veth*/
    tun*/wg*/etc. Link-local addresses (169.254.0.0/16, fe80::/10 - automatic on every interface,
    not something anyone configured) are skipped as noise. Purely local - reads `ip addr`."""
    out = []
    for i in local_interfaces() or []:
        if not i["name"].lower().startswith(REAL_NIC_PREFIXES):
            continue
        for a in i["addrs"]:
            try:
                if ipaddress.ip_interface(a).ip.is_link_local:
                    continue
            except ValueError:
                pass
            out.append((i["name"], a))
    return out


def local_routes():
    """This host's own routing table via `ip -j route show`. Purely local introspection."""
    if not shutil.which("ip"):
        return None
    try:
        r = subprocess.run(["ip", "-j", "route", "show"], capture_output=True, text=True, timeout=5)
        return json.loads(r.stdout or "[]")
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return None


def show_local_interfaces(outdir=None):
    """Local interface and routing-table snapshot: what this host thinks its own network config is.
    Reads `ip addr`/`ip route`; sends nothing."""
    banner("LOCAL INTERFACE & ROUTE INFO")
    ifaces = local_interfaces()
    if ifaces is None:
        print(paint("[!] `ip` not found - can't read interface info", ALERT))
        return
    for i in ifaces:
        state = paint("UP", GOOD) if i["up"] else paint("DOWN", MUTED)
        print(f"  {paint(i['name'], BRAND_DIM):<18} {state:<9} mtu {i['mtu']:<6} mac {i['mac'] or '-'}")
        for a in i["addrs"]:
            print(f"      {paint(a, NEUTRAL)}")
        if not i["addrs"]:
            print(paint("      (no address)", MUTED))
    print()
    routes = local_routes()
    if routes is None:
        print(paint("[!] `ip` not found - can't read the routing table", ALERT))
        return
    print(paint("  ROUTING TABLE", NEUTRAL_BOLD))
    for r in routes:
        dst = r.get("dst", "?")
        bits = [f"dev {r['dev']}"] if r.get("dev") else []
        if r.get("gateway"):
            bits.append(f"via {r['gateway']}")
        if r.get("prefsrc"):
            bits.append(f"src {r['prefsrc']}")
        if r.get("metric") is not None:
            bits.append(f"metric {r['metric']}")
        tag = paint("default", ACCENT) if dst == "default" else paint(dst, BRAND_DIM)
        print(f"  {tag:<28} {' '.join(bits)}")


def decode_pcap_text(data):
    """Re-decode a chunk of raw pcap bytes into tcpdump's human-readable -e -nn -v text - the form
    VLAN-tag, ARP and mDNS parsing read. Safe to call repeatedly on a growing buffer."""
    if not data:
        return ""
    r = subprocess.run(["tcpdump", "-r", "-", "-e", "-nn", "-v"], input=data, capture_output=True)
    return r.stdout.decode(errors="replace")


def packet_capture(iface, bpf_filter, seconds, outdir):
    """Write raw packets to a .pcap file for later analysis (Wireshark etc). Nothing is parsed here."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    raw_filter, bpf_filter = bpf_filter, normalize_bpf_filter(bpf_filter)
    captures = outdir / "captures"
    captures.mkdir(parents=True, exist_ok=True)
    path = captures / f"capture-{datetime.now():%Y%m%d-%H%M%S}.pcap"
    banner(f"PACKET CAPTURE on {iface}")
    if bpf_filter:
        print(f"[*] filter: {bpf_filter}" + (f"  (from: {raw_filter})" if bpf_filter != raw_filter else ""))
    print(f"[*] Writing to {path}")
    print(f"[*] Capturing for {seconds}s (Ctrl+C to stop early) ..." if seconds else "[*] Capturing until Ctrl+C ...")
    cmd = ["tcpdump", "-i", iface, "-U", "-w", str(path)]
    if bpf_filter:
        cmd.append(bpf_filter)
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        proc.wait(timeout=seconds or None)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        proc.terminate()
        proc.wait()
    size = path.stat().st_size if path.exists() else 0
    banner("CAPTURE SAVED")
    print(f"[+] {path}  ({size:,} bytes)")
    if size < 100:
        if proc.returncode not in (0, None, -15):
            err = (proc.stderr.read() or "").strip()
            print(paint(f"[!] tcpdump exited with an error (filter rejected?): {err}", ALERT))
        else:
            print(paint("[!] Capture looks empty - check the interface, filter, and that you ran with sudo.", WARN))


def packet_capture_menu(iface_default, outdir):
    iface = ask("Interface", iface_default)
    bpf = ask(BPF_FILTER_EXAMPLES + "(Enter = capture everything)")
    secs = ask("Seconds to capture (Enter = until Ctrl+C)")
    args = ["--capture", "--iface", iface, "--seconds", secs if secs.strip().isdigit() else "0"]
    if bpf:
        args += ["--bpf", bpf]
    return args


HOP_RE = re.compile(r"^\s*(\d+)[:.]?\s+(.*)$")
HOSTIP_RE = re.compile(r"([^\s()]+)\s+\((\d{1,3}(?:\.\d{1,3}){3})\)")
IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
MS_RE = re.compile(r"([\d.]+)\s*ms")


def parse_hop_line(line):
    """One traceroute/tracepath output line -> {hop, ip, host, rtts}, or None if it isn't a hop line."""
    m = HOP_RE.match(line)
    if not m:
        return None
    hop_no, rest = int(m.group(1)), m.group(2)
    entry = {"hop": hop_no, "ip": None, "host": None, "rtts": []}
    if rest.strip().startswith("*"):
        return entry
    hi = HOSTIP_RE.search(rest)  # resolved form: "router.local (10.0.0.1)"
    if hi:
        entry["host"], entry["ip"] = hi.group(1), hi.group(2)
    else:
        ip_m = IP_RE.search(rest)
        if ip_m:
            entry["ip"] = ip_m.group(1)
    entry["rtts"] = [float(x) for x in MS_RE.findall(rest)]
    return entry


def format_hop(h, prev_private, prev_avg):
    """Render one parsed hop as a colored line. Returns (line, new_prev_private, new_prev_avg)
    so the caller can thread state from one hop to the next as they arrive live."""
    num = paint(f"{h['hop']:>2}", BRAND_FAINT)
    if not h["ip"]:
        return f"    {num}  {paint('* * *  (no reply)', MUTED)}", prev_private, prev_avg

    is_priv = ip_is_private(h["ip"])
    lan_note = paint("  [leaves LAN]", WARN) if (prev_private, is_priv) == (True, False) else ""
    if is_priv is not None:
        prev_private = is_priv

    host_txt = f"{h['host']} ({h['ip']})" if h["host"] else h["ip"]
    ip_txt = paint(host_txt, BRAND_DIM)

    rtt_txt = ""
    if h["rtts"]:
        avg = sum(h["rtts"]) / len(h["rtts"])
        color = GOOD
        if prev_avg is not None:
            jump = avg - prev_avg
            color = ALERT if jump > 50 else WARN if jump > 20 else GOOD
        prev_avg = avg
        rtt_txt = paint("  ".join(f"{t:.1f} ms" for t in h["rtts"]), color)

    return f"    {num}  {ip_txt}  {rtt_txt}{lan_note}".rstrip(), prev_private, prev_avg


def traceroute_live(target, max_hops=30, timeout=2, mode="udp", port=80, resolve_dns=False):
    """Run traceroute/tracepath and print each hop the moment it's probed, instead of waiting for
    the whole route to finish. Ctrl+C stops early and still shows a summary of what was found.

    mode: 'udp' (default probe, usually gets furthest through firewalls that only block ICMP),
    'icmp' (classic ping-style probes), or 'tcp' (probe a specific port - useful to see the path
    a real TCP connection, e.g. HTTPS, actually takes when ICMP/UDP are filtered)."""
    banner(f"TRACEROUTE to {target}")
    tool = "traceroute" if shutil.which("traceroute") else ("tracepath" if shutil.which("tracepath") else None)
    if not tool:
        print(paint("[!] traceroute/tracepath not found (sudo apt install traceroute)", WARN))
        return
    if tool == "traceroute":
        cmd = ["traceroute", "-w", str(timeout), "-m", str(max_hops)]
        if not resolve_dns:
            cmd.append("-n")
        if mode == "icmp":
            cmd.append("-I")
        elif mode == "tcp":
            cmd += ["-T", "-p", str(port)]
        cmd.append(target)
    else:
        cmd = ["tracepath"] + ([] if resolve_dns else ["-n"]) + [target]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    except FileNotFoundError:
        print(paint(f"[!] {tool} not found", WARN))
        return

    prev_private, prev_avg, hop_count = None, None, 0
    start = datetime.now()
    try:
        for line in proc.stdout:
            h = parse_hop_line(line)
            if not h:
                continue
            hop_count += 1
            rendered, prev_private, prev_avg = format_hop(h, prev_private, prev_avg)
            print(rendered)
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    elapsed = (datetime.now() - start).total_seconds()
    if hop_count == 0:
        err = proc.stderr.read().strip().splitlines()
        print(paint(f"[!] {err[0][:120] if err else 'no hops captured'}", WARN))
    else:
        print(paint(f"[+] {hop_count} hop(s) in {elapsed:.1f}s", MUTED))


# Ports worth calling out in the live feed: (label, color). Plaintext/legacy protocols and
# ports that usually have no business being reachable on a LAN skew toward WARN/ALERT;
# their encrypted counterparts skew GOOD.
NOTABLE_PORTS = {
    20: ("FTP-DATA", WARN), 21: ("FTP", WARN), 22: ("SSH", GOOD), 23: ("Telnet", ALERT),
    25: ("SMTP", WARN), 53: ("DNS", BRAND_DIM), 67: ("DHCP", BRAND_DIM), 68: ("DHCP", BRAND_DIM),
    69: ("TFTP", WARN), 80: ("HTTP", WARN),
    110: ("POP3", WARN), 123: ("NTP", BRAND_DIM), 135: ("MSRPC", ALERT), 139: ("NetBIOS", ALERT),
    143: ("IMAP", WARN), 161: ("SNMP", WARN), 389: ("LDAP", WARN), 443: ("HTTPS", GOOD),
    445: ("SMB", ALERT), 514: ("Syslog", WARN), 636: ("LDAPS", GOOD), 993: ("IMAPS", GOOD),
    995: ("POP3S", GOOD), 1433: ("MSSQL", ALERT), 1521: ("Oracle", ALERT), 2049: ("NFS", ALERT),
    3306: ("MySQL", ALERT), 3389: ("RDP", ALERT), 5432: ("PostgreSQL", ALERT), 5900: ("VNC", ALERT),
    6379: ("Redis", ALERT), 8080: ("HTTP-alt", WARN), 8443: ("HTTPS-alt", GOOD),
    9200: ("Elasticsearch", ALERT), 27017: ("MongoDB", ALERT),
}

PKT_LINE_RE = re.compile(r"^(\d\d:\d\d:\d\d\.\d+) \S+ > \S+, ethertype (\S+) \(0x[0-9a-fA-F]+\), length \d+: (.*)$")
IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\.(\d+)$")
# tcpdump -nn uses the same trailing-dot-port notation for IPv6 ('fe80::1.5353'), which this
# regex requires at least one ':' to distinguish from an IPv4-style host.
IPV6_PORT_RE = re.compile(r"^([0-9a-fA-F:]*:[0-9a-fA-F:]*)\.(\d+)$")


def split_host_port(token):
    """'10.0.0.5.443' -> ('10.0.0.5', 443); 'fe80::1.546' -> ('fe80::1', 546); anything else
    (bare IP, hostname) -> (token, None)."""
    m = IPV4_PORT_RE.match(token)
    if m:
        return m.group(1), int(m.group(2))
    m = IPV6_PORT_RE.match(token)
    if m:
        return m.group(1), int(m.group(2))
    return token, None


def notable_port(*ports):
    for p in ports:
        if p in NOTABLE_PORTS:
            return NOTABLE_PORTS[p]
    return None, None


OPENSSH_RE = re.compile(r"openssh[_-](\d+)\.(\d+)", re.I)

# OpenSSH minor-version cutoffs, by release year, for a rough "this predates known
# hardening/CVE fixes" signal. Not exhaustive - just enough to flag "quite old".
OPENSSH_OLD = (6, 6)   # < 6.6 (2014) - predates several widely-known CVE fixes
OPENSSH_STALE = (8, 5)  # < 8.5 (2021) - no RCEs expected, but well behind current hardening

# (regex matched against lowercased "service version"/banner text, severity, description).
# Deliberately narrow and well-documented signatures only (known backdoors, long-EOL
# major lines) rather than a broad guesswork list, since a banner can be wrong or spoofed.
VULN_SIGNATURES = [
    (re.compile(r"vsftpd 2\.3\.4"), ALERT, "vsftpd 2.3.4 has a known backdoor (CVE-2011-2523)"),
    (re.compile(r"proftpd 1\.3\.3c"), ALERT, "ProFTPd 1.3.3c has a known backdoor"),
    (re.compile(r"wu-ftpd"), ALERT, "wu-ftpd is ancient and has multiple known remote-root exploits"),
    (re.compile(r"microsoft-iis/6\.0"), ALERT, "IIS 6.0 is EOL (no updates since 2020) with known RCEs"),
    (re.compile(r"samba 3\.[0-4]\b"), ALERT, "Samba < 3.5 is EOL with multiple known RCEs"),
    (re.compile(r"apache(?:/| )1\."), WARN, "Apache 1.x is EOL"),
    (re.compile(r"apache(?:/| )2\.[0-2]\."), WARN, "Apache 2.0/2.2 is EOL"),
    (re.compile(r"openssl 0\.9"), ALERT, "OpenSSL 0.9.x is ancient with numerous known vulnerabilities"),
    (re.compile(r"openssl 1\.0\.1[a-f]?\b"), ALERT, "OpenSSL 1.0.1 (pre-g) is vulnerable to Heartbleed (CVE-2014-0160)"),
    (re.compile(r"mysql 5\.[01]\."), WARN, "MySQL 5.0/5.1 is long EOL"),
]

LARGE_SURFACE_THRESHOLD = 15  # open TCP ports on one host - just a "worth a look" nudge


# ---------------------------------------------------------------------------------------------
# Network - Connection Monitor / DNS Lookup / Bandwidth Test (Protocol Statistics lives further
# down, next to Top Traffic - both are tcpdump-driven), and Security - Local Port Audit / Local
# Firewall Audit / SSH Audit / GeoIP Block Test / System Hardening. All purely host-local reads
# unless noted otherwise.
# ---------------------------------------------------------------------------------------------

def virtual_subnets():
    """IPv4/v6 networks assigned to this host's own virtual interfaces (docker0, br-*, veth*,
    ...- the same VIRTUAL tuple used for Interfaces/ARP elsewhere). Docker/VM bridge traffic
    lives entirely inside these - it never reaches the physical LAN - so callers that want
    'real' LAN/WAN hosts can filter it out instead of it being (wrongly) counted as LAN just
    because the address happens to be RFC1918."""
    nets = []
    for i in local_interfaces() or []:
        if not any(v in i["name"].lower() for v in VIRTUAL):
            continue
        for a in i["addrs"]:
            try:
                nets.append(ipaddress.ip_interface(a).network)
            except ValueError:
                pass
    return nets


def is_virtual_ip(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def connection_monitor_watch(seconds=None, interval=2, outdir=SCANS_DIR):
    """Live view of this host's active connections, grouped by remote host: counts by state,
    then each remote peer tagged LAN/WAN (same classify_lan_wan used elsewhere), labeled where
    possible (saved label > last scan's hostname > reverse DNS > OUI vendor), with the remote
    ports actually in play and a WAN peer's ASN/org - the same enrichment Active Connections
    (item 16) uses. Purely local - polls `ss`; a WAN peer's label/ASN costs a best-effort
    read-only DNS lookup, nothing else is sent. Ctrl+C any time (or after `seconds`) to stop.

    Docker/VM bridge peers (e.g. a container's 172.x address) are excluded from the table - `ss`
    sees them as ordinary sockets and they're technically RFC1918, but they never touch the real
    LAN, so counting them alongside it would make this look like a noisier version of Top Traffic
    (item 14) rather than a view of your actual network connections; a one-line count below the
    table says how many were hidden, so nothing silently disappears."""
    if not shutil.which("ss"):
        sys.exit("`ss` not found.")
    live = sys.stdout.isatty()
    names, known = load_names(), last_scan_hosts(outdir)
    virt_nets = virtual_subnets()
    start = time.monotonic()
    try:
        while True:
            rows = _ss_rows(["-tun"]) or []
            by_state = Counter(r["state"] for r in rows)
            arp = arp_table() or {}
            by_remote = {}
            hidden = 0
            for r in rows:
                ip = r["paddr"]
                if ip in ("", "*", "0.0.0.0", "::"):
                    continue
                if is_virtual_ip(ip, virt_nets):
                    hidden += 1
                    continue
                entry = by_remote.setdefault(ip, {"count": 0, "ports": set()})
                entry["count"] += 1
                if r["pport"] and r["pport"] != "*":
                    entry["ports"].add(r["pport"])
            if live:
                print("\033[2J\033[H", end="")
            banner("CONNECTION MONITOR")
            print(f"[*] {len(rows)} total socket(s) - {datetime.now():%H:%M:%S}"
                  + (f" - stopping after {seconds}s" if seconds else " - Ctrl+C to stop"))
            print()
            print(paint("  BY STATE", NEUTRAL_BOLD))
            for state, count in by_state.most_common():
                print(f"    {state:<14}{count}")
            print()
            print(paint(f"  REMOTE HOSTS ({len(by_remote)})", NEUTRAL_BOLD))
            if not by_remote:
                print(paint("    (none)", MUTED))
            else:
                print(paint(f"    {'IP':<22}{'TAG':<7}{'PORTS':<20}{'CONNS':<7}LABEL", MUTED))
            ranked = sorted(by_remote.items(), key=lambda kv: -kv[1]["count"])
            for ip, entry in ranked[:15]:
                tag = classify_lan_wan(ip)
                tag_disp = paint(f"{tag:<7}", LAN_WAN_COLOR.get(tag, NEUTRAL))
                label = label_for_ip(ip, names, known, arp) if tag != "LOCAL" else ""
                port_list = sorted(entry["ports"], key=lambda p: int(p) if p.isdigit() else 0)
                ports = ",".join(port_list[:6]) + ("\u2026" if len(port_list) > 6 else "")
                print(f"    {paint(f'{ip:<22}', BRAND_DIM)}{tag_disp}{ports:<20}{entry['count']:<7}{fit(label, 24)}")
                if tag == "WAN":
                    info = asn_lookup(ip)
                    if info and info.get("org"):
                        line = f"           AS{info['asn']} {info['org']} ({info['country']})"
                        print(paint(line, ACCENT_DIM) + (paint(f"  [{info['hint']}]", WARN) if info.get("hint") else ""))
            if len(by_remote) > 15:
                print(paint(f"    ... and {len(by_remote) - 15} more", MUTED))
            if hidden:
                print(paint(f"    ({hidden} docker/virtual-bridge connection(s) hidden)", MUTED))
            if seconds and time.monotonic() - start >= seconds:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    print()
    print(paint("[+] stopped.", GOOD))


DNS_RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME")


def dns_lookup(domain, timeout=5):
    """A/AAAA/MX/TXT/NS/CNAME records for a domain, via `dig +short`. Falls back to Python's own
    resolver for A/AAAA only if `dig` isn't installed (everything else comes back as None,
    meaning "unavailable", not "empty")."""
    results = {}
    if shutil.which("dig"):
        for rtype in DNS_RECORD_TYPES:
            try:
                r = subprocess.run(["dig", "+short", rtype, domain], capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                results[rtype] = []
                continue
            results[rtype] = [line.strip() for line in r.stdout.splitlines() if line.strip()]
        return results
    for rtype, family in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
        try:
            infos = socket.getaddrinfo(domain, None, family)
            results[rtype] = sorted({i[4][0] for i in infos})
        except socket.gaierror:
            results[rtype] = []
    for rtype in ("MX", "TXT", "NS", "CNAME"):
        results[rtype] = None
    return results


def show_dns_lookup(domain):
    banner(f"DNS LOOKUP: {domain}")
    results = dns_lookup(domain)
    if not shutil.which("dig"):
        print(paint("[!] `dig` not found - showing A/AAAA only (install dnsutils/bind9-dnsutils "
                     "for MX/TXT/NS/CNAME)", WARN))
    for rtype in DNS_RECORD_TYPES:
        values = results.get(rtype)
        print(paint(f"  {rtype}", NEUTRAL_BOLD))
        if values is None:
            print(paint("    (unavailable without `dig`)", MUTED))
        elif not values:
            print(paint("    (none)", MUTED))
        else:
            for v in values:
                print(f"    {v}")


def bandwidth_test_wan(size_mb=25, timeout=60):
    """Download/upload throughput against Cloudflare's public speed-test endpoint
    (speed.cloudflare.com) - no account or server needed on either end. A single TCP stream, so
    figures are a sanity check, not a lab-grade measurement."""
    if not shutil.which("curl"):
        return None, None
    size_bytes = size_mb * 1024 * 1024
    down_mbps = None
    try:
        r = subprocess.run(["curl", "-s", "-o", os.devnull, "-w", "%{time_total} %{size_download}",
                            f"https://speed.cloudflare.com/__down?bytes={size_bytes}"],
                           capture_output=True, text=True, timeout=timeout)
        t, size = r.stdout.split()
        if float(t) > 0:
            down_mbps = (int(size) * 8 / 1_000_000) / float(t)
    except (subprocess.TimeoutExpired, ValueError, OSError):
        pass
    up_mbps = None
    if shutil.which("dd"):
        try:
            cmd = (f"dd if=/dev/urandom bs=1M count={size_mb} 2>/dev/null | "
                   f"curl -s -o {os.devnull} -w '%{{time_total}}' --data-binary @- "
                   f"https://speed.cloudflare.com/__up")
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
            t = float(r.stdout.strip())
            if t > 0:
                up_mbps = (size_bytes * 8 / 1_000_000) / t
        except (subprocess.TimeoutExpired, ValueError, OSError):
            pass
    return down_mbps, up_mbps


def _iperf3_run(server_ip, reverse, timeout=15):
    args = ["iperf3", "-c", server_ip, "-J", "-t", "5"]
    if reverse:
        args.append("-R")
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        data = json.loads(r.stdout)
        return data["end"]["sum_received"]["bits_per_second"] / 1_000_000
    except (subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, OSError):
        return None


def bandwidth_test_lan(server_ip):
    """Upload + download throughput to another device on the LAN, via iperf3. That device must
    already be running `iperf3 -s` (listening) before this is run."""
    print(f"[*] Testing upload to {server_ip} (this host -> iperf3 server) ...")
    up = _iperf3_run(server_ip, reverse=False)
    print(f"[*] Testing download from {server_ip} (iperf3 server -> this host) ...")
    down = _iperf3_run(server_ip, reverse=True)
    return up, down


def bandwidth_test_menu():
    banner("BANDWIDTH TEST")
    mode = ask("Test type: lan/wan", "wan").lower()
    if mode == "lan":
        if not shutil.which("iperf3"):
            print("`iperf3` not found. Install it on both ends: apt install iperf3.")
            return
        server = ask("iperf3 server IP (that device must already be running `iperf3 -s`)")
        if not server:
            print("Need a server IP.")
            return
        up, down = bandwidth_test_lan(server)
    elif mode == "wan":
        size = ask("Test size in MB", "25")
        size_mb = int(size) if size.strip().isdigit() else 25
        down, up = bandwidth_test_wan(size_mb)
    else:
        print("Pick lan or wan.")
        return
    print()
    print(f"    Download: {f'{down:.1f} Mbps' if down else 'failed/unreachable'}")
    print(f"    Upload:   {f'{up:.1f} Mbps' if up else 'failed/unreachable'}")


NOTABLE_RISKY_PORTS = {21, 23, 69, 111, 135, 512, 513, 514, 1433, 2049, 3306, 3389, 5432, 5900, 6379, 9200, 27017}


def local_port_audit():
    """Flags this host's own listening services that may not need to be exposed: anything bound
    to 0.0.0.0/:: (reachable from the network, not just localhost) is called out, and well-known
    risky services (the same NOTABLE_PORTS table used for remote scans) are flagged regardless
    of bind address. Purely local - reads `ss`, sends nothing."""
    banner("LOCAL PORT AUDIT")
    if not shutil.which("ss"):
        print(paint("[!] `ss` not found", ALERT))
        return
    listening = local_listening_ports() or []
    if not listening:
        print("└── nothing listening (or no permission to see it)")
        return
    findings = []
    for row in listening:
        try:
            port = int(row["lport"])
        except ValueError:
            continue
        exposed = row["laddr"] in ("0.0.0.0", "*", "::")
        label, color = notable_port(port)
        if label and color == ALERT:
            where = "exposed to the network" if exposed else "localhost only"
            findings.append((ALERT, port, row["proto"], row["laddr"], f"{label} - risky service ({where})"))
        elif exposed:
            extra = f" ({label})" if label else ""
            findings.append((WARN, port, row["proto"], row["laddr"],
                             f"listening on all interfaces - reachable from the network{extra}"))
    if not findings:
        print(paint("[+] Nothing flagged - no risky services, nothing unexpectedly network-exposed.", GOOD_BRIGHT))
        return
    order = {ALERT: 0, WARN: 1}
    findings.sort(key=lambda f: (order[f[0]], f[1]))
    for color, port, proto, laddr, text in findings:
        addr = f"{laddr}:{port}/{proto}"
        print(f"    {paint(f'{addr:<28}', BRAND_DIM)}{paint(text, color)}")
    alerts = sum(1 for f in findings if f[0] == ALERT)
    print()
    print(paint(f"[!] {alerts} high, {len(findings) - alerts} caution, across {len(listening)} listening socket(s)",
               WARN if alerts else GOOD))


def local_firewall_audit():
    """Reviews this host's local firewall: ufw's own status (if installed - it's the friendlier
    front-end most Debian/Ubuntu/Kali setups actually manage), then the raw backend underneath
    (nftables and/or iptables), default policies per chain, and rule counts. Needs root to see
    real rules; without it, most backends return nothing and that's reported as such rather than
    guessed as "no firewall"."""
    banner("LOCAL FIREWALL AUDIT")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(paint("[*] not running as root - firewall rules usually aren't readable without "
                     "sudo; results below may be incomplete or empty", WARN))
    found_any = False
    if shutil.which("ufw"):
        try:
            r = subprocess.run(["ufw", "status", "verbose"], capture_output=True, text=True, timeout=5)
        except subprocess.TimeoutExpired:
            r = None
        out = (r.stdout or "") + (r.stderr or "") if r else ""
        if "need to be root" in out.lower():
            print(paint("  UFW", NEUTRAL_BOLD))
            print(paint("    installed, but checking its status needs sudo", WARN))
        elif out.strip():
            print(paint("  UFW", NEUTRAL_BOLD))
            status_line = next((l for l in out.splitlines() if l.startswith("Status:")), "Status: unknown")
            active = "inactive" not in status_line.lower()
            found_any = found_any or active
            print(f"    {status_line.strip()}" if active
                  else paint(f"    {status_line.strip()} - not filtering anything right now", ALERT))
            default_line = next((l for l in out.splitlines() if l.startswith("Default:")), "")
            if default_line:
                color = WARN if "allow" in default_line.lower().split("(incoming)")[0] else GOOD
                print(paint(f"    {default_line.strip()}", color))
            rules = [l for l in out.splitlines() if l.strip() and "--" not in l
                     and not l.startswith(("Status", "Logging", "Default", "New profiles", "To"))]
            if active:
                print(f"    {len(rules)} rule(s)")
                for rule in rules:
                    cols = re.split(r"\s{2,}", rule.strip())
                    to, action, frm = (cols + ["", "", ""])[:3]
                    act = action.upper()
                    color = (ALERT if act.startswith(("DENY", "REJECT")) else
                             WARN if "LIMIT" in act else GOOD)
                    print(f"      {fit(to, 26)}{paint(f'{action:<12}', color)}{frm}")
        print()
    if shutil.which("nft"):
        try:
            r = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True, timeout=5)
        except subprocess.TimeoutExpired:
            r = None
        if r and r.stdout.strip():
            found_any = True
            print(paint("  NFTABLES", NEUTRAL_BOLD))
            for name, hook, policy in re.findall(r"chain (\S+) \{[^}]*?hook (\S+)[^}]*?policy (\S+);",
                                                   r.stdout, re.S):
                color = WARN if policy == "accept" and hook == "input" else GOOD
                print(f"    chain {name:<14}hook {hook:<10}policy {paint(policy, color)}")
            rule_lines = [l for l in r.stdout.splitlines()
                          if l.strip() and not l.strip().startswith(("table", "chain", "}", "type"))]
            print(f"    {len(rule_lines)} rule line(s)")
    if shutil.which("iptables"):
        try:
            r = subprocess.run(["iptables", "-S"], capture_output=True, text=True, timeout=5)
        except subprocess.TimeoutExpired:
            r = None
        lines = [l for l in r.stdout.splitlines() if l.strip()] if r else []
        if lines:
            found_any = True
            print(paint("  IPTABLES (filter table)", NEUTRAL_BOLD))
            for p in (l for l in lines if l.startswith("-P")):
                parts = p.split()
                if len(parts) >= 3:
                    chain, policy = parts[1], parts[2]
                    color = WARN if chain == "INPUT" and policy == "ACCEPT" else GOOD
                    print(f"    chain {chain:<12}policy {paint(policy, color)}")
            print(f"    {sum(1 for l in lines if l.startswith('-A'))} rule(s)")
    if not found_any:
        print(paint("[!] no active firewall rules found (or no permission to see them) - this "
                     "host may be relying entirely on your gateway/router for filtering", WARN))


SSHD_CONFIG_PATH = Path("/etc/ssh/sshd_config")


def local_ssh_audit():
    """Reviews this host's own SSH server: config-level risk flags (root login, password auth,
    empty passwords, X11 forwarding) from sshd_config, plus weak key-exchange/cipher/MAC
    algorithms actually being offered - via the same nmap ssh2-enum-algos check used for remote
    hosts, pointed at 127.0.0.1."""
    banner("SSH AUDIT (local)")
    config = {}
    try:
        for line in SSHD_CONFIG_PATH.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                config.setdefault(parts[0].lower(), parts[1].strip())
    except OSError:
        print(paint(f"[*] can't read {SSHD_CONFIG_PATH} (needs sudo?) - showing only what the "
                     "server offers on the wire", MUTED))
    print(paint("  CONFIG", NEUTRAL_BOLD))
    findings = []
    root_login = config.get("permitrootlogin", "").lower()
    if root_login in ("yes", ""):
        note = "" if root_login else " (not set - upstream default is yes)"
        findings.append((ALERT, f"PermitRootLogin allows root to log in directly{note}"))
    pw_auth = config.get("passwordauthentication", "").lower()
    if pw_auth in ("yes", ""):
        note = "" if pw_auth else " (not set - upstream default is yes)"
        findings.append((WARN, f"PasswordAuthentication is enabled{note} - consider key-only auth"))
    if config.get("permitemptypasswords", "").lower() == "yes":
        findings.append((ALERT, "PermitEmptyPasswords yes - accounts with no password could log in"))
    if config.get("x11forwarding", "").lower() == "yes":
        findings.append((WARN, "X11Forwarding yes - unnecessary unless you actually use it"))
    if findings:
        for color, text in findings:
            print(f"    {paint(text, color)}")
    elif config:
        print(paint("    nothing risky found in sshd_config", GOOD))
    print()
    print(paint("  ALGORITHMS OFFERED (127.0.0.1:22)", NEUTRAL_BOLD))
    banner_text = grab_ssh_banner("127.0.0.1", 22)
    if not banner_text:
        print(paint("    couldn't connect to 127.0.0.1:22 - is sshd running?", WARN))
        return
    print(f"    banner: {banner_text}")
    m = OPENSSH_RE.search(banner_text.lower())
    if m:
        ver = (int(m.group(1)), int(m.group(2)))
        if ver < OPENSSH_OLD:
            print(paint(f"    OpenSSH {m.group(1)}.{m.group(2)} is quite old - predates several "
                        "known CVE fixes, worth upgrading", ALERT))
        elif ver < OPENSSH_STALE:
            print(paint(f"    OpenSSH {m.group(1)}.{m.group(2)} is behind current hardening defaults", WARN))
    weak = ssh_weak_algos("127.0.0.1", 22)
    if weak:
        print(paint(f"    weak algorithm(s) offered: {', '.join(weak)}", ALERT))
    else:
        print(paint("    no known-weak key exchange/cipher/MAC algorithms offered", GOOD))


# (region/operator label, IP, display name). Mostly global anycast resolvers - see the caveat
# printed below: a reply proves reachability to that operator's nearest point of presence, not
# necessarily a route all the way to the country named.
GEOIP_TEST_TARGETS = [
    ("US - Google", "8.8.8.8", "Google Public DNS"),
    ("US - Comodo", "8.26.56.26", "Comodo Secure DNS"),
    ("Global - Cloudflare", "1.1.1.1", "Cloudflare DNS"),
    ("Switzerland - Quad9", "9.9.9.9", "Quad9"),
    ("Germany - DNS.WATCH", "84.200.69.80", "DNS.WATCH"),
    ("Cyprus/Global - AdGuard", "94.140.14.14", "AdGuard DNS"),
    ("Russia - Yandex", "77.88.8.8", "Yandex DNS"),
    ("China - 114DNS", "114.114.114.114", "114DNS"),
    ("China - AliDNS", "223.5.5.5", "Alibaba AliDNS"),
    ("Taiwan - HiNet", "168.95.1.1", "Chunghwa Telecom HiNet DNS"),
    ("South Korea - KT", "168.126.63.1", "KT olleh DNS"),
]


def geoip_block_test(count=3, timeout=1, workers=12):
    """Pings a handful of well-known public DNS resolvers operated out of different regions, for
    a rough read on whether outbound traffic to certain parts of the world is blocked (by your
    own firewall, your ISP, or upstream) and what the latency looks like where it isn't."""
    banner("GEO IP BLOCK TEST")
    print(paint("[*] most of these are globally anycast - this tests reachability/latency to "
                "each operator's nearest point of presence, not a guaranteed route all the way "
                "to the country named.", MUTED))
    print()
    print(paint(f"    {'REGION/OPERATOR':<22}{'IP':<18}{'STATUS':<12}{'LATENCY (ms)':<14}NAME", MUTED))
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(ping_stats, ip, count, timeout): (region, ip, name)
                   for region, ip, name in GEOIP_TEST_TARGETS}
        for fut in as_completed(futures):
            results[futures[fut]] = fut.result()
    for region, ip, name in GEOIP_TEST_TARGETS:
        stats = results.get((region, ip, name))
        if stats and stats["rtt"]:
            status, color, latency = "ALLOWED", GOOD, f"{stats['rtt']['avg']:.1f}"
        elif stats and stats["loss"] < 100:
            status, color = "PARTIAL", WARN
            latency = f"{stats['rtt']['avg']:.1f}" if stats["rtt"] else "-"
        else:
            status, color, latency = "BLOCKED", ALERT, "-"
        print(f"    {region:<22}{ip:<18}{paint(f'{status:<12}', color)}{latency:<14}{name}")


SYSCTL_HARDENING_CHECKS = [
    ("net.ipv4.conf.all.rp_filter", "1", WARN, "reverse-path filtering disabled - easier IP spoofing"),
    ("net.ipv4.tcp_syncookies", "1", WARN, "SYN cookies disabled - more exposed to SYN-flood exhaustion"),
    ("net.ipv4.conf.all.accept_source_route", "0", ALERT, "accepts source-routed packets - allows route spoofing"),
    ("net.ipv4.conf.all.send_redirects", "0", WARN, "sends ICMP redirects - can leak routing info / enable MITM"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", WARN, "responds to broadcast pings (smurf-amplification risk)"),
    ("kernel.randomize_va_space", "2", WARN, "full ASLR disabled - weaker memory-exploit mitigation"),
]


def read_os_release():
    info = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                info[k] = v.strip().strip('"')
    except OSError:
        pass
    return info


def system_hardening_check():
    """A quick sweep of this host's own security posture: distro/kernel, kernel-level sysctl
    hardening flags, mandatory-access-control status (AppArmor/SELinux), then reuses the Local
    Firewall Audit and SSH Audit checks for a single consolidated view. Not exhaustive - a fast,
    practical sweep, not a compliance scan."""
    banner("SYSTEM HARDENING CHECK")
    os_info = read_os_release()
    uname = ""
    if shutil.which("uname"):
        uname = subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip()
    print(f"    Distro: {os_info.get('PRETTY_NAME', 'unknown')}   Kernel: {uname or 'unknown'}")
    print()
    print(paint("  SYSCTL", NEUTRAL_BOLD))
    if not shutil.which("sysctl"):
        print(paint("    `sysctl` not found", ALERT))
    for key, good_value, color, desc in SYSCTL_HARDENING_CHECKS:
        value = None
        if shutil.which("sysctl"):
            try:
                r = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, timeout=3)
                value = r.stdout.strip() or None
            except subprocess.TimeoutExpired:
                pass
        if value is None:
            print(paint(f"    {key}: unreadable", MUTED))
        elif value != good_value:
            print(paint(f"    {key} = {value}: {desc}", color))
        else:
            print(paint(f"    {key} = {value}: OK", GOOD))
    print()
    print(paint("  MANDATORY ACCESS CONTROL", NEUTRAL_BOLD))
    if shutil.which("aa-status"):
        r = subprocess.run(["aa-status", "--enabled"], capture_output=True)
        print(paint("    AppArmor: enabled", GOOD) if r.returncode == 0
              else paint("    AppArmor: installed but not enforcing", WARN))
    elif shutil.which("getenforce"):
        r = subprocess.run(["getenforce"], capture_output=True, text=True)
        state = r.stdout.strip()
        print(paint(f"    SELinux: {state}", GOOD if state == "Enforcing" else WARN))
    else:
        print(paint("    neither AppArmor nor SELinux detected", WARN))
    print()
    local_firewall_audit()
    print()
    local_ssh_audit()


def exposure_audit(outdir):
    """One consolidated security view across every saved scan: risky exposed services, weak
    TLS/SSH, old/EOL or backdoored software versions, certs near expiry, exposed management
    interfaces, and oversized attack surface - the things worth fixing first, pulled from your
    saved scan data. Doesn't scan anything itself, so a service's banner is only as trustworthy
    as the service - treat version-based findings as a lead, not proof. Saves its own
    transcript to lanmap-reports/exposure-audit-report-<timestamp>.txt."""
    hosts = last_scan_hosts(outdir)
    if not hosts:
        banner("EXPOSURE AUDIT")
        print("└── no saved scans yet - run a Scan first")
        return
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / f"exposure-audit-report-{datetime.now():%Y%m%d-%H%M%S}.txt"
    restore = install_report_tee(report_path)
    try:
        _exposure_audit_body(hosts)
    finally:
        restore()
    print(paint(f"[+] saved to {report_path}", GOOD))


def _exposure_audit_body(hosts):
    banner("EXPOSURE AUDIT")
    names = load_names()
    findings = []  # (color, ip, label, text)
    for ip, h in hosts.items():
        label = names.get((h.get("mac") or "").lower(), "") or h.get("hostname", "")
        open_tcp = 0
        banners = list(h.get("ssh", []))
        for p in h.get("ports", []):
            if p.get("proto") != "tcp":
                continue
            open_tcp += 1
            svc_version = " ".join(filter(None, (p.get("service"), p.get("version"))))
            if svc_version:
                banners.append(svc_version)
            svc_label, color = notable_port(p.get("port"))
            if svc_label and color == ALERT:
                extra = f" ({p['service']})" if p.get("service") else ""
                findings.append((ALERT, ip, label, f"{svc_label} exposed on {p['port']}/tcp{extra}"))
        for text in banners:
            low = text.lower()
            for pattern, color, desc in VULN_SIGNATURES:
                if pattern.search(low):
                    findings.append((color, ip, label, f"{desc} ({text.strip()})"))
            m = OPENSSH_RE.search(text)
            if m:
                ver = (int(m.group(1)), int(m.group(2)))
                if ver < OPENSSH_OLD:
                    findings.append((ALERT, ip, label,
                                      f"OpenSSH {m.group(1)}.{m.group(2)} is quite old - predates several "
                                      "known CVE fixes, worth upgrading"))
                elif ver < OPENSSH_STALE:
                    findings.append((WARN, ip, label,
                                      f"OpenSSH {m.group(1)}.{m.group(2)} is behind current hardening "
                                      "defaults - consider upgrading"))
        for weak in h.get("ssh_weak", []):
            findings.append((ALERT, ip, label, f"SSH offers weak algorithm: {weak}"))
        for weak in sorted(set(h.get("tls_weak", []))):
            findings.append((WARN, ip, label, f"TLS also accepts {weak}"))
        for cert in h.get("tls", []):
            days = cert.get("days_left")
            if days is not None and days < 0:
                findings.append((ALERT, ip, label, f"TLS cert EXPIRED ({cert.get('expires', '')})"))
            elif days is not None and days < 30:
                findings.append((WARN, ip, label, f"TLS cert expires in {days}d ({cert.get('expires', '')})"))
            if cert.get("self_signed"):
                findings.append((WARN, ip, label, "TLS cert is self-signed"))
        if h.get("redfish"):
            findings.append((WARN, ip, label, f"Redfish/BMC management interface on port {h['redfish']}"))
        if open_tcp >= LARGE_SURFACE_THRESHOLD:
            findings.append((WARN, ip, label, f"large attack surface: {open_tcp} open TCP ports"))
    if not findings:
        print(paint("[+] Nothing risky found in your saved scans.", GOOD_BRIGHT))
        return
    order = {ALERT: 0, WARN: 1}
    findings.sort(key=lambda f: (order.get(f[0], 2), f[1]))
    for color, ip, label, text in findings:
        tag = f"  ({label})" if label else ""
        print(f"    {paint(ip, BRAND_DIM)}{tag}  {paint(text, color)}")
    alerts = sum(1 for f in findings if f[0] == ALERT)
    print()
    print(paint(f"[!] {alerts} high, {len(findings) - alerts} caution, across {len(hosts)} saved host(s)",
               WARN if alerts else GOOD))


FULL_REPORT_TIMED_SECONDS = 60  # how long each of the three time-bounded steps below runs


def snmp_hosts_from_scan(net, outdir):
    """Pull hosts already confirmed open on 161/162 UDP out of the saved scan data, instead of
    launching a second, separate SNMP sweep. Only useful when the scan that produced that data
    actually probed those two UDP ports alongside its normal TCP scan (see full_report_menu's
    Scan - Verbose step, which does exactly that so its SNMP - Discover step can reuse it)."""
    hosts = last_scan_hosts(outdir)
    return {ip: h for ip, h in hosts.items()
            if ipaddress.ip_address(ip) in net
            and any(p.get("proto") == "udp" and p.get("port") in SNMP_PORTS for p in h.get("ports", []))}


def snmp_discover_from_scan(net, subnet, outdir):
    """The Full Report's SNMP - Discover step: reads 161/162 results straight out of the scan
    the Verbose step just saved, saves them as their own SNMP Discovery scan (so SNMP Walk can
    still find them afterward, same as a standalone SNMP - Discover run would), and shows them -
    with no extra nmap pass over the subnet."""
    hosts = snmp_hosts_from_scan(net, outdir)
    if hosts:
        save_snmp_scan({subnet: hosts}, outdir)
    show_snmp_discover(hosts)


def full_report_menu(nets, iface, outdir):
    """Runs a fixed sequence of existing checks back-to-back, unattended, and saves one combined
    transcript file: Scan - Verbose, SNMP - Discover, LAN Recon, ARP Table, Top Traffic,
    Ping Health (to 8.8.8.8/1.1.1.1), Gateway/DNS/DHCP, MTU Test (to the default gateway),
    Interfaces, Local Ports, and Multicast/Broadcast. Shows the resolved plan and a time estimate
    first and asks for confirmation before anything runs."""
    subnet_in = ask("Subnet for the scan/SNMP-discovery steps (Enter = auto-detect)")
    if subnet_in:
        try:
            net = ipaddress.ip_network(subnet_in, strict=False)
        except ValueError as e:
            print(f"Not a valid subnet: {e}")
            return
        if net.version != 4 or not is_private(net):
            print("Only private IPv4 ranges are allowed.")
            return
    else:
        net = next(iter(nets), None)
        if net is None:
            print("No subnet auto-detected. Enter one manually.")
            return
    subnet = str(net)
    report_iface = ask("Interface for the live-capture steps", iface)
    gw, _ = default_gateway()
    secs = FULL_REPORT_TIMED_SECONDS
    # Fold the SNMP ports into the Verbose scan's own port list (nmap's "T:<tcp>,U:<udp>" syntax
    # scans both protocols in one pass), so the SNMP - Discover step below can read 161/162
    # straight out of that scan's results instead of sweeping the subnet a second time.
    scan_ports = f"T:{common_ports(100)},U:{','.join(map(str, SNMP_PORTS))}"

    steps = [
        ("Scan - Verbose", f"ports + service versions across {subnet} (includes 161/162 for the next step)",
         "1-5 min, depends on subnet size",
         lambda: run_self(["-s", subnet, "--versions", "--udp", "-p", scan_ports])),
        ("SNMP - Discover", f"devices with 161/162 open on {subnet}, reused from the scan above",
         "instant - no extra scan", lambda: snmp_discover_from_scan(net, subnet, outdir)),
        ("LAN Recon", f"VLAN/DHCP/ARP/mDNS on {report_iface}", f"{secs}s",
         lambda: run_self(["--listen", report_iface, "--seconds", str(secs)])),
        ("ARP Table", "this host's ARP cache", "a few seconds", lambda: show_arp_table(outdir)),
        ("Top Traffic", f"bytes sent/received on {report_iface}, filtered to net {subnet}", f"{secs}s",
         lambda: run_self(["--top-traffic", report_iface, "--bpf", f"net {subnet}", "--seconds", str(secs)])),
        ("Ping Health", "to 8.8.8.8 and 1.1.1.1 (5 pings each)", "10-15s",
         lambda: run_self(["--ping-health", "--hosts", "8.8.8.8,1.1.1.1", "--count", "5"])),
        ("Gateway/DNS/DHCP", f"on {report_iface}", "15-25s (includes an 8s DHCP broadcast wait)",
         lambda: check_gateway_dns(report_iface)),
        ("MTU Test", f"to the default gateway ({gw or 'none found'})", "10-20s",
         (lambda: show_mtu_test(gw)) if gw else
         (lambda: print(paint("[!] no default gateway found - skipping", WARN)))),
        ("Interfaces", "this host's own interfaces + routing table", "a few seconds",
         show_local_interfaces),
        ("Local Ports", "this host's own listening ports + active connections", "a few seconds",
         show_local_ports),
        ("Multicast/Broadcast", f"storm counter on {report_iface}", f"{secs}s",
         lambda: run_self(["--mcast-watch", report_iface, "--seconds", str(secs)])),
    ]

    print()
    print(paint("This report will run, in order:", NEUTRAL_BOLD))
    for i, (name, detail, est, _) in enumerate(steps, 1):
        print(f"  {i:>2}. {paint(name, BRAND_DIM)} - {detail}  ({est})")
    fixed = 3 * secs  # the three time-bounded steps
    print()
    print(paint(f"Estimated total time: roughly {(fixed + 60) // 60}-{(fixed + 300) // 60} minutes "
                "(the verbose scan varies with subnet size; everything else is quick).",
                WARN))
    if ask("Run this report now? y/N", "n").lower() != "y":
        print("Cancelled.")
        return

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / f"full-report-{datetime.now():%Y%m%d-%H%M%S}.txt"
    os.environ[REPORT_FILE_ENV] = str(report_path)
    restore = install_report_tee(report_path)
    start = time.monotonic()
    try:
        print(paint(f"=== FULL REPORT - {datetime.now():%Y-%m-%d %H:%M:%S} ===", NEUTRAL_BOLD))
        print(f"Subnet: {subnet}   Interface: {report_iface}   Default gateway: {gw or 'none found'}")
        for i, (name, detail, _, runner) in enumerate(steps, 1):
            print()
            print(paint(f"----- STEP {i}/{len(steps)}: {name} ({detail}) -----", BRAND))
            t0 = time.monotonic()
            try:
                runner()
            except (KeyboardInterrupt, SystemExit):
                print(paint(f"[!] step {i} ({name}) interrupted - continuing with the rest", WARN))
            print(paint(f"----- step {i} finished in {int(time.monotonic() - t0)}s -----", MUTED))
    finally:
        restore()
        del os.environ[REPORT_FILE_ENV]
    total = int(time.monotonic() - start)
    print()
    print(paint(f"[+] Full report finished in {total // 60}m {total % 60}s - saved to {report_path}", GOOD))


VLAN_INNER_RE = re.compile(r"^vlan (\d+), p \d+, ethertype (\S+) \(0x[0-9a-fA-F]+\), length \d+: (.*)$")


def format_endpoints(ethertype, rest):
    """Build the 'tag  src -> dst  info' portion for a non-VLAN frame body. tag is colored by port."""
    if ethertype == "ARP":
        return paint(f"{'ARP':<13}", BRAND_DIM), rest[:95]
    head, _, info = rest.partition(": ")
    if " > " not in head:
        return paint(f"{ethertype:<13}", MUTED), rest[:95]
    src, _, dst = head.partition(" > ")
    src_ip, src_port = split_host_port(src)
    dst_ip, dst_port = split_host_port(dst)
    label, color = notable_port(dst_port, src_port)
    tag = paint(f"{label:<13}", color) if label else " " * 13
    src_txt = f"{src_ip}:{src_port}" if src_port else src_ip
    dst_txt = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
    body = f"{paint(src_txt, BRAND_DIM)} {paint(chr(0x2192), MUTED)} {paint(dst_txt, BRAND_DIM)}  {info[:70]}"
    return tag, body


def format_packet_line(line):
    """One colored line per packet from `tcpdump -l -e -nn`, Wireshark-feed style. None to skip."""
    m = PKT_LINE_RE.match(line.strip())
    if not m:
        return None
    ts, ethertype, rest = m.groups()
    vlan_note = ""
    if ethertype == "802.1Q":
        vm = VLAN_INNER_RE.match(rest)
        if not vm:
            return f"{paint(ts, MUTED)}  {paint(f'{ethertype:<13}', WARN)} {rest[:95]}"
        vid, ethertype, rest = vm.groups()
        vlan_note = paint(f"[vlan {vid}] ", WARN)
    tag, body = format_endpoints(ethertype, rest)
    return f"{paint(ts, MUTED)}  {tag} {vlan_note}{body}"


BPF_KEYWORDS = ("host", "net", "port", "portrange", "tcp", "udp", "icmp", "arp", "broadcast",
                "multicast", "ether", "src", "dst", "proto", "vlan")
def _bpf_example(pattern, note, width=22):
    return f"    {paint(pattern.ljust(width), BRAND_DIM)} {paint(note, MUTED)}"


BPF_FILTER_EXAMPLES = "\n".join([
    paint("BPF filter - examples:", NEUTRAL_BOLD),
    _bpf_example("'host 10.0.0.5'", "one host"),
    _bpf_example("'port 443'", "one port"),
    _bpf_example("'no ssh'", "exclude a port/service"),
    _bpf_example("'no 10.0.0.22'", "exclude a host"),
    _bpf_example("'no 10.0.0.0/24'", "exclude a subnet"),
    _bpf_example("'no netbios,dns,rdp'", "exclude several at once"),
    _bpf_example("'lan'  /  'wan'", "LAN-to-LAN only / internet-bound only"),
    _bpf_example("'incoming'/'outgoing'", "to this host only / from this host only"),
    _bpf_example("'rx'  /  'tx'", "same as incoming / outgoing"),
    paint("    stack clauses with ';', several items under one 'no' with ',':", MUTED),
    "      " + paint("'host 10.0.0.15;no ssh,https;no port 9999'", ACCENT_DIM),
    "",
])
BPF_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-f]*:[0-9a-f:]+$", re.I)
BPF_NET_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$|^[0-9a-f]*:[0-9a-f:]+/\d{1,3}$", re.I)

# Common service/protocol names people type that tcpdump's own /etc/services often does NOT
# know (varies by distro/install - confirmed missing here: dns, rdp, smb, netbios, dhcp, vnc,
# irc, mongo/mongodb, mssql, oracle, among others). Mapped straight to port number(s) so this
# works the same regardless of what the box's /etc/services happens to contain. A name with
# several ports (e.g. netbios) expands to an OR'd group.
PROTO_ALIASES = {
    "dns": [53], "mdns": [5353], "dhcp": [67, 68], "bootp": [67, 68], "tftp": [69],
    "netbios": [137, 138, 139], "netbios-ns": [137], "netbios-dgm": [138], "netbios-ssn": [139],
    "smb": [445], "cifs": [445], "microsoft-ds": [445], "samba": [445],
    "rdp": [3389], "vnc": [5900],
    "ftp": [21], "ftp-data": [20], "ssh": [22], "telnet": [23],
    "smtp": [25], "smtps": [465], "submission": [587],
    "http": [80], "https": [443],
    "pop3": [110], "pop3s": [995], "imap": [143], "imaps": [993],
    "ldap": [389], "ldaps": [636], "kerberos": [88], "radius": [1812], "radius-acct": [1813],
    "ntp": [123], "snmp": [161], "snmptrap": [162], "syslog": [514],
    "sip": [5060], "rtsp": [554],
    "mysql": [3306], "postgres": [5432], "postgresql": [5432], "mssql": [1433], "oracle": [1521],
    "redis": [6379], "mongo": [27017], "mongodb": [27017], "rabbitmq": [5672], "amqp": [5672],
    "elasticsearch": [9200], "kibana": [5601], "grafana": [3000],
    "nfs": [2049], "rpcbind": [111], "portmapper": [111], "ipp": [631],
    "upnp": [1900], "ssdp": [1900], "irc": [6667], "whois": [43], "nntp": [119], "bgp": [179],
    "k8s": [6443], "kubernetes": [6443], "docker": [2375, 2376],
    "mqtt": [1883], "mqtts": [8883],
    "wireguard": [51820], "openvpn": [1194], "l2tp": [1701], "pptp": [1723],
    "ipsec-ike": [500], "ipsec-nat-t": [4500],
}


def _resolve_proto_alias(name):
    """Look up a bare service/protocol name in PROTO_ALIASES and return a ready BPF port
    fragment ('port 53', or '(port 137 or port 138 or port 139)' for a multi-port protocol),
    or None if the name isn't one of ours (so the caller falls back to plain 'port <name>' and
    lets tcpdump try its own /etc/services)."""
    ports = PROTO_ALIASES.get(name.lower())
    if not ports:
        return None
    if len(ports) == 1:
        return f"port {ports[0]}"
    return "(" + " or ".join(f"port {p}" for p in ports) + ")"


VLAN_ALIASES = {"802.1q", "8021q", "dot1q", "qinq", "tagged", "vlan-tagged"}

# "Not WAN" ranges used to build the 'lan'/'wan' filter shorthand - matches classify_lan_wan's
# own notion of what isn't a WAN address: private/link-local v4, unique-local/link-local v6,
# loopback, AND multicast (mDNS/SSDP/UPnP etc. never leaves the local segment, so a multicast
# destination must never satisfy 'wan' - it's only ever LAN, same as classify_lan_wan tags it).
PRIVATE_NETS = (
    # IPv4 - the exact set Python's ipaddress.is_private() checks (so this matches
    # classify_lan_wan's own notion of 'private' instead of a hand-picked RFC1918-only guess -
    # covers the various IANA test/reserved ranges too, not just the three RFC1918 blocks).
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
    "224.0.0.0/4",  # IPv4 multicast - not part of is_private, added so MCAST only ever counts as LAN
    # IPv6 - same idea
    "::1/128", "::/128", "::ffff:0.0.0.0/96", "64:ff9b:1::/48", "100::/64",
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10",
    "ff00::/8",  # IPv6 multicast
)


def _private_side(side):
    return "(" + " or ".join(f"{side} net {n}" for n in PRIVATE_NETS) + ")"


# 'lan': both endpoints private (genuine LAN-to-LAN traffic). 'wan': at least one endpoint is
# NOT private (anything touching the public internet) - the exact negation of 'lan', so 'no lan'
# and 'wan' compile to the same thing, and 'no wan' and 'lan' do too.
LAN_ONLY_EXPR = f"({_private_side('src')} and {_private_side('dst')})"
WAN_ONLY_EXPR = f"(not {LAN_ONLY_EXPR})"
LAN_ONLY_ALIASES = {"lan", "lan-only", "lanonly"}
WAN_ONLY_ALIASES = {"wan", "wan-only", "wanonly"}


def bpf_filter_scope(raw_text):
    """Detect whether the user's filter text (pre-normalization) singles out LAN-only or
    WAN-only traffic via the 'lan'/'wan' shorthand (negated or not). A packet that passes a
    'wan' filter still has a LAN-side address as one of its two endpoints (this host's own LAN
    address, say) - that endpoint legitimately gets tallied too, so Top Traffic uses this to hide
    those not-actually-WAN rows instead of showing them as if they were WAN talkers. Returns
    'lan', 'wan', or None if the filter doesn't single either one out."""
    if not raw_text or not raw_text.strip():
        return None
    scope = None
    for clause in re.split(r"\s*(?:;| and )\s*", raw_text.strip(), flags=re.I):
        if not clause:
            continue
        m = re.match(r"^(?:no|not)\s+(.+)$", clause, re.I)
        negated, body = (True, m.group(1)) if m else (False, clause)
        for item in body.split(","):
            item = re.sub(r"^(?:no|not)\s+", "", item.strip(), flags=re.I).lower()
            if item in LAN_ONLY_ALIASES:
                scope = "wan" if negated else "lan"
            elif item in WAN_ONLY_ALIASES:
                scope = "lan" if negated else "wan"
    return scope


# Which classify_lan_wan() tags belong to each scope - MCAST only ever belongs to 'lan' (it
# never actually leaves the local segment, however far from a private address the group itself
# is numbered), never 'wan'.
SCOPE_TAGS = {"lan": {"LOCAL", "LAN", "MCAST"}, "wan": {"WAN"}}

INCOMING_ALIASES = {"incoming", "inbound", "rx"}
OUTGOING_ALIASES = {"outgoing", "outbound", "tx"}
_local_ips_cache = None


def _local_ips():
    """This host's own IP addresses (all interfaces, v4+v6), for the 'incoming'/'outgoing'
    filter shorthand. Cached for the life of the process - a box's own addresses don't change
    mid-capture."""
    global _local_ips_cache
    if _local_ips_cache is None:
        ips = []
        for row in local_interfaces() or []:
            for a in row.get("addrs", []):
                ip = a.split("/", 1)[0]
                if ip not in ips:
                    ips.append(ip)
        _local_ips_cache = ips
    return _local_ips_cache


def _direction_expr(side):
    """'(src|dst host A or src|dst host B or ...)' over all of this host's own addresses, or
    None if they couldn't be discovered (no `ip` command)."""
    ips = _local_ips()
    if not ips:
        return None
    return "(" + " or ".join(f"{side} host {ip}" for ip in ips) + ")"


def _bpf_term(item):
    """Turn one bare clause/item (no leading no/not) into a real BPF fragment: a clause that
    already starts with a real BPF keyword (host/net/port/tcp/udp/...) passes through as-is
    ('network' is accepted as a friendlier alias for the real keyword 'net', and '802.1q'/
    '8021q'/'dot1q'/'tagged' etc. for the real keyword 'vlan' - tcpdump's own 'vlan' keyword
    already matches 802.1Q, 802.1ad/QinQ, and the older 0x9100 tag); a bare subnet/CIDR gets
    'net' in front; a bare IP gets 'host' in front; a bare port number or service name is
    checked against PROTO_ALIASES first (covers the many protocols - netbios, dns, rdp, smb,
    dhcp, vnc, databases, VPNs, and more - that a box's own /etc/services often doesn't know),
    falling back to plain 'port <name>' for tcpdump to resolve itself (ssh, https, ...); bare
    'lan'/'wan' expand to an expression matching only LAN-to-LAN or only internet-bound traffic
    (private/link-local vs. everything else), so 'wan' and 'no lan' are equivalent, as are 'lan'
    and 'no wan'; bare 'incoming'/'outgoing' expand to this host's own address(es) (from
    `ip addr`) as the destination/source, so they work regardless of which addresses this box
    happens to have."""
    item = re.sub(r"^network\b", "net", item, flags=re.I)
    words = item.split(None, 1)
    first_word = words[0].lower()
    if len(words) == 1 and first_word in LAN_ONLY_ALIASES:
        return LAN_ONLY_EXPR
    if len(words) == 1 and first_word in WAN_ONLY_ALIASES:
        return WAN_ONLY_EXPR
    if len(words) == 1 and first_word in OUTGOING_ALIASES:
        return _direction_expr("src") or item
    if len(words) == 1 and first_word in INCOMING_ALIASES:
        return _direction_expr("dst") or item
    if first_word in VLAN_ALIASES:
        item = "vlan" + (f" {words[1]}" if len(words) > 1 else "")
        words = item.split(None, 1)
        first_word = "vlan"
    if first_word == "port" and len(words) > 1:
        resolved = _resolve_proto_alias(words[1].strip())
        return resolved if resolved else item
    if first_word in BPF_KEYWORDS:
        return item
    if BPF_NET_RE.match(item):
        return f"net {item}"
    if BPF_HOST_RE.match(item):
        return f"host {item}"
    resolved = _resolve_proto_alias(item)
    return resolved if resolved else f"port {item}"


def normalize_bpf_filter(text):
    """Turn shorthand into real BPF, and let filters be stacked.

    - ';' (or ' and ') separates independent clauses, ANDed together:
        'host 10.0.0.15;no ssh,https;no port 9999'
        -> 'host 10.0.0.15 and not port ssh and not port https and not port 9999'
    - A clause starting with 'no'/'not' (tcpdump itself has no 'no' - only 'not') may list several
      comma-separated things to all negate under that one 'no': 'no ssh,https,10.0.0.22' ->
      'not port ssh and not port https and not host 10.0.0.22'.
    - Each item (negated or not) is resolved by _bpf_term: a bare IP gets 'host', a bare
      subnet/CIDR gets 'net', and a bare port number or service/protocol name is resolved via
      PROTO_ALIASES (netbios, dns, rdp, smb, dhcp, vnc, mysql, ...) or handed to tcpdump as
      'port <name>' otherwise - so 'no netbios' and 'no dns' work even though many systems'
      /etc/services has no entry for either.
    - Any clause that doesn't start with no/not is still passed through _bpf_term unchanged in
      meaning, so raw BPF ('tcp or udp', 'host 10.0.0.5 and port 443') still works as typed."""
    if not text.strip():
        return text
    out = []
    for clause in re.split(r"\s*(?:;| and )\s*", text.strip(), flags=re.I):
        if not clause:
            continue
        m = re.match(r"^(?:no|not)\s+(.+)$", clause, re.I)
        if not m:
            out.append(_bpf_term(clause.strip()))
            continue
        for item in m.group(1).split(","):
            item = re.sub(r"^(?:no|not)\s+", "", item.strip(), flags=re.I)  # tolerate a repeated no/not
            if not item:
                continue
            out.append(f"not {_bpf_term(item)}")
    return " and ".join(out)


def live_watch(iface, outdir, bpf_filter=""):
    """A live, colorized, scrolling packet feed (like a terminal Wireshark), with alerts layered
    on top for new devices, rogue DHCP, ARP conflicts, new VLAN tags, and - the first time each
    new public (WAN) IP is seen - its reverse-DNS name and ASN/network-owner (e.g. "AS16509
    Amazon.com, Inc. (AWS)"), looked up in a background thread so a slow/offline DNS never stalls
    the live feed. Sends nothing itself (the WAN lookups are read-only DNS queries).

    bpf_filter is a normal tcpdump/BPF expression, e.g. "host 10.0.0.5", "port 443",
    "tcp or udp", "net 10.0.0.0/24 and not port 22" - or stacked shorthand, clauses separated
    by ';' and multiple things negated under one "no" separated by ',':
    "host 10.0.0.15;no ssh,https;no port 9999" (see normalize_bpf_filter). A filter that
    excludes ARP will mean the new-device/ARP-conflict alerts see nothing to work with -
    that's expected.
    """
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    raw_filter, bpf_filter = bpf_filter, normalize_bpf_filter(bpf_filter)
    banner(f"WATCH/LISTEN on {iface}")
    if bpf_filter:
        print(f"[*] filter: {bpf_filter}" + (f"  (from: {raw_filter})" if bpf_filter != raw_filter else ""))
    print("[*] Streaming packets. Notable ports are highlighted. Ctrl+C any time for a summary.")
    names = load_names()
    arp, known = arp_table() or {}, last_scan_hosts(outdir)
    seen_macs, known_dhcp, ip_owners, seen_wan = {}, set(), {}, set()

    def announce_wan_host(ip):
        label = label_for_ip(ip, names, known, arp)
        info = asn_lookup(ip)
        org = f"AS{info['asn']} {info['org']}" if info and info.get("org") else ""
        hint = f"[{info['hint']}]" if info and info.get("hint") else ""
        extra = "  ".join(x for x in (label, org, hint) if x)
        ding(f"[{datetime.now().strftime('%H:%M:%S')}] + new WAN host  {ip}" + (f"  {extra}" if extra else ""), ACCENT)

    alerts, packets = 0, 0
    start = datetime.now()
    cmd = ["tcpdump", "-i", iface, "-l", "-e", "-nn"]
    if bpf_filter:
        cmd.append(bpf_filter)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        for line in proc.stdout:
            packets += 1
            now = datetime.now().strftime("%H:%M:%S")

            ep = packet_endpoints(line)
            if ep:
                for ip in (ep[0], ep[2]):
                    if ip and ip not in seen_wan and classify_lan_wan(ip) == "WAN":
                        seen_wan.add(ip)
                        threading.Thread(target=announce_wan_host, args=(ip,), daemon=True).start()
                        alerts += 1

            for (vid, mac), ips in arp_ips(line).items():
                if mac not in seen_macs:
                    seen_macs[mac] = ips
                    label = names.get(mac, "")
                    ding(f"[{now}] + new device   {mac}  {', '.join(sorted(ips))}  {label}".rstrip(), GOOD)
                    alerts += 1
                for ip in ips:
                    owners = ip_owners.setdefault((vid, ip), set())
                    was_conflict = len(owners) > 1
                    owners.add(mac)
                    if len(owners) > 1 and not was_conflict:
                        ding(f"[{now}] ! ARP conflict  {ip}  claimed by {len(owners)} MACs "
                             f"({', '.join(sorted(owners))})", ALERT)
                        alerts += 1

            if ".67 > " in line and "BOOTP/DHCP" in line and "Reply" in line:
                srv = line.split(".67 > ", 1)[0].rsplit(None, 1)[-1]
                if srv not in known_dhcp:
                    rogue = bool(known_dhcp)
                    known_dhcp.add(srv)
                    note = "  (second server seen - check for rogue DHCP)" if rogue else ""
                    ding(f"[{now}] {'!' if rogue else '+'} DHCP server   {srv}{note}", ALERT if rogue else GOOD)
                    alerts += 1

            pretty = format_packet_line(line)
            if pretty:
                print(pretty)
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        proc.wait()
    elapsed = int((datetime.now() - start).total_seconds())
    if packets == 0 and proc.returncode not in (0, None, -15):
        err = (proc.stderr.read() or "").strip()
        print(paint(f"[!] tcpdump exited with an error (filter rejected?): {err}", ALERT))
    banner("WATCH/LISTEN SUMMARY")
    print(f"[+] watched {elapsed}s, {packets} packet(s): "
          f"{len(seen_macs)} device(s), {len(known_dhcp)} DHCP server(s), {alerts} alert(s)")


def packet_endpoints(line):
    """Best-effort (src_ip, src_port, dst_ip, dst_port) from one `tcpdump -e -nn` line, or None
    (ARP/unparseable). Unwraps a VLAN tag first if present."""
    m = PKT_LINE_RE.match(line.strip())
    if not m:
        return None
    _, ethertype, rest = m.groups()
    if ethertype == "802.1Q":
        vm = VLAN_INNER_RE.match(rest)
        if not vm:
            return None
        _, ethertype, rest = vm.groups()
    if ethertype == "ARP":
        return None
    head, _, _ = rest.partition(": ")
    if " > " not in head:
        return None
    src, _, dst = head.partition(" > ")
    src_ip, src_port = split_host_port(src)
    dst_ip, dst_port = split_host_port(dst)
    return src_ip, src_port, dst_ip, dst_port


PKT_BYTES_RE = re.compile(r"^\d\d:\d\d:\d\d\.\d+ \S+ > \S+, ethertype \S+ \(0x[0-9a-fA-F]+\), length (\d+):")


def service_port(src_port, dst_port):
    """Pick the 'service' side of a flow's two ports - the one worth labeling a host's
    traffic with (so a client's own ephemeral port doesn't drown out the port it's actually
    talking to). Prefers whichever port is < 1024 (the registered/well-known range); if both
    or neither are, falls back to the lower-numbered one, which is usually the listener."""
    if src_port is None:
        return dst_port
    if dst_port is None:
        return src_port
    if (src_port < 1024) != (dst_port < 1024):
        return src_port if src_port < 1024 else dst_port
    return min(src_port, dst_port)


def classify_packet_line(line):
    """Best-effort (protocol, service_port) for one `tcpdump -e -nn` line, for tallying traffic
    by protocol/port rather than by host. ARP/ICMP/ICMPv6 have no ports. TCP vs UDP is told apart
    by tcpdump's own 'Flags [...]' marker (only TCP prints one) rather than by port number, since
    tcpdump 'speaks' whichever application protocol it recognizes instead of printing a clean
    'UDP' label for everything (a DNS packet prints as a query, not as 'UDP'). Unwraps a VLAN tag
    first if present. Returns ("OTHER", None) if the line can't be parsed at all."""
    m = PKT_LINE_RE.match(line.strip())
    if not m:
        return "OTHER", None
    _, ethertype, rest = m.groups()
    if ethertype == "802.1Q":
        vm = VLAN_INNER_RE.match(rest)
        if not vm:
            return "OTHER", None
        _, ethertype, rest = vm.groups()
    if ethertype == "ARP":
        return "ARP", None
    head, _, tail = rest.partition(": ")
    if " > " not in head:
        return "OTHER", None
    src, _, dst = head.partition(" > ")
    src_ip, src_port = split_host_port(src)
    dst_ip, dst_port = split_host_port(dst)
    if tail.startswith("ICMP6"):
        return "ICMPv6", None
    if tail.startswith("ICMP"):
        return "ICMP", None
    if "Flags [" in tail:
        return "TCP", service_port(src_port, dst_port)
    if src_port is not None or dst_port is not None:
        return "UDP", service_port(src_port, dst_port)
    return "OTHER", None


TRAFFIC_REFRESH_SECS = 1.0


def top_traffic_watch(iface, bpf_filter="", seconds=None, outdir=SCANS_DIR):
    """Tally bytes-on-wire sent/received per IP from a live tcpdump stream, same continuous-
    stream plumbing as Watch. While it runs, a single status line ticks over in place instead of
    redrawing the whole sorted table each time - the full breakdown prints once, at the end, with
    each host tagged LAN/WAN/MCAST and labeled where possible (saved label > scanned hostname >
    reverse DNS > OUI vendor). Ctrl+C freezes it there, or (if `seconds` is given) it freezes on
    its own once that long has passed - a background timer just terminates tcpdump, which ends
    the packet-reading loop below the same way Ctrl+C would. Non-IP traffic (ARP etc.) still
    counts toward the total but isn't attributable to a host."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    raw_filter, bpf_filter = bpf_filter, normalize_bpf_filter(bpf_filter)
    live = sys.stdout.isatty()
    tally = {}  # ip -> {"sent": int, "recv": int, "packets": int, "ports": Counter({port: pkts})}
    packets, total_bytes = 0, 0
    start = datetime.now()

    def render():
        elapsed = max(1, int((datetime.now() - start).total_seconds()))
        banner("TOP TRAFFIC SUMMARY")
        if bpf_filter:
            print(f"[*] filter: {bpf_filter}" + (f"  (from: {raw_filter})" if bpf_filter != raw_filter else ""))
        scope = bpf_filter_scope(raw_filter)
        rows = sorted(tally.items(), key=lambda kv: kv[1]["sent"] + kv[1]["recv"], reverse=True)
        if scope:
            # A packet passing a 'lan'/'wan' filter still tallies BOTH its endpoints (that's how
            # conversations are counted) - so a LAN device talking to the internet legitimately
            # passes 'wan' at the packet level, but its own LAN-side address isn't itself a WAN
            # talker. Keep only the rows that actually belong to the requested scope.
            rows = [(ip, s) for ip, s in rows if classify_lan_wan(ip) in SCOPE_TAGS[scope]]
        if not rows:
            note = f" matching '{scope}'" if scope and tally else ""
            print(f"[*] watched {elapsed}s, {packets} packet(s) - no IP traffic seen{note}")
        else:
            arp, names, known = arp_table() or {}, load_names(), last_scan_hosts(outdir)
            print(f"    {'IP':<28}{'Sent':<9}{'Received':<9}{'Total':<9}{'Packets':<8}"
                  f"{'':<6}{'PORTS':<18}{'ASN':<46}LABEL")
            for ip, s in rows[:25]:
                total = s["sent"] + s["recv"]
                tag = classify_lan_wan(ip)
                tag_disp = paint(f"{tag:<6}", LAN_WAN_COLOR.get(tag, NEUTRAL))
                label = label_for_ip(ip, names, known, arp) if tag != "LOCAL" else ""
                ports_str = ""
                if s["ports"]:
                    top_ports = s["ports"].most_common(5)
                    ports_str = " ".join(f"{p}({n:,})" for p, n in top_ports)
                    more = len(s["ports"]) - len(top_ports)
                    if more > 0:
                        ports_str += f" +{more}"
                asn_str, hint = "", None
                if tag == "WAN":
                    info = asn_lookup(ip)
                    if info and info.get("org"):
                        asn_str = f"AS{info['asn']} {info['org']} ({info['country']})"
                        hint = info.get("hint")
                print(f"    {fit(ip, 28)}{human_bytes(s['sent']):<9}{human_bytes(s['recv']):<9}"
                      f"{human_bytes(total):<9}{s['packets']:<8}{tag_disp}"
                      f"{paint(fit(ports_str, 18), BRAND_FAINT)}{paint(fit(asn_str, 46), ACCENT_DIM)}{label}")
                if hint:
                    print(paint(" " * (4 + 28 + 9 + 9 + 9 + 8 + 6 + 18) + f"-> {hint}", WARN))
            if len(rows) > 25:
                print(paint(f"    ... and {len(rows) - 25} more host(s)", MUTED))
        print()
        summary = f"watched {elapsed}s, {packets} packet(s), {human_bytes(total_bytes)} total, {len(rows)} host(s)"
        print(paint(f"[+] {summary}", GOOD))

    def tick():
        if not live:
            return
        elapsed = max(1, int((datetime.now() - start).total_seconds()))
        sys.stdout.write("\r\033[K" + paint(f"[*] {elapsed}s, {packets} packet(s), {human_bytes(total_bytes)}, "
                                            f"{len(tally)} host(s) - live, Ctrl+C for the final breakdown ...",
                                            BRAND_DIM))
        sys.stdout.flush()

    cmd = ["tcpdump", "-i", iface, "-l", "-e", "-nn"]
    if bpf_filter:
        cmd.append(bpf_filter)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    timer = None
    if seconds:
        timer = threading.Timer(seconds, proc.terminate)
        timer.daemon = True
        timer.start()
    banner(f"TOP TRAFFIC on {iface}")
    if bpf_filter:
        print(f"[*] filter: {bpf_filter}" + (f"  (from: {raw_filter})" if bpf_filter != raw_filter else ""))
    print("[*] Ctrl+C any time" + (f", or after {seconds}s," if seconds else "") + " for the final breakdown ...")
    last_draw = time.monotonic()
    try:
        for line in proc.stdout:
            packets += 1
            m = PKT_BYTES_RE.match(line.strip())
            length = int(m.group(1)) if m else 0
            total_bytes += length
            ep = packet_endpoints(line)
            if ep:
                src_ip, src_port, dst_ip, dst_port = ep
                svc = service_port(src_port, dst_port)
                s = tally.setdefault(src_ip, {"sent": 0, "recv": 0, "packets": 0, "ports": Counter()})
                s["sent"] += length
                s["packets"] += 1
                d = tally.setdefault(dst_ip, {"sent": 0, "recv": 0, "packets": 0, "ports": Counter()})
                d["recv"] += length
                if svc is not None:
                    s["ports"][svc] += 1
                    d["ports"][svc] += 1
            now = time.monotonic()
            if now - last_draw >= TRAFFIC_REFRESH_SECS:
                tick()
                last_draw = now
    except KeyboardInterrupt:
        pass
    finally:
        if timer:
            timer.cancel()
        proc.terminate()
        proc.wait()
    if live:
        sys.stdout.write("\r\033[K")
    if packets == 0 and proc.returncode not in (0, None, -15):
        err = (proc.stderr.read() or "").strip()
        print(paint(f"[!] tcpdump exited with an error (filter rejected?): {err}", ALERT))
    render()


PROTOCOL_STATS_REFRESH_SECS = 1.0


def protocol_traffic_stats(iface, bpf_filter="", seconds=60, outdir=SCANS_DIR):
    """Capture live traffic on `iface` for `seconds` (default 60, 0 = until Ctrl+C) and tally
    every packet actually seen on the wire by protocol (TCP/UDP/ICMP/ICMPv6/ARP/other) and, for
    TCP/UDP, by the port it was using - what's actually on the wire during the window, not a
    since-boot counter that's mostly meaningless on a box that's been up for weeks. The same BPF
    filter as Watch/Top Traffic applies (scope it to a subnet, host or protocol if you don't want
    everything). The breakdown redraws live about once a second while it runs - packet/byte
    counts and the % of traffic per protocol, then each protocol's busiest ports - and freezes
    there on Ctrl+C or once the time's up."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    raw_filter, bpf_filter = bpf_filter, normalize_bpf_filter(bpf_filter)
    live = sys.stdout.isatty()
    by_proto = {}  # proto -> {"packets": int, "bytes": int, "ports": Counter({port: pkts})}
    packets, total_bytes = 0, 0
    start = datetime.now()

    def render(final):
        elapsed = max(1, int((datetime.now() - start).total_seconds()))
        banner("PROTOCOL STATISTICS" + ("" if final else " (live)"))
        if bpf_filter:
            print(f"[*] filter: {bpf_filter}" + (f"  (from: {raw_filter})" if bpf_filter != raw_filter else ""))
        if not by_proto:
            print(f"[*] watched {elapsed}s, {packets} packet(s) - no traffic seen"
                  + ("" if final else " yet"))
        else:
            rows = sorted(by_proto.items(), key=lambda kv: -kv[1]["bytes"])
            print(paint(f"    {'PROTO':<9}{'PACKETS':<10}{'BYTES':<10}{'%':<7}TOP PORTS", MUTED))
            for proto, s in rows:
                pct = 100 * s["bytes"] / total_bytes if total_bytes else 0
                ports_str = ""
                if s["ports"]:
                    top = s["ports"].most_common(6)
                    ports_str = " ".join(f"{p}({n:,})" for p, n in top)
                    more = len(s["ports"]) - len(top)
                    if more > 0:
                        ports_str += f" +{more}"
                print(f"    {proto:<9}{s['packets']:<10,}{human_bytes(s['bytes']):<10}"
                      f"{f'{pct:.1f}%':<7}{paint(ports_str, BRAND_FAINT)}")
        print()
        summary = f"watched {elapsed}s, {packets} packet(s), {human_bytes(total_bytes)} total"
        if final:
            print(paint(f"[+] {summary}", GOOD))
        else:
            tail = f", stopping after {seconds}s" if seconds else ", Ctrl+C for the final breakdown"
            print(paint(f"[*] {summary}{tail} ...", BRAND_DIM))

    cmd = ["tcpdump", "-i", iface, "-l", "-e", "-nn"]
    if bpf_filter:
        cmd.append(bpf_filter)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    timer = None
    if seconds:
        timer = threading.Timer(seconds, proc.terminate)
        timer.daemon = True
        timer.start()
    last_draw = time.monotonic()
    try:
        for line in proc.stdout:
            packets += 1
            m = PKT_BYTES_RE.match(line.strip())
            length = int(m.group(1)) if m else 0
            total_bytes += length
            proto, port = classify_packet_line(line)
            entry = by_proto.setdefault(proto, {"packets": 0, "bytes": 0, "ports": Counter()})
            entry["packets"] += 1
            entry["bytes"] += length
            if port is not None:
                entry["ports"][port] += 1
            now = time.monotonic()
            if live and now - last_draw >= PROTOCOL_STATS_REFRESH_SECS:
                print("\033[2J\033[H", end="")
                render(final=False)
                last_draw = now
    except KeyboardInterrupt:
        pass
    finally:
        if timer:
            timer.cancel()
        proc.terminate()
        proc.wait()
    if live:
        print("\033[2J\033[H", end="")
    if packets == 0 and proc.returncode not in (0, None, -15):
        err = (proc.stderr.read() or "").strip()
        print(paint(f"[!] tcpdump exited with an error (filter rejected?): {err}", ALERT))
    render(final=True)


HONEYPOT_STATUS_SECS = 1.0


def honeypot_watch(iface, canary_ip, bpf_extra=""):
    """Alert the instant anything touches an unused 'canary' IP - a cheap tripwire for
    unauthorized scanning or lateral movement on your own LAN. Make sure the IP is genuinely
    unused first (nothing else should ever legitimately talk to it). Sends nothing itself.

    During quiet stretches (no traffic) a status line ticks over in place so a watching admin
    can tell it's alive rather than stalled; the moment a hit lands, that line clears and the
    packet feed takes over exactly as before."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    live = sys.stdout.isatty()
    banner(f"HONEYPOT on {canary_ip}")
    print(f"[*] Watching for ANY traffic to/from {canary_ip}. Make sure nothing else uses this IP.")
    print("[*] Ctrl+C any time for a summary.")
    bpf = f"host {canary_ip}" + (f" and ({bpf_extra})" if bpf_extra else "")
    cmd = ["tcpdump", "-i", iface, "-l", "-e", "-nn", bpf]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    hits, sources, ports = 0, set(), set()
    start = datetime.now()
    last_status = time.monotonic()
    status_shown = False
    try:
        while True:
            ready, _, _ = select.select([proc.stdout], [], [], HONEYPOT_STATUS_SECS)
            if not ready:
                if proc.poll() is not None:
                    break  # tcpdump exited and there's nothing left to read
                now = time.monotonic()
                if live and now - last_status >= HONEYPOT_STATUS_SECS:
                    elapsed = int((datetime.now() - start).total_seconds())
                    sys.stdout.write("\r\033[K" + paint(f"[*] watching {elapsed}s, {hits} hit(s) so far "
                                                        "- Ctrl+C for summary", BRAND_DIM))
                    sys.stdout.flush()
                    status_shown = True
                    last_status = now
                continue
            line = proc.stdout.readline()
            if not line:
                break  # EOF - tcpdump exited
            if status_shown:
                sys.stdout.write("\r\033[K")
                status_shown = False
            hits += 1
            for (vid, mac), ips in arp_ips(line).items():
                if canary_ip in ips:
                    sources.add(f"{mac} (ARP)")
            ep = packet_endpoints(line)
            if ep:
                src_ip, src_port, dst_ip, dst_port = ep
                other_ip = dst_ip if src_ip == canary_ip else src_ip
                touched_port = src_port if src_ip == canary_ip else dst_port
                if other_ip and other_ip != canary_ip:
                    sources.add(other_ip)
                if touched_port:
                    ports.add(touched_port)
            pretty = format_packet_line(line)
            if pretty:
                print(pretty)
                sys.stdout.write("\a")
                sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if status_shown:
            sys.stdout.write("\r\033[K")
        proc.terminate()
        proc.wait()
    elapsed = int((datetime.now() - start).total_seconds())
    banner("HONEYPOT SUMMARY")
    if hits == 0:
        print(paint(f"[+] clean - nothing touched {canary_ip} in {elapsed}s", GOOD_BRIGHT))
        return
    print(paint(f"[!] {hits} packet(s) touched {canary_ip} in {elapsed}s", ALERT))
    if sources:
        print(f"    sources: {', '.join(sorted(sources))}")
    if ports:
        print(f"    ports touched: {', '.join(str(p) for p in sorted(ports))}")


MCAST_BCAST_LINE_RE = re.compile(
    r"^\d\d:\d\d:\d\d\.\d+ (\S+) > (\S+), ethertype \S+ \(0x[0-9a-fA-F]+\), length \d+: .*$")
MCAST_STATUS_SECS = 1.0
MCAST_STORM_WINDOW = 5.0     # seconds
# Real switches treat broadcast and multicast storm-control separately, and give multicast a much
# higher allowance since legitimate multicast (mDNS/SSDP/UPnP, UniFi inform/discovery, etc.) runs
# at a meaningfully higher baseline than broadcast. FortiSwitch's combined default is 500 pps;
# Cumulus's example configs set broadcast at 400 pps but multicast at 3000 pps. These thresholds
# follow that same broadcast-vs-multicast split, scaled to a 5s window, and stay a bit under
# typical switch defaults so this flags a real problem (loop, flood) rather than ordinary chatter.
BROADCAST_STORM_PPS = 400
MULTICAST_STORM_PPS = 1000
BROADCAST_STORM_THRESHOLD = int(BROADCAST_STORM_PPS * MCAST_STORM_WINDOW)
MULTICAST_STORM_THRESHOLD = int(MULTICAST_STORM_PPS * MCAST_STORM_WINDOW)


def classify_bcast_mcast(dst_mac):
    if dst_mac == "ff:ff:ff:ff:ff:ff":
        return "broadcast"
    if dst_mac.startswith("01:00:5e") or dst_mac.startswith("33:33"):  # IPv4/IPv6 multicast MAC ranges
        return "multicast"
    return "other"


def multicast_broadcast_watch(iface, seconds=None):
    """A lightweight counter for broadcast storms / noisy multicast traffic: tallies and classifies
    packets live without ever writing a .pcap file. Flags a burst immediately if the rate spikes.
    Sends nothing; Ctrl+C any time (or after `seconds`, if given) for the final breakdown."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    live = sys.stdout.isatty()
    banner(f"MULTICAST / BROADCAST LISTENER on {iface}")
    print("[*] counting broadcast + multicast traffic only - no capture file is written")
    print("[*] Ctrl+C any time" + (f", or after {seconds}s," if seconds else "") + " for the final breakdown ...")
    cmd = ["tcpdump", "-i", iface, "-l", "-e", "-nn", "broadcast or multicast"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    total = 0
    by_kind = {"broadcast": 0, "multicast": 0, "other": 0}
    by_src = {}
    recent = {"broadcast": deque(), "multicast": deque()}
    storm_threshold = {"broadcast": BROADCAST_STORM_THRESHOLD, "multicast": MULTICAST_STORM_THRESHOLD}
    storms = []
    start = datetime.now()
    t0 = time.monotonic()
    last_status = t0
    status_shown = False
    try:
        while True:
            if seconds and time.monotonic() - t0 >= seconds:
                break
            ready, _, _ = select.select([proc.stdout], [], [], MCAST_STATUS_SECS)
            if not ready:
                if proc.poll() is not None:
                    break  # tcpdump exited and there's nothing left to read
                now = time.monotonic()
                if live and now - last_status >= MCAST_STATUS_SECS:
                    elapsed = int((datetime.now() - start).total_seconds())
                    sys.stdout.write("\r\033[K" + paint(
                        f"[*] {elapsed}s, {total} packet(s) - {by_kind['broadcast']} broadcast, "
                        f"{by_kind['multicast']} multicast - live, Ctrl+C to stop ...", BRAND_DIM))
                    sys.stdout.flush()
                    status_shown = True
                    last_status = now
                continue
            line = proc.stdout.readline()
            if not line:
                break  # EOF - tcpdump exited
            total += 1
            now = time.monotonic()
            m = MCAST_BCAST_LINE_RE.match(line)
            kind = classify_bcast_mcast(m.group(2)) if m else "other"
            by_kind[kind] += 1
            if m:
                by_src[m.group(1)] = by_src.get(m.group(1), 0) + 1
            if kind in recent:
                window = recent[kind]
                window.append(now)
                while window and now - window[0] > MCAST_STORM_WINDOW:
                    window.popleft()
                if len(window) >= storm_threshold[kind]:
                    if status_shown:
                        sys.stdout.write("\r\033[K")
                        status_shown = False
                    rate = len(window) / MCAST_STORM_WINDOW
                    print(paint(f"[!] possible {kind} storm: {len(window)} {kind} packets in the "
                                f"last {MCAST_STORM_WINDOW:.0f}s (~{rate:.0f}/s, threshold "
                                f"{storm_threshold[kind] / MCAST_STORM_WINDOW:.0f}/s)", ALERT))
                    storms.append((datetime.now(), kind, len(window)))
                    window.clear()  # don't re-alert on every tick of one ongoing burst
    except KeyboardInterrupt:
        pass
    finally:
        if status_shown:
            sys.stdout.write("\r\033[K")
        proc.terminate()
        proc.wait()
    elapsed = (datetime.now() - start).total_seconds()
    banner("MULTICAST / BROADCAST SUMMARY")
    if total == 0:
        print(paint(f"[+] no broadcast/multicast traffic seen in {elapsed:.0f}s", GOOD))
        return
    rate = total / elapsed if elapsed > 0 else 0.0
    print(f"[*] {total} packet(s) in {elapsed:.0f}s (~{rate:.1f}/s): "
          f"{by_kind['broadcast']} broadcast, {by_kind['multicast']} multicast"
          + (f", {by_kind['other']} unclassified" if by_kind["other"] else ""))
    if storms:
        bcast_n = sum(1 for _, k, _ in storms if k == "broadcast")
        mcast_n = sum(1 for _, k, _ in storms if k == "multicast")
        bits = ", ".join(f"{n} {k}" for n, k in ((bcast_n, "broadcast"), (mcast_n, "multicast")) if n)
        print(paint(f"[!] {len(storms)} storm spike(s) flagged during this run ({bits})", ALERT))
    if by_src:
        arp = arp_table() or {}
        names = load_names()
        mac_to_ip = {info["mac"]: ip for ip, info in arp.items() if info.get("mac")}
        print(paint("  TOP SOURCES", NEUTRAL_BOLD))
        for mac, n in sorted(by_src.items(), key=lambda kv: -kv[1])[:10]:
            ip = mac_to_ip.get(mac, "")
            vendor = mac_vendor(mac)
            label = names.get(mac, "")
            extra = "  ".join(x for x in (ip, vendor, label) if x)
            print(f"    {paint(mac, BRAND_DIM):<20} {n:<6} packet(s)  " + paint(extra, ACCENT_DIM))


LISTEN_REFRESH_SECS = 2.0


def listen(iface, seconds, outdir):
    """Passively capture on one interface and report VLAN tags, DHCP/mDNS/SSDP chatter, and ARP
    conflicts. Sends nothing.

    Instead of staying silent for the whole window, a single status line ticks over in place
    while the capture runs (frame count, VLANs/hosts/DHCP servers seen so far) - the full,
    multi-section breakdown is still only printed once, at the end, so a long capture doesn't
    turn into screen after screen of the same report. An ARP conflict or a second/rogue DHCP
    server found mid-capture is flagged the moment it's seen rather than waiting for the end.
    Falls back to the single final report with no ticker at all when output isn't a live
    terminal."""
    if not shutil.which("tcpdump"):
        sys.exit("tcpdump not found.")
    live = sys.stdout.isatty()
    known, names = scanned_ips(outdir), load_names()
    start = time.monotonic()
    flagged_conflicts, flagged_servers = set(), set()

    def clear():
        if live:
            sys.stdout.write("\r\033[K")

    def tick(data):
        text = decode_pcap_text(data)
        total, vlans = parse_vlans(text)
        seen = arp_ips(text)
        dhcp, ssdp = passive_findings(data)
        mdns = mdns_names_from_text(text)
        conflicts = arp_conflicts(seen)

        servers = {d["server"] for d in dhcp}
        new_servers = servers - flagged_servers
        if len(servers) > 1 and new_servers:
            clear()
            print(paint(f"    ! {len(servers)} different DHCP servers answered - check for a rogue "
                        "server: " + ", ".join(sorted(servers)), ALERT))
            flagged_servers.update(servers)
        new_conflicts = set(conflicts) - flagged_conflicts
        for (vid, ip), macs in sorted(conflicts.items()):
            if (vid, ip) not in new_conflicts:
                continue
            clear()
            tag = f"vlan {vid}: " if vid else ""
            print(paint(f"    ! ARP conflict - {tag}{ip} claimed by {len(macs)} MACs: ", ALERT)
                  + ", ".join(sorted(macs)))
        flagged_conflicts.update(conflicts)

        if not live:
            return
        elapsed = int(time.monotonic() - start)
        budget = f"{seconds}s" if seconds else "no limit"
        hosts_seen = len(set(mdns) | set(ssdp))
        bits = [f"{elapsed}s/{budget}", f"{total} frame(s)", f"{len(vlans)} VLAN(s)",
                f"{hosts_seen} mDNS/SSDP host(s)", f"{len(servers)} DHCP server(s)"]
        sys.stdout.write("\r\033[K" + paint("[*] " + ", ".join(bits) + " - live, Ctrl+C to stop ...", BRAND_DIM))
        sys.stdout.flush()

    def render_final(data):
        text = decode_pcap_text(data)
        total, vlans = parse_vlans(text)
        seen = arp_ips(text)
        dhcp, ssdp = passive_findings(data)
        mdns = mdns_names_from_text(text)
        conflicts = arp_conflicts(seen)
        clear()
        print()
        show_neighbors(neighbors(data))
        show_passive(dhcp, mdns, ssdp, conflicts)
        banner(f"VLAN TAGS ({total} frame(s) seen)")
        if not vlans:
            print("└── no 802.1Q tags seen (normal on an access port)")
        for i, (vid, v) in enumerate(sorted(vlans.items())):
            last = i == len(vlans) - 1
            print(f"{'└──' if last else '├──'} {paint(f'VLAN {vid}', GOOD)}: {v['frames']} frame(s), "
                  f"{len(v['macs'])} source MAC(s)")
            for mac in sorted(v["macs"]):
                if (vid, mac) in seen:
                    where = ", ".join(sorted(seen[vid, mac])) + "  (ARP)"
                elif mac in known:
                    where = known[mac] + "  (saved scan)"
                else:
                    where = "IP unknown"
                print(f"{'    ' if last else '│   '}    {mac}  {where}  {names.get(mac, '')}".rstrip())

    banner(f"LISTENING ON {iface}")
    print(f"[*] Capturing for {seconds}s (Ctrl+C to stop early) ..." if seconds
          else "[*] Capturing until Ctrl+C ...")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(["tcpdump", "-i", iface, "-U", "-w", "-"], stdout=out, stderr=err)
        last_draw = start
        try:
            while True:
                now = time.monotonic()
                if seconds and now - start >= seconds:
                    proc.terminate()
                    proc.wait()
                    break
                try:
                    proc.wait(timeout=0.3)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    # tcpdump exited on its own before our window/Ctrl+C - treat as a real failure
                    err.seek(0)
                    sys.exit(f"tcpdump failed: {err.read().decode(errors='replace').strip()}")
                if now - last_draw >= LISTEN_REFRESH_SECS:
                    out.seek(0)
                    tick(out.read())
                    last_draw = now
        except KeyboardInterrupt:
            proc.terminate()
            proc.wait()
        out.seek(0)
        data = out.read()
    render_final(data)


def csv_safe(v):
    return "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) else v


def scan_label(a):
    """A short tag for which 'Scan - ...' menu option produced this run, folded into the saved
    filename (e.g. scan-verbose-20261219-150500.json) so it's clear at a glance what was run.
    Checked in most-specific-first order, since item 4 (All Ports) also sets --versions."""
    if a.discover_only:
        return "icmp"
    if a.ports == "1-65535":
        return "all-ports"
    if a.versions:
        return "verbose"
    return "common"


def save(results, outdir, a):
    outdir.mkdir(parents=True, exist_ok=True)
    stem = outdir / f"scan-{scan_label(a)}-{datetime.now():%Y%m%d-%H%M%S}"
    previous = sorted_scan_files(outdir)
    Path(f"{stem}.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with open(f"{stem}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["subnet", "ip", "hostname", "mac", "vendor", "os", "port", "proto", "service", "version"])
        for net, hosts in results.items():
            for h in hosts.values():
                for p in h["ports"] or [{}]:
                    row = [net, h["ip"], h["hostname"], h["mac"], h["vendor"], h["os"],
                           p.get("port", ""), p.get("proto", ""), p.get("service", ""), p.get("version", "")]
                    w.writerow([csv_safe(v) for v in row])
    banner("RESULTS SAVED")
    print(f"[+] {stem}.json and {stem}.csv")
    if previous:
        report_changes(json.loads(previous[-1].read_text(encoding="utf-8")), results)


def report_changes(old, new):
    """Compare with the last run, only for subnets present in both."""
    lines = []
    for net in old.keys() & new.keys():
        before, after = old[net], new[net]
        lines += [(GOOD, f"  + new device  {ip}") for ip in after.keys() - before.keys()]
        lines += [(ALERT, f"  - gone        {ip}") for ip in before.keys() - after.keys()]
        for ip in after.keys() & before.keys():
            covered = after[ip].get("scanned")
            if not covered or before[ip].get("scanned") != covered:
                continue
            a = {f"{p['port']}/{p['proto']}" for p in before[ip]["ports"]}
            b = {f"{p['port']}/{p['proto']}" for p in after[ip]["ports"]}
            lines += [(GOOD, f"  + {ip} opened {p}") for p in b - a]
            lines += [(ALERT, f"  - {ip} closed {p}") for p in a - b]
    if lines:
        banner("CHANGES SINCE LAST SCAN")
        for color, line in sorted(lines, key=lambda t: t[1]):
            print(paint(line, color))


def ask(prompt, default=""):
    hint = f" [{default}]" if default else ""
    return input(f"{prompt}{hint}: ").strip() or default


def run_self(args):
    """Run one action in a child process so errors or Ctrl+C come back to the menu."""
    proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), *args])
    while True:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            pass  # the child gets Ctrl+C too and finishes up itself


def menu():
    try:
        nets = detect_subnets(False, 22)
    except SystemExit:
        nets = {}
    iface = next((m["interface"] for m in nets.values()), "eth0")
    host_ips = real_nic_addrs()
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Start with sudo to get MAC addresses and to listen for VLANs.")
    # (key, mode, group, category, desc). mode is "active" (touches the wire/host - probes,
    # connects, sends packets) or "passive" (reads local state or only listens); shown as its
    # own column so it's never ambiguous which is which. group drives the section headers below -
    # Security is kept together and called out, since this tool is as much an active opsec/
    # pentest-lite kit as it is a "what's on my network" one.
    items = [
        ("1", "active", "Scan & Discovery", "Scan - ICMP", "quick sweep (subnets)"),
        ("2", "active", "Scan & Discovery", "Scan - Common", "common ports (~100, fast)"),
        ("3", "active", "Scan & Discovery", "Scan - Verbose", "ports + versions (slower)"),
        ("4", "active", "Scan & Discovery", "Scan - All Ports", "one host, all 65535 ports"),
        ("5", "active", "Scan & Discovery", "Scan - Single Port", "quick check if one host:port is open"),
        ("6", "active", "Scan & Discovery", "SNMP - Discover", "devices with 161/162 open"),
        ("7", "active", "Scan & Discovery", "SNMP - Walk", "walk device(s) (choose community/version)"),
        ("8", "active", "Scan & Discovery", "SNMP - Sweep", "sweep subnet (test one community string)"),
        ("9", "passive", "Network & Passive Recon", "Network - LAN Recon", "recon (VLAN/DHCP/ARP/mDNS, no packets sent)"),
        ("10", "passive", "Network & Passive Recon", "Network - ARP", "this host's ARP cache (device + vendor, no scanning)"),
        ("11", "passive", "Network & Passive Recon", "Network - Capture", "save raw packets to a .pcap file (optional BPF filter)"),
        ("12", "passive", "Network & Passive Recon", "Network - Watch/Listen", "live scrolling packet feed, notable ports highlighted"),
        ("13", "passive", "Network & Passive Recon", "Network - Honeypot", "alert on any traffic to an unused canary IP"),
        ("14", "passive", "Network & Passive Recon", "Network - Top Traffic", "live tally of bytes sent/received per host"),
        ("15", "passive", "Network & Passive Recon", "Network - Local Interfaces", "this host's own interfaces + routing table"),
        ("16", "passive", "Network & Passive Recon", "Network - Local Ports", "this host's own listening ports + active connections"),
        ("17", "passive", "Network & Passive Recon", "Network - Multicast/Broadcast", "live counter for storms/noisy traffic"),
        ("18", "passive", "Network & Passive Recon", "Network - Protocol Statistics", "tally traffic by protocol/port over a capture window"),
        ("19", "passive", "Network & Passive Recon", "Network - Connection Monitor", "track active connections"),
        ("20", "active", "Network & Passive Recon", "Network - Ping Health", "loss %, min/avg/max/jitter over N pings"),
        ("21", "active", "Network & Passive Recon", "Network - Tracert", "traceroute to one host"),
        ("22", "active", "Network & Passive Recon", "Network - Gateway/DNS/DHCP",
         "default gateway + DNS resolution + which DHCP server(s) answer"),
        ("23", "active", "Network & Passive Recon", "Network - WiFi Scan", "nearby SSIDs/signal/security, flags possible rogue APs"),
        ("24", "active", "Network & Passive Recon", "Network - MTU Test", "find path MTU to a host; flags fragmentation issues"),
        ("25", "active", "Network & Passive Recon", "Network - DNS Lookup", "A, AAAA, MX, TXT, NS, CNAME"),
        ("26", "active", "Network & Passive Recon", "Network - Bandwidth Test", "measure upload/download throughput (LAN or WAN)"),
        ("27", "active", "Network & Passive Recon", "Network - SMTP Check", "banner-grab mail ports 25/465/587, checks STARTTLS"),
        ("28", "passive", "Security", "Security - Local Port Audit", "flag potentially unnecessary exposed services on this host"),
        ("29", "passive", "Security", "Security - Local Firewall Audit", "review local firewall rules"),
        ("30", "active", "Security", "Security - DB Auth", "check if Redis/Mongo/ES/Postgres/MySQL answer with no auth"),
        ("31", "active", "Security", "Security - Default Creds", "ssh/ftp/http/redis/weblogin default logins (opt-in)"),
        ("32", "active", "Security", "Security - SSH Audit", "review local SSH configuration and algorithms"),
        ("33", "active", "Security", "Security - GEO IP Block Test", "ping servers in different regions (allowed/blocked, latency)"),
        ("34", "active", "Security", "Security - System Hardening", "check common security configuration weaknesses on this host"),
        ("35", "passive", "Reports", "Report - Exposure Audit", "consolidated risky-findings report across saved scans"),
        ("36", "passive", "Reports", "Report - Inventory", "every known host: label, vendor, OS, ports, last seen"),
        ("37", "active", "Reports", "Report - Full Report",
         "runs scan/SNMP/passive/ARP/top traffic/ping/gateway/MTU/interfaces/ports/multicast in sequence, saves to file"),
        ("38", "passive", "Labels", "Label - Add", "name unlabeled devices"),
        ("39", "passive", "Labels", "Label - Edit/Remove", "edit or remove one label"),
        ("q", "", "", "", "Quit"),
    ]
    GROUP_NOTE = {
        "Security": "opt-in - sends real login/auth attempts; only point this at hosts you own "
                    "or are authorized to test",
    }
    cat_w = max(len(category) for _, _, _, category, _ in items if category) + 2
    while True:
        print(paint("    .     *       '       +       .     *   ", BRAND_FAINT))
        print(paint("""
 ██╗      █████╗ ███╗   ██╗███╗   ███╗ █████╗ ██████╗
 ██║     ██╔══██╗████╗  ██║████╗ ████║██╔══██╗██╔══██╗
 ██║     ███████║██╔██╗ ██║██╔████╔██║███████║██████╔╝
 ██║     ██╔══██║██║╚██╗██║██║╚██╔╝██║██╔══██║██╔═══╝
 ███████╗██║  ██║██║ ╚████║██║ ╚═╝ ██║██║  ██║██║
 ╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝""", BRAND))
        print(paint("    *     '       +       .       *     '   ", BRAND_FAINT))
        for net, m in nets.items():
            print(f"    {m['interface']}: {net}")
        for name, addr in host_ips:
            print(paint(f"    {name}: {addr}", BRAND_FAINT))
        print()
        prev_group = None
        for key, mode, group, category, desc in items:
            if group and group != prev_group:
                header_color = ALERT if group == "Security" else NEUTRAL_BOLD
                print(paint(f"\n  {group.upper()}", header_color))
                if group in GROUP_NOTE:
                    print(paint(f"  ({GROUP_NOTE[group]})", WARN))
                prev_group = group
            if not category:
                print(f"  {paint(f'// {key:>2}', BRAND_FAINT)} {desc}")
                continue
            mode_tag = paint(f"{mode.upper():<7}", WARN if mode == "active" else GOOD)
            cat_color = ALERT if group == "Security" else BRAND
            tag = paint(f"{category:<{cat_w}}", cat_color) + " -- "
            print(f"  {paint(f'// {key:>2}', BRAND_FAINT)} {mode_tag} {tag}{desc}")
        try:
            choice = ask("Choose").lower()
            if choice == "q":
                return
            if choice in ("1", "2", "3"):
                target = ask("Subnet, e.g. 10.0.0.0/27 (Enter = auto-detect)")
                args = ["-s", target] if target else []
                args += {"1": ["--discover-only"], "2": ["--top", "100"], "3": ["--versions"]}[choice]
            elif choice == "4":
                host = ask("Host IP")
                if not host:
                    continue
                args = ["-s", host, "-p", "1-65535", "--versions", "--host-timeout", "30m"]
            elif choice == "5":
                port_check_menu()
                continue
            elif choice == "6":
                snmp_discover_menu(nets, SCANS_DIR)
                continue
            elif choice == "7":
                snmp_walk_menu(SCANS_DIR)
                continue
            elif choice == "8":
                snmp_sweep_menu(nets, SCANS_DIR)
                continue
            elif choice == "9":
                args = ["--listen", ask("Interface", iface), "--seconds", ask("Seconds", "90")]
            elif choice == "10":
                show_arp_table(SCANS_DIR)
                continue
            elif choice == "11":
                args = packet_capture_menu(iface, SCANS_DIR)
            elif choice == "12":
                watch_iface = ask("Interface", iface)
                watch_bpf = ask(BPF_FILTER_EXAMPLES + "(Enter = everything)")
                args = ["--watch", watch_iface]
                if watch_bpf:
                    args += ["--bpf", watch_bpf]
            elif choice == "13":
                canary = ask("Canary IP (must be genuinely unused on this network)")
                if not canary:
                    continue
                honeypot_iface = ask("Interface", iface)
                args = ["--honeypot", canary, "--iface", honeypot_iface]
            elif choice == "14":
                talk_iface = ask("Interface", iface)
                talk_bpf = ask(BPF_FILTER_EXAMPLES + "(Enter = everything)")
                talk_secs = ask("Seconds (Enter = until Ctrl+C)", "0")
                args = ["--top-traffic", talk_iface, "--seconds",
                        talk_secs.strip() if talk_secs.strip().isdigit() else "0"]
                if talk_bpf:
                    args += ["--bpf", talk_bpf]
            elif choice == "15":
                show_local_interfaces()
                continue
            elif choice == "16":
                show_local_ports()
                continue
            elif choice == "17":
                mcast_iface = ask("Interface", iface)
                mcast_secs = ask("Seconds (Enter = until Ctrl+C)", "0")
                args = ["--mcast-watch", mcast_iface, "--seconds",
                        mcast_secs.strip() if mcast_secs.strip().isdigit() else "0"]
            elif choice == "18":
                proto_iface = ask("Interface", iface)
                proto_bpf = ask(BPF_FILTER_EXAMPLES + "(Enter = everything)")
                proto_secs = ask("Seconds (default 60, Enter = default, 0 = until Ctrl+C)", "60")
                args = ["--protocol-stats", proto_iface, "--seconds",
                        proto_secs.strip() if proto_secs.strip().isdigit() else "60"]
                if proto_bpf:
                    args += ["--bpf", proto_bpf]
            elif choice == "19":
                conn_secs = ask("Seconds (Enter = until Ctrl+C)", "0")
                args = ["--conn-monitor", "--seconds",
                        conn_secs.strip() if conn_secs.strip().isdigit() else "0"]
            elif choice == "20":
                args = ping_health_menu(SCANS_DIR)
                if not args:
                    continue
            elif choice == "21":
                host = ask("Target host or IP")
                if not host:
                    continue
                probe_mode = ask("Probe mode: icmp/udp/tcp", "udp").lower()
                if probe_mode not in ("icmp", "udp", "tcp"):
                    probe_mode = "udp"
                args = ["--traceroute", host, "--tr-mode", probe_mode]
                if probe_mode == "tcp":
                    port = ask("TCP port to probe", "80")
                    args += ["--tr-port", port if port.strip().isdigit() else "80"]
                if ask("Resolve hostnames along the way? (slower) y/N", "n").lower().startswith("y"):
                    args.append("--tr-dns")
            elif choice == "22":
                check_gateway_dns(ask("Interface", iface))
                continue
            elif choice == "23":
                run_wifi_scan()
                continue
            elif choice == "24":
                default_gw, _ = default_gateway()
                mtu_host = ask("Target host or IP", default_gw or "")
                if not mtu_host:
                    continue
                show_mtu_test(mtu_host)
                continue
            elif choice == "25":
                domain = ask("Domain")
                if not domain:
                    continue
                show_dns_lookup(domain)
                continue
            elif choice == "26":
                bandwidth_test_menu()
                continue
            elif choice == "27":
                smtp_args = smtp_check_menu()
                if not smtp_args:
                    continue
                args = smtp_args
            elif choice == "28":
                local_port_audit()
                continue
            elif choice == "29":
                local_firewall_audit()
                continue
            elif choice == "30":
                db_check_menu()
                continue
            elif choice == "31":
                default_cred_menu()
                continue
            elif choice == "32":
                local_ssh_audit()
                continue
            elif choice == "33":
                geoip_block_test()
                continue
            elif choice == "34":
                system_hardening_check()
                continue
            elif choice == "35":
                exposure_audit(SCANS_DIR)
                continue
            elif choice == "36":
                show_inventory(SCANS_DIR)
                continue
            elif choice == "37":
                full_report_menu(nets, iface, SCANS_DIR)
                continue
            elif choice == "38":
                name_devices(SCANS_DIR)
                continue
            elif choice == "39":
                mac = ask("MAC address").lower()
                if MAC_RE.fullmatch(mac):
                    save_name(mac, clean(ask("New label (Enter = remove)")))
                else:
                    print("That isn't a MAC address (aa:bb:cc:dd:ee:ff).")
                continue
            else:
                print("Pick 1-39 or q.")
                continue
            run_self(args)
        except (KeyboardInterrupt, EOFError):
            print()
            return


def check_deps():
    """Every external binary (and the one Python package) this script ever shells out to,
    checked once up front so a missing tool shows up here instead of as a surprise mid-feature.
    REQUIRED: core scanning/recon tools used by several menu items, or with no fallback of their
    own - worth fixing before you rely on this tool. OPTIONAL: only gates one specific feature
    (named below) that already degrades gracefully (a fallback, or a clear "not found" message
    from that feature itself) - fine to leave as-is if you don't need that one thing. Each missing
    tool is still called out by name; the apt package(s) to fix all of them are rolled into one
    install command at the end instead of being repeated on every line."""
    required = []  # (display name, apt package)
    if not shutil.which("nmap"):
        required.append(("nmap", "nmap"))
    if not shutil.which("tcpdump"):
        required.append(("tcpdump", "tcpdump"))
    if not shutil.which("ip"):
        required.append(("ip", "iproute2"))
    if not shutil.which("ss"):
        required.append(("ss", "iproute2"))
    if not shutil.which("ping"):
        required.append(("ping", "iputils-ping"))
    if not shutil.which("openssl"):
        required.append(("openssl", "openssl"))
    if not (shutil.which("snmpget") and shutil.which("snmpwalk")):
        required.append(("snmpget/snmpwalk", "snmp"))
    if not (shutil.which("traceroute") or shutil.which("tracepath")):
        required.append(("traceroute/tracepath", "traceroute"))
    if not shutil.which("dig"):
        required.append(("dig", "dnsutils"))
    if not shutil.which("curl"):
        required.append(("curl", "curl"))
    if not shutil.which("iperf3"):
        required.append(("iperf3", "iperf3"))
    try:
        import psutil  # noqa: F401
    except ImportError:
        required.append(("psutil", "python3-psutil"))

    optional = []  # (display name, what it's for, apt package)
    if not shutil.which("dd"):
        optional.append(("dd", "Bandwidth Test (WAN upload) - should already ship with coreutils", "coreutils"))
    if not any(shutil.which(t) for t in ("ufw", "nft", "iptables")):
        optional.append(("ufw/nft/iptables", "Local Firewall Audit - at least one is needed to read any rules", "ufw"))
    if not (shutil.which("nmcli") or shutil.which("iw")):
        optional.append(("nmcli/iw", "WiFi Scan", "network-manager"))
    if not shutil.which("sysctl"):
        optional.append(("sysctl", "System Hardening - should already ship with procps", "procps"))
    if not shutil.which("uname"):
        optional.append(("uname", "System Hardening (kernel version display) - should already ship with coreutils",
                          "coreutils"))
    if not (shutil.which("aa-status") or shutil.which("getenforce")):
        optional.append(("aa-status/getenforce", "System Hardening (AppArmor/SELinux check) - "
                          "normal to be missing if this distro uses neither", "apparmor-utils"))

    for name, _pkg in required:
        print(paint(f"[!] {name} not found", WARN))
    for name, feature, _pkg in optional:
        print(paint(f"[*] {name} not found (optional, for {feature})", MUTED))
    if not required and not optional:
        print(paint("[+] All dependencies found.", GOOD_BRIGHT))
        return
    if not required:
        print(paint("[+] All required dependencies found.", GOOD_BRIGHT))
    packages = list(dict.fromkeys([pkg for _, pkg in required] + [pkg for *_, pkg in optional]))
    print(paint(f"[*] Install everything above with: sudo apt install -y {' '.join(packages)}", MUTED))


def clear_screen():
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="")


def main():
    if os.environ.get(REPORT_FILE_ENV):
        install_report_tee(os.environ[REPORT_FILE_ENV])
    clear_screen()
    check_deps()
    ap = argparse.ArgumentParser(description="Map local subnets, devices and open ports.")
    ap.add_argument("-s", "--subnet", action="append", help="CIDR to scan (repeatable); default: auto-detect")
    ap.add_argument("--list", action="store_true", help="show detected subnets and exit")
    ap.add_argument("--discover-only", action="store_true", help="find devices, skip port scan")
    ap.add_argument("-p", "--ports", help="e.g. 22,80,443 or 1-65535")
    ap.add_argument("--top", type=int, default=100, help="scan the N most common ports (default 100)")
    ap.add_argument("--versions", action="store_true", help="identify service versions")
    ap.add_argument("--os", action="store_true", help="guess operating systems (needs root)")
    ap.add_argument("--udp", action="store_true", help="also scan UDP (slow, needs root)")
    ap.add_argument("-T", "--timing", type=int, choices=range(0, 6), default=3, help="nmap timing (default 3)")
    ap.add_argument("--host-timeout", default="5m", help="give up on a host after this long (default 5m)")
    ap.add_argument("--max-prefix", type=int, default=22, help="narrow bigger auto-detected nets to this (default 22)")
    ap.add_argument("--include-virtual", action="store_true", help="include Docker/VM/VPN interfaces")
    ap.add_argument("-o", "--outdir", type=Path, default=SCANS_DIR)
    ap.add_argument("--listen", metavar="IFACE", help="passively watch IFACE for VLAN tags (needs root)")
    ap.add_argument("--seconds", type=int, default=60, help="how long to listen/capture (default 60; 0 = until Ctrl+C)")
    ap.add_argument("--traceroute", metavar="HOST", help="traceroute to HOST and exit")
    ap.add_argument("--tr-mode", choices=["icmp", "udp", "tcp"], default="udp",
                     help="--traceroute probe type (default udp)")
    ap.add_argument("--tr-port", type=int, default=80, help="--traceroute TCP port when --tr-mode tcp (default 80)")
    ap.add_argument("--tr-dns", action="store_true", help="--traceroute: resolve hop hostnames (slower)")
    ap.add_argument("--capture", action="store_true", help="save a packet capture to a .pcap file")
    ap.add_argument("--iface", help="interface for --capture/--honeypot (default: auto-detected)")
    ap.add_argument("--bpf", default="",
                     help="BPF filter for --capture/--watch/--top-traffic (default: everything); "
                          "stack shorthand with ';', e.g. 'host 10.0.0.15;no ssh,https;no port 9999'")
    ap.add_argument("--watch", metavar="IFACE",
                     help="live scrolling packet feed on IFACE, notable ports highlighted (needs root)")
    ap.add_argument("--arp", action="store_true", help="show this host's ARP cache and exit")
    ap.add_argument("--port-check", metavar="HOST", help="check if --check-ports are open on HOST and exit")
    ap.add_argument("--check-ports", default="80", help="comma-separated ports for --port-check (default 80)")
    ap.add_argument("--ping-health", action="store_true", help="ping stats for --hosts and exit")
    ap.add_argument("--hosts", default="", help="comma-separated hosts for --ping-health "
                                                 "(default: every host from the last scan)")
    ap.add_argument("--count", type=int, default=5, help="--ping-health: pings per host (default 5)")
    ap.add_argument("--exposure-audit", action="store_true",
                     help="consolidated risky-findings report across saved scans, and exit")
    ap.add_argument("--db-check", metavar="HOST", help="check if --db-ports answer with no auth on HOST")
    ap.add_argument("--db-ports", default="6379,27017,9200,5432,3306",
                     help="comma-separated ports for --db-check (default Redis/MongoDB/"
                          "Elasticsearch/PostgreSQL/MySQL-MariaDB)")
    ap.add_argument("--honeypot", metavar="CANARY_IP",
                     help="alert on any traffic to/from this unused IP (needs root)")
    ap.add_argument("--wifi-scan", action="store_true", help="scan for nearby WiFi networks and exit")
    ap.add_argument("--inventory", action="store_true",
                     help="every known host across all saved scans: label/vendor/OS/ports/last-seen")
    ap.add_argument("--gateway-check", action="store_true",
                     help="sanity-check the default gateway and configured DNS servers, and exit")
    ap.add_argument("--top-traffic", metavar="IFACE", help="live tally of bytes sent/received per host")
    ap.add_argument("--mtu-test", metavar="HOST", help="find the path MTU to HOST (DF-set pings) and exit")
    ap.add_argument("--interfaces", action="store_true",
                     help="this host's own interfaces + routing table, and exit")
    ap.add_argument("--local-ports", action="store_true",
                     help="this host's own listening ports + active connections, and exit")
    ap.add_argument("--mcast-watch", metavar="IFACE",
                     help="live counter for broadcast/multicast storms on IFACE (no .pcap saved)")
    ap.add_argument("--smtp-check", metavar="HOST", help="banner-grab mail ports on HOST and exit")
    ap.add_argument("--smtp-ports", default="25,465,587",
                     help="comma-separated ports for --smtp-check (default 25,465,587)")
    ap.add_argument("--protocol-stats", metavar="IFACE",
                     help="live tally of traffic by protocol/port on IFACE over --seconds (default 60)")
    ap.add_argument("--conn-monitor", action="store_true", help="live view of active connections")
    ap.add_argument("--dns-lookup", metavar="DOMAIN", help="A/AAAA/MX/TXT/NS/CNAME lookups and exit")
    ap.add_argument("--bandwidth-test", choices=("lan", "wan"), help="upload/download throughput test")
    ap.add_argument("--bw-server", metavar="HOST", help="iperf3 server IP for --bandwidth-test lan")
    ap.add_argument("--bw-size-mb", type=int, default=25, help="test size in MB for --bandwidth-test wan (default 25)")
    ap.add_argument("--port-audit", action="store_true",
                     help="flag potentially unnecessary exposed services on this host, and exit")
    ap.add_argument("--firewall-audit", action="store_true", help="review local firewall rules, and exit")
    ap.add_argument("--ssh-audit", action="store_true",
                     help="review local SSH configuration and algorithms, and exit")
    ap.add_argument("--geoip-test", action="store_true",
                     help="ping servers in different regions, showing allowed/blocked and latency, and exit")
    ap.add_argument("--hardening-check", action="store_true",
                     help="check common security configuration weaknesses on this host, and exit")
    if len(sys.argv) == 1:
        return menu()
    a = ap.parse_args()
    if a.listen:
        return listen(a.listen, a.seconds, a.outdir)
    if a.traceroute:
        return traceroute_live(a.traceroute, mode=a.tr_mode, port=a.tr_port, resolve_dns=a.tr_dns)
    if a.capture:
        return packet_capture(a.iface or default_interface(), a.bpf, a.seconds, a.outdir)
    if a.watch:
        return live_watch(a.watch, a.outdir, a.bpf)
    if a.arp:
        return show_arp_table(a.outdir)
    if a.port_check:
        ports = [int(p) for p in a.check_ports.split(",") if p.strip().isdigit()]
        return show_port_check(a.port_check, ports)
    if a.ping_health:
        ips = [h.strip() for h in a.hosts.split(",") if h.strip()] or list(last_scan_hosts(a.outdir).keys())
        if not ips:
            sys.exit("No hosts given and no saved scan to pull them from.")
        return show_ping_health(ips, a.outdir, count=a.count)
    if a.exposure_audit:
        return exposure_audit(a.outdir)
    if a.db_check:
        ports = [int(p) for p in a.db_ports.split(",") if p.strip().isdigit()]
        return show_db_auth_check(a.db_check, ports)
    if a.honeypot:
        return honeypot_watch(a.iface or default_interface(), a.honeypot, a.bpf)
    if a.wifi_scan:
        return run_wifi_scan()
    if a.inventory:
        return show_inventory(a.outdir)
    if a.gateway_check:
        return check_gateway_dns(a.iface or default_interface())
    if a.top_traffic:
        return top_traffic_watch(a.top_traffic, a.bpf, a.seconds, a.outdir)
    if a.mtu_test:
        return show_mtu_test(a.mtu_test)
    if a.interfaces:
        return show_local_interfaces()
    if a.local_ports:
        return show_local_ports(a.outdir)
    if a.mcast_watch:
        return multicast_broadcast_watch(a.mcast_watch, a.seconds)
    if a.smtp_check:
        ports = [int(p) for p in a.smtp_ports.split(",") if p.strip().isdigit()] or list(SMTP_PORTS)
        return show_smtp_check(a.smtp_check, ports)
    if a.protocol_stats:
        return protocol_traffic_stats(a.protocol_stats, a.bpf, a.seconds, a.outdir)
    if a.conn_monitor:
        return connection_monitor_watch(a.seconds, outdir=a.outdir)
    if a.dns_lookup:
        return show_dns_lookup(a.dns_lookup)
    if a.bandwidth_test == "lan":
        if not a.bw_server:
            sys.exit("--bandwidth-test lan needs --bw-server HOST")
        up, down = bandwidth_test_lan(a.bw_server)
        print(f"Upload: {f'{up:.1f} Mbps' if up else 'failed'}   "
              f"Download: {f'{down:.1f} Mbps' if down else 'failed'}")
        return
    if a.bandwidth_test == "wan":
        down, up = bandwidth_test_wan(a.bw_size_mb)
        print(f"Download: {f'{down:.1f} Mbps' if down else 'failed'}   "
              f"Upload: {f'{up:.1f} Mbps' if up else 'failed'}")
        return
    if a.port_audit:
        return local_port_audit()
    if a.firewall_audit:
        return local_firewall_audit()
    if a.ssh_audit:
        return local_ssh_audit()
    if a.geoip_test:
        return geoip_block_test()
    if a.hardening_check:
        return system_hardening_check()

    privileged = hasattr(os, "geteuid") and os.geteuid() == 0
    if os.name == "nt":
        import ctypes
        privileged = bool(ctypes.windll.shell32.IsUserAnAdmin())

    if a.subnet:
        nets = {}
        for s in a.subnet:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError as e:
                ap.error(str(e))
            if net.version != 4 or not is_private(net):
                ap.error(f"{s}: only private IPv4 ranges are allowed")
            nets[net] = {"interface": "(manual)", "local_ip": "", "note": ""}
    else:
        nets = detect_subnets(a.include_virtual, a.max_prefix)
    if not nets:
        sys.exit("No private subnets found. Try --include-virtual or --subnet.")

    banner("SUBNETS")
    for net, m in nets.items():
        print(f"  {str(net):<20} {m['interface']:<14} {m['local_ip']:<16} {m['note']}")
    if a.list:
        return
    if not shutil.which("nmap"):
        sys.exit("nmap not found. Install: apt install nmap | brew install nmap | https://nmap.org/download")
    if (a.os or a.udp) and not privileged:
        sys.exit("--os and --udp need sudo / Administrator.")
    if not privileged:
        print("[!] Not running as root: MACs/vendors will be missing and discovery is less reliable.")

    results = {}
    try:
        for net in nets:
            results[str(net)] = scan(net, a, privileged)
            show(net, results[str(net)])
    except KeyboardInterrupt:
        print("\n[!] Interrupted; saving completed subnets.")
    if results:
        save(results, a.outdir, a)


if __name__ == "__main__":
    main()
