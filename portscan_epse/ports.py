import re
from pathlib import Path

COMMON_PORTS_100 = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80,
    110, 111, 119, 123, 135, 137, 138, 139, 143, 161,
    162, 389, 443, 445, 465, 514, 587, 636, 873, 902,
    990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049,
    2082, 2083, 2181, 2375, 2376, 2483, 2484, 2500, 3000, 3128,
    3306, 3389, 3690, 4000, 4040, 4369, 4433, 4444, 4500, 4567,
    4569, 5000, 5432, 5672, 5900, 5985, 5986, 6060, 6379, 6443,
    6667, 7001, 7002, 7070, 7180, 8000, 8008, 8080, 8081, 8086,
    8088, 8090, 8091, 8443, 8888, 9000, 9090, 9200, 9300, 9418,
    9443, 10000, 11211, 15672, 27017, 27018, 27019, 28017, 50000, 50070,
]

ICS_PORTS = [
    102,    # ISO-TSAP (often used by industrial stacks)
    502,    # Modbus/TCP (MBAP)
    19998,  # IEC 60870-5-104 secure
    19999,  # DNP secure
    20000,  # DNP
    2221,   # EtherNet/IP over TLS/DTLS
    2222,   # EtherNet/IP I/O
    2404,   # IEC 60870-5-104
    44818,  # EtherNet/IP messaging
    4840,   # OPC UA (TCP/UDP)
    4843,   # OPC UA over TLS
    47808,  # BACnet
]

KNOWN_SERVICES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    587: "smtp-submission",
    636: "ldaps",
    873: "rsync",
    902: "vmware-authd",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    2376: "docker-ssl",
    2483: "oracle",
    2484: "oracle-ssl",
    3000: "http-alt",
    3128: "http-proxy",
    3306: "mysql",
    3389: "rdp",
    3690: "svn",
    4000: "http-alt",
    4040: "spark-ui",
    4369: "epmd",
    4433: "https-alt",
    4444: "http-alt",
    4500: "ipsec-nat-t",
    4567: "redis-cluster",
    4569: "asterisk",
    5000: "http-alt",
    5432: "postgres",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-ssl",
    6060: "http-alt",
    6379: "redis",
    6443: "k8s-api",
    6667: "irc",
    7001: "weblogic",
    7002: "weblogic-ssl",
    7070: "http-alt",
    7180: "hp-openview",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-alt",
    8081: "http-alt",
    8086: "influxdb",
    8088: "http-alt",
    8090: "http-alt",
    8091: "couchbase",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9090: "http-alt",
    9200: "elasticsearch",
    9300: "elasticsearch-node",
    9418: "git",
    9443: "https-alt",
    10000: "webmin",
    11211: "memcached",
    15672: "rabbitmq",
    27017: "mongodb",
    27018: "mongodb",
    27019: "mongodb",
    28017: "mongodb",
    102: "iso-tsap",
    502: "modbus",
    19998: "iec-104-sec",
    19999: "dnp-sec",
    20000: "dnp",
    2221: "ethernet-ip-s",
    2222: "ethernet-ip-io",
    2404: "iec-104",
    44818: "ethernet-ip",
    4840: "opcua",
    4843: "opcua-tls",
    47808: "bacnet",
}

_RANGE_RE = re.compile(r"^(\d{1,5})\s*-\s*(\d{1,5})$")


def _load_ports_from_file(path: str) -> list[int]:
    ports: list[int] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ports.extend(parse_ports(line))
    return ports


def parse_ports(spec: str) -> list[int]:
    if not spec:
        raise ValueError("port spec is empty")

    ports: set[int] = set()
    parts = [p.strip() for p in spec.split(",") if p.strip()]

    for part in parts:
        part_lower = part.lower()
        if part_lower in {"top100", "common", "top"}:
            ports.update(COMMON_PORTS_100)
            continue
        if part_lower in {"ics", "scada", "ot"}:
            ports.update(ICS_PORTS)
            continue
        if part_lower.startswith("@"):
            file_ports = _load_ports_from_file(part[1:])
            ports.update(file_ports)
            continue

        match = _RANGE_RE.match(part_lower)
        if match:
            start = int(match.group(1))
            end = int(match.group(2))
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                _validate_port(p)
                ports.add(p)
            continue

        if part_lower.isdigit():
            p = int(part_lower)
            _validate_port(p)
            ports.add(p)
            continue

        raise ValueError(f"invalid port token: {part}")

    return sorted(ports)


def _validate_port(port: int) -> None:
    if port < 1 or port > 65535:
        raise ValueError(f"port out of range: {port}")


def service_for_port(port: int) -> str | None:
    return KNOWN_SERVICES.get(port)
