"""Table des ports courants -> nom du service.

On garde une table locale (plutôt que socket.getservbyport) pour avoir un
résultat identique sous Linux, macOS et Windows.
"""

COMMON_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 69: "tftp", 80: "http", 110: "pop3",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 514: "syslog", 548: "afp",
    587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    1883: "mqtt", 2049: "nfs", 2375: "docker", 3000: "grafana",
    3306: "mysql", 3389: "rdp", 5000: "upnp/flask", 5432: "postgresql",
    5900: "vnc", 5985: "winrm", 6379: "redis", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "portainer", 9090: "prometheus", 9100: "node-exporter",
    9200: "elasticsearch", 10050: "zabbix-agent", 10051: "zabbix-server",
    27017: "mongodb",
}

# Ports considérés comme "à risque" s'ils sont exposés : utile pour le rapport.
RISKY_PORTS = {
    21: "FTP transmet les identifiants en clair",
    23: "Telnet transmet tout en clair, préférer SSH",
    135: "MSRPC souvent ciblé par des vers",
    139: "NetBIOS expose des infos sur la machine",
    445: "SMB : cible classique (EternalBlue, ransomware)",
    2375: "API Docker sans TLS = prise de contrôle de l'hôte",
    3389: "RDP exposé : cible de brute force",
    5900: "VNC souvent sans chiffrement fort",
    6379: "Redis souvent sans authentification",
    9200: "Elasticsearch souvent sans authentification",
    27017: "MongoDB souvent sans authentification",
}

TOP_PORTS = sorted(COMMON_PORTS)


def service_name(port: int) -> str:
    return COMMON_PORTS.get(port, "inconnu")


def parse_ports(spec: str) -> list[int]:
    """Transforme "22,80,8000-8010" ou "top" en liste triée de ports."""
    if spec.strip().lower() == "top":
        return list(TOP_PORTS)
    ports: set[int] = set()
    for raw in spec.split(","):
        part = raw.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports hors plage 1-65535 : {bad[:5]}")
    return sorted(ports)
