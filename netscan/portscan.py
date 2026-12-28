"""Scan de ports TCP par "connect scan" + récupération de bannière.

Le connect scan ouvre une vraie connexion TCP (3-way handshake complet).
Avantage : pas besoin de droits root. Inconvénient : plus visible dans les
logs qu'un SYN scan (celui de nmap -sS).
"""

from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from netscan.services import RISKY_PORTS, service_name

# Requêtes envoyées aux services qui ne parlent pas en premier (ex: HTTP).
PROBES = {
    80: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8888: b"HEAD / HTTP/1.0\r\n\r\n",
    3000: b"HEAD / HTTP/1.0\r\n\r\n",
    9090: b"HEAD / HTTP/1.0\r\n\r\n",
}


@dataclass
class PortResult:
    port: int
    state: str               # "open", "closed" ou "filtered"
    service: str
    banner: str = ""
    risk: str = ""


@dataclass
class HostResult:
    ip: str
    hostname: str | None = None
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]


def grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        if port in PROBES:
            sock.sendall(PROBES[port])
        data = sock.recv(256)
    except OSError:
        return ""
    return clean_banner(data)


def clean_banner(data: bytes) -> str:
    """Rend une bannière lisible.

    Les protocoles texte (SSH, FTP, HTTP) envoient une ligne lisible.
    Les protocoles binaires (MySQL...) envoient des octets non imprimables :
    on garde alors le premier morceau lisible (souvent la version).
    """
    text = data.decode("latin-1")
    first_line = text.strip().splitlines()[0] if text.strip() else ""
    if first_line.isprintable():
        return first_line[:120]
    chunks = re.findall(r"[\x20-\x7e]{4,}", text)
    return chunks[0][:120] if chunks else ""


def scan_port(ip: str, port: int, timeout: float = 0.5,
              banner: bool = True) -> PortResult:
    svc = service_name(port)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            text = grab_banner(sock, port, timeout) if banner else ""
            return PortResult(port, "open", svc, text, RISKY_PORTS.get(port, ""))
    except ConnectionRefusedError:
        return PortResult(port, "closed", svc)      # RST reçu
    except OSError:
        return PortResult(port, "filtered", svc)    # timeout : pare-feu ?


def scan_host(ip: str, ports: list[int], timeout: float = 0.5,
              workers: int = 200, banner: bool = True) -> list[PortResult]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(ip, p, timeout, banner),
                                ports))
    return sorted(results, key=lambda r: r.port)
