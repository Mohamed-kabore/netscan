"""Découverte des hôtes actifs sur un réseau.

Deux méthodes, combinées :
1. Ping ICMP (commande système `ping`, aucun droit root nécessaire).
2. "TCP ping" : tentative de connexion sur quelques ports fréquents. Utile
   car beaucoup de machines (Windows notamment) bloquent l'ICMP.
"""

from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

TCP_PROBE_PORTS = (22, 80, 443, 445, 139, 3389, 8080)


def expand_targets(target: str) -> list[str]:
    """Accepte une IP, un CIDR (192.168.1.0/24) ou un nom d'hôte."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        hosts = list(net.hosts()) or [net.network_address]  # /32 -> 1 hôte
        return [str(h) for h in hosts]
    except ValueError:
        return [socket.gethostbyname(target)]  # nom DNS -> IP


def icmp_ping(ip: str, timeout: float = 1.0) -> bool:
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        res = subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=timeout + 2)
        return res.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def tcp_ping(ip: str, timeout: float = 0.5,
             ports: tuple[int, ...] = TCP_PROBE_PORTS) -> bool:
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            # Un RST prouve qu'une machine a répondu : l'hôte est vivant.
            return True
        except OSError:
            continue
    return False


def resolve_hostname(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def is_alive(ip: str, timeout: float = 1.0, use_icmp: bool = True) -> bool:
    if use_icmp and icmp_ping(ip, timeout):
        return True
    return tcp_ping(ip, timeout=min(timeout, 0.5))


def discover_hosts(targets: list[str], timeout: float = 1.0,
                   workers: int = 64, use_icmp: bool = True) -> list[str]:
    """Teste tous les hôtes en parallèle et renvoie ceux qui répondent."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda ip: (ip, is_alive(ip, timeout, use_icmp)),
                           targets)
        alive = [ip for ip, ok in results if ok]
    return sorted(alive, key=ipaddress.ip_address)
