"""Interface en ligne de commande de NetScan."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

from netscan import __version__
from netscan.discovery import discover_hosts, expand_targets, resolve_hostname
from netscan.portscan import HostResult, scan_host
from netscan.report import build_summary, print_console, write_reports
from netscan.services import parse_ports

MAX_HOSTS = 4096  # garde-fou : évite de lancer par erreur un scan énorme


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan",
        description="Découvre les hôtes d'un réseau, liste leurs ports ouverts "
                    "et génère un rapport. À utiliser UNIQUEMENT sur un réseau "
                    "dont vous avez l'autorisation.")
    p.add_argument("target", help="IP, réseau CIDR (ex: 192.168.1.0/24) ou nom d'hôte")
    p.add_argument("-p", "--ports", default="top",
                   help='"top" (ports courants, défaut), "22,80,443" ou "1-1024"')
    p.add_argument("-t", "--timeout", type=float, default=0.5,
                   help="timeout par connexion en secondes (défaut 0.5)")
    p.add_argument("-w", "--workers", type=int, default=200,
                   help="nombre de threads pour le scan de ports (défaut 200)")
    p.add_argument("--no-ping", action="store_true",
                   help="ne pas faire de découverte : considérer tous les hôtes actifs")
    p.add_argument("--no-icmp", action="store_true",
                   help="découverte uniquement par TCP (si ping est bloqué)")
    p.add_argument("--no-banner", action="store_true",
                   help="ne pas récupérer les bannières des services")
    p.add_argument("-f", "--format", default="json,csv,html",
                   help="formats de rapport : json,csv,html (défaut : les trois)")
    p.add_argument("-o", "--output", default="reports",
                   help="dossier des rapports (défaut : reports/)")
    p.add_argument("--version", action="version", version=f"netscan {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        targets = expand_targets(args.target)
    except (ValueError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    if len(targets) > MAX_HOSTS:
        print(f"Erreur : {len(targets)} hôtes, maximum {MAX_HOSTS}.", file=sys.stderr)
        return 2
    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    if any(f not in {"json", "csv", "html"} for f in formats):
        print("Erreur : formats possibles json, csv, html", file=sys.stderr)
        return 2

    start = time.perf_counter()
    print(f"[*] Cible {args.target} : {len(targets)} hôte(s), {len(ports)} port(s)")

    if args.no_ping:
        alive = targets
    else:
        print("[*] Découverte des hôtes actifs...")
        alive = discover_hosts(targets, timeout=max(args.timeout, 1.0),
                               use_icmp=not args.no_icmp)
    print(f"[*] {len(alive)} hôte(s) actif(s)")

    hosts: list[HostResult] = []
    for i, ip in enumerate(alive, 1):
        print(f"[*] ({i}/{len(alive)}) Scan des ports de {ip}...")
        results = scan_host(ip, ports, args.timeout, args.workers,
                            banner=not args.no_banner)
        hosts.append(HostResult(ip, resolve_hostname(ip), results))

    meta = {
        "target": args.target,
        "ports_scanned": len(ports),
        "date": datetime.now().isoformat(timespec="seconds"),
        "duration_s": round(time.perf_counter() - start, 2),
        "version": __version__,
    }
    summary = build_summary(hosts, meta)
    print_console(summary)
    for path in write_reports(summary, Path(args.output), formats):
        print(f"[+] Rapport écrit : {path}")
    return 0
