"""Génération des rapports : console, JSON, CSV et HTML."""

from __future__ import annotations

import csv
import html
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from netscan.portscan import HostResult


def build_summary(hosts: list[HostResult], meta: dict) -> dict:
    return {
        "meta": meta,
        "stats": {
            "hosts_up": len(hosts),
            "open_ports": sum(len(h.open_ports) for h in hosts),
            "risky_ports": sum(1 for h in hosts for p in h.open_ports if p.risk),
        },
        "hosts": [
            {"ip": h.ip, "hostname": h.hostname,
             "open_ports": [asdict(p) for p in h.open_ports]}
            for h in hosts
        ],
    }


def print_console(summary: dict) -> None:
    s = summary["stats"]
    print(f"\n=== Rapport NetScan ({summary['meta']['target']}) ===")
    print(f"Hôtes actifs : {s['hosts_up']} | Ports ouverts : {s['open_ports']}"
          f" | Ports à risque : {s['risky_ports']}\n")
    for h in summary["hosts"]:
        name = f" ({h['hostname']})" if h["hostname"] else ""
        print(f"[+] {h['ip']}{name}")
        if not h["open_ports"]:
            print("    aucun port ouvert parmi ceux testés")
        for p in h["open_ports"]:
            flag = "  /!\\ " + p["risk"] if p["risk"] else ""
            banner = f"  [{p['banner']}]" if p["banner"] else ""
            print(f"    {p['port']:>5}/tcp  {p['service']:<14}{banner}{flag}")
    print()


def write_json(summary: dict, path: Path) -> None:
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False),
                    encoding="utf-8")


def write_csv(summary: dict, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ip", "hostname", "port", "service", "banner", "risk"])
        for h in summary["hosts"]:
            for p in h["open_ports"] or [None]:
                if p is None:
                    w.writerow([h["ip"], h["hostname"] or "", "", "", "", ""])
                else:
                    w.writerow([h["ip"], h["hostname"] or "", p["port"],
                                p["service"], p["banner"], p["risk"]])


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Rapport NetScan - {target}</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:2rem;background:#f6f7f9;color:#1d2330}}
 h1{{margin-bottom:.2rem}} .meta{{color:#5b6475;margin-bottom:1.5rem}}
 .cards{{display:flex;gap:1rem;margin-bottom:2rem}}
 .card{{background:#fff;border-radius:10px;padding:1rem 1.5rem;box-shadow:0 1px 3px #0001}}
 .card b{{display:block;font-size:1.8rem}}
 .host{{background:#fff;border-radius:10px;padding:1rem 1.5rem;margin-bottom:1rem;box-shadow:0 1px 3px #0001}}
 table{{border-collapse:collapse;width:100%}} th,td{{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #e5e7eb}}
 th{{background:#f0f2f5}} .risk{{color:#b42318;font-weight:600}} code{{color:#475467}}
</style></head><body>
<h1>Rapport NetScan</h1>
<div class="meta">Cible : <b>{target}</b> · Ports testés : {nports} · Date : {date} · Durée : {duration}s</div>
<div class="cards">
 <div class="card"><b>{hosts_up}</b>hôtes actifs</div>
 <div class="card"><b>{open_ports}</b>ports ouverts</div>
 <div class="card"><b class="risk">{risky}</b>ports à risque</div>
</div>
{hosts_html}
<p class="meta">Généré par NetScan. Scanner uniquement des réseaux dont vous avez l'autorisation.</p>
</body></html>"""


def write_html(summary: dict, path: Path) -> None:
    e = html.escape
    blocks = []
    for h in summary["hosts"]:
        title = e(h["ip"]) + (f" <code>({e(h['hostname'])})</code>" if h["hostname"] else "")
        if h["open_ports"]:
            rows = "".join(
                f"<tr><td>{p['port']}/tcp</td><td>{e(p['service'])}</td>"
                f"<td><code>{e(p['banner'])}</code></td>"
                f"<td class='risk'>{e(p['risk'])}</td></tr>"
                for p in h["open_ports"])
            body = ("<table><tr><th>Port</th><th>Service</th><th>Bannière</th>"
                    f"<th>Risque</th></tr>{rows}</table>")
        else:
            body = "<p>Aucun port ouvert parmi ceux testés.</p>"
        blocks.append(f"<div class='host'><h3>{title}</h3>{body}</div>")
    m, s = summary["meta"], summary["stats"]
    path.write_text(HTML_TEMPLATE.format(
        target=e(m["target"]), nports=m["ports_scanned"], date=e(m["date"]),
        duration=m["duration_s"], hosts_up=s["hosts_up"],
        open_ports=s["open_ports"], risky=s["risky_ports"],
        hosts_html="\n".join(blocks)), encoding="utf-8")


def write_reports(summary: dict, outdir: Path, formats: list[str]) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    writers = {"json": write_json, "csv": write_csv, "html": write_html}
    written = []
    for fmt in formats:
        path = outdir / f"scan_{stamp}.{fmt}"
        writers[fmt](summary, path)
        written.append(path)
    return written
