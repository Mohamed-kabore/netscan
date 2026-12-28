# NetScan : scanner réseau en Python

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-aucune-brightgreen)
![Licence](https://img.shields.io/badge/licence-MIT-lightgrey)
![Style](https://img.shields.io/badge/lint-ruff-purple)

NetScan est un scanner réseau écrit en Python pur (bibliothèque standard uniquement). Il **découvre les hôtes actifs** d'un réseau, **liste leurs ports TCP ouverts**, **identifie les services** (avec récupération de bannière) et **génère un rapport** en JSON, CSV et HTML, avec une mise en avant des ports considérés comme à risque.

Le projet a été réalisé pour comprendre en profondeur ce que font des outils comme `nmap` : les sockets TCP, le handshake, la différence entre un port ouvert, fermé ou filtré, et la parallélisation des requêtes réseau.

> ⚠️ **Usage légal uniquement.** Scanner un réseau sans autorisation est illégal (en France : article 323-1 du Code pénal). Utilisez NetScan uniquement sur votre propre réseau, votre lab (VM, VirtualBox, GNS3) ou un environnement pour lequel vous avez une autorisation écrite.

---

## Fonctionnalités

- **Découverte d'hôtes** sur une IP, un réseau CIDR (`192.168.1.0/24`) ou un nom d'hôte
  - ping ICMP (commande système, aucun droit administrateur requis)
  - « TCP ping » de secours pour les machines qui bloquent l'ICMP (Windows notamment)
- **Scan de ports TCP** multithreadé (connect scan), avec états `open` / `closed` / `filtered`
- **Identification des services** (table de ~50 ports courants) et **récupération de bannière** (SSH, FTP, SMTP, HTTP…)
- **Détection des ports à risque** (Telnet, SMB, RDP, Redis, MongoDB, API Docker…) avec une explication
- **Résolution DNS inverse** des hôtes trouvés
- **Rapports** console, JSON, CSV et HTML (voir [exemple](docs/exemple_rapport.html))
- **Garde-fous** : validation des ports, limite de 4096 hôtes par scan
- **Tests automatisés** (pytest) et intégration continue GitHub Actions

## Architecture

> Les choix techniques et leurs justifications (connect scan, concurrence par
> threads, modèle de données unique, échappement XSS…) sont détaillés dans
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
netscan/
├── netscan/
│   ├── cli.py         # Interface en ligne de commande (argparse), orchestre le scan
│   ├── discovery.py   # Découverte d'hôtes : expansion CIDR, ping ICMP, TCP ping, DNS inverse
│   ├── portscan.py    # Scan de ports TCP + récupération de bannière
│   ├── services.py    # Table port -> service, ports à risque, parsing "22,80,1-1024"
│   └── report.py      # Rapports console / JSON / CSV / HTML
├── tests/             # Tests pytest (serveur TCP local simulé)
├── lab/               # Réseau de test Docker (5 machines vulnérables + scanner)
├── docs/              # Exemple de rapport et explications détaillées
├── .github/workflows/ # CI : lint ruff + tests sur Python 3.10, 3.12 et 3.13
├── pyproject.toml     # Packaging, dépendances de dev, config ruff/pytest
├── Makefile           # Raccourcis : make test / lint / lab
└── CHANGELOG.md       # Journal des versions
```

Déroulement d'un scan :

```
 cible (IP / CIDR / nom)
        │
        ▼
 expand_targets()  ──►  liste d'IP
        │
        ▼
 discover_hosts()  ──►  ping ICMP ─┐  en parallèle
                        TCP ping ──┘  (ThreadPoolExecutor)
        │
        ▼  hôtes actifs
 scan_host()       ──►  connect() sur chaque port (200 threads)
                        + bannière si le port est ouvert
        │
        ▼
 build_summary()   ──►  console + JSON + CSV + HTML
```

### Comment un port est classé

| Réponse à la tentative de connexion | État | Signification |
|---|---|---|
| Handshake TCP terminé (SYN → SYN/ACK → ACK) | `open` | Un service écoute |
| Paquet RST reçu (`ConnectionRefusedError`) | `closed` | La machine répond, mais rien n'écoute |
| Aucune réponse avant le timeout | `filtered` | Probablement un pare-feu qui ignore les paquets |

## Installation

Prérequis : Python 3.10 ou plus récent. Aucune dépendance externe.

```bash
git clone https://github.com/Mohamed-kabore/netscan.git
cd netscan

# Optionnel mais recommandé : environnement virtuel
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate

# Installe la commande "netscan"
pip install -e .
```

Sans installation, on peut aussi lancer directement `python -m netscan`.

Pour développer (tests + lint), installer les outils de dev :

```bash
pip install -e ".[dev]"
make test     # lance pytest
make lint     # vérifie le code avec ruff
```

> Astuce : `make aide` liste tous les raccourcis disponibles.

## Utilisation

```bash
# Scanner les ports courants de tout son réseau local
netscan 192.168.1.0/24

# Une seule machine, ports 1 à 1024
netscan 192.168.1.10 -p 1-1024

# Liste précise de ports, rapport HTML uniquement
netscan 192.168.1.10 -p 22,80,443,3306 -f html

# Réseau qui bloque le ping : découverte par TCP uniquement
netscan 192.168.56.0/24 --no-icmp

# Considérer tous les hôtes comme actifs (pas de découverte)
netscan 192.168.56.101 --no-ping -p 1-65535 -w 500
```

### Options

| Option | Défaut | Description |
|---|---|---|
| `target` | | IP, réseau CIDR ou nom d'hôte |
| `-p`, `--ports` | `top` | `top` (≈50 ports courants), `22,80`, `1-1024` ou combinaison |
| `-t`, `--timeout` | `0.5` | Timeout par connexion (secondes) |
| `-w`, `--workers` | `200` | Nombre de threads pour le scan de ports |
| `--no-ping` | | Pas de découverte, tous les hôtes sont scannés |
| `--no-icmp` | | Découverte par TCP uniquement |
| `--no-banner` | | Ne pas récupérer les bannières |
| `-f`, `--format` | `json,csv,html` | Formats de rapport |
| `-o`, `--output` | `reports/` | Dossier de sortie |

### Exemple de sortie

```
[*] Cible 192.168.56.0/24 : 254 hôte(s), 53 port(s)
[*] Découverte des hôtes actifs...
[*] 3 hôte(s) actif(s)

=== Rapport NetScan (192.168.56.0/24) ===
Hôtes actifs : 3 | Ports ouverts : 6 | Ports à risque : 2

[+] 192.168.56.101 (metasploitable)
       21/tcp  ftp             [220 (vsFTPd 2.3.4)]  /!\ FTP transmet les identifiants en clair
       22/tcp  ssh             [SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1]
       23/tcp  telnet          /!\ Telnet transmet tout en clair, préférer SSH
       80/tcp  http            [HTTP/1.1 200 OK]
[+] 192.168.56.102
       22/tcp  ssh             [SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13]
     3000/tcp  grafana         [HTTP/1.1 302 Found]

[+] Rapport écrit : reports/scan_20261214_101502.json
```

*Sortie illustrative sur un lab VirtualBox (réseau host-only).*

## Monter un lab de test

Le dossier [`lab/`](lab/README.md) contient un réseau Docker prêt à l'emploi avec 5 machines (FTP/SSH/Telnet, web, MySQL, Redis, MongoDB) et un conteneur qui lance NetScan dessus. Ça marche sur Mac Apple Silicon, Linux et Windows :

```bash
cd lab
docker compose up -d --build
docker compose run --rm scanner
```

Résultat attendu sur ce lab (extrait) :

```
Hôtes actifs : 7 | Ports ouverts : 7 | Ports à risque : 4
[+] 172.30.0.30 (netscan-lab-database-1.netscan-lab_lab)
     3306/tcp  mysql           [8.4.13]
[+] 172.30.0.40 (netscan-lab-cache-1.netscan-lab_lab)
     6379/tcp  redis           /!\ Redis souvent sans authentification
```

Pour valider les résultats, comparer avec `nmap -sT` lancé depuis le même réseau Docker (commande dans le README du lab).

## Tests

```bash
pip install -e ".[dev]"
python -m pytest -v
```

Les tests démarrent un petit serveur TCP local qui imite un service SSH : ils vérifient la détection d'un port ouvert, d'un port fermé, la lecture de la bannière et la génération complète des rapports. Aucun accès réseau externe n'est nécessaire.

## Limites et pistes d'amélioration

- **Connect scan** uniquement : plus lent et plus visible dans les logs qu'un SYN scan (`nmap -sS`), qui demande des droits root et des paquets bruts (par exemple avec Scapy).
- Pas de scan **UDP** (DNS, SNMP, DHCP).
- Identification des services basée sur le numéro de port et la bannière, sans empreinte de version avancée.
- Pistes : découverte ARP avec Scapy, scan UDP, comparaison entre deux scans (nouveaux ports apparus), export vers Prometheus/Grafana.

## Compétences mises en œuvre

- **Réseau** : modèle TCP/IP, handshake TCP, ICMP, CIDR et sous-réseaux, DNS inverse, notion de pare-feu (filtré vs fermé)
- **Python** : sockets, `concurrent.futures` (multithreading), `ipaddress`, `subprocess`, `argparse`, `dataclasses`, packaging (`pyproject.toml`)
- **Cybersécurité** : reconnaissance réseau, banner grabbing, identification des services exposés à risque, cadre légal du scan
- **Qualité logicielle** : tests unitaires et d'intégration avec pytest, CI GitHub Actions, code modulaire et documenté
- **Reporting** : génération de rapports JSON, CSV et HTML exploitables

## Licence

MIT. Voir [LICENSE](LICENSE).
