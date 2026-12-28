# Architecture de NetScan

Ce document décrit l'architecture interne de NetScan et, surtout, **justifie les
choix techniques** : pourquoi telle approche plutôt qu'une autre, et quels
compromis elle implique.

## Objectifs et contraintes

| Objectif | Conséquence sur l'architecture |
|---|---|
| Aucune dépendance externe | Bibliothèque standard uniquement (`socket`, `ipaddress`, `subprocess`, `concurrent.futures`) ; installation et audit triviaux. |
| Portable Linux / macOS / Windows | Pas de paquets bruts (raw sockets, qui exigent root) ; la découverte ICMP délègue au binaire `ping` du système. |
| Exécutable sans privilèges | *Connect scan* TCP plutôt que *SYN scan*. |
| Sortie exploitable par un humain **et** par une machine | Un modèle de données unique sérialisé en console, JSON, CSV et HTML. |
| Testable sans réseau réel | Cœur logique découplé des E/S ; les tests montent un serveur TCP local. |

## Vue d'ensemble

Le code est découpé en modules à responsabilité unique, avec un graphe de
dépendances strictement acyclique (`cli` dépend de tout, personne ne dépend de
`cli`) :

```
cli.py  (orchestration, argparse, codes de sortie)
 ├──► discovery.py              (aucune dépendance interne)
 ├──► report.py ──► portscan.py ──► services.py
 ├──► portscan.py
 └──► services.py               (aucune dépendance interne)
```

Flux d'un scan, de la cible aux rapports :

```
 cible (IP / CIDR / nom d'hôte)
        │  expand_targets()         ipaddress / DNS
        ▼
 liste d'IP
        │  discover_hosts()         ICMP ping ─┐ en parallèle
        │                           TCP ping  ─┘ (ThreadPoolExecutor, 64 threads)
        ▼
 hôtes actifs
        │  scan_host()              connect() sur chaque port
        │                           (ThreadPoolExecutor, 200 threads) + bannière
        ▼
 HostResult[] (dataclasses)
        │  build_summary()          → dict unique
        ▼
 print_console() + write_json/csv/html()
```

## Responsabilités des modules

| Module | Rôle | Dépend de |
|---|---|---|
| `services.py` | Table port → service, table des ports à risque, parsing de la spec `"22,80,1-1024"`. Aucune E/S. | — |
| `discovery.py` | Expansion de cible (IP/CIDR/DNS), détection d'hôtes vivants (ICMP + TCP), DNS inverse. | — |
| `portscan.py` | *Connect scan* d'un hôte, classification des ports, récupération et nettoyage de bannière. | `services` |
| `report.py` | Agrégation (`build_summary`) et rendu console / JSON / CSV / HTML. | `portscan` (types) |
| `cli.py` | Analyse des arguments, validation, orchestration, codes de sortie. | tous |

Garder `services.py` sans E/S et sans dépendance en fait le point stable du
graphe : c'est aussi le module le plus simple à tester unitairement.

## Décisions techniques

Chaque décision est présentée sous la forme **contexte → choix → raisons →
compromis assumé**.

### 1. *Connect scan* TCP plutôt que *SYN scan*

- **Choix** : ouvrir une connexion TCP complète (`socket.create_connection`,
  handshake SYN → SYN/ACK → ACK) sur chaque port.
- **Raisons** : le SYN scan (`nmap -sS`) forge des paquets bruts, ce qui exige
  les privilèges root et casse la portabilité. Le connect scan n'utilise que
  l'API socket standard : il tourne sans privilèges sur les trois OS.
- **Compromis** : plus lent (un handshake complet par port) et plus visible
  dans les logs du serveur cible, puisque la connexion est réellement établie.

### 2. Classification open / closed / filtered à partir de l'erreur socket

La réaction de la pile TCP distante suffit à classer le port, sans sonde
supplémentaire :

| Réponse réseau | Exception Python | État | Interprétation |
|---|---|---|---|
| SYN/ACK (handshake complet) | aucune | `open` | un service écoute |
| RST | `ConnectionRefusedError` | `closed` | la machine répond, rien n'écoute |
| aucune réponse avant le timeout | `OSError` (timeout) | `filtered` | paquets vraisemblablement filtrés par un pare-feu |

Distinguer `closed` de `filtered` est précisément ce qui permet de déduire la
présence d'un pare-feu : un port fermé *répond* (RST), un port filtré reste
muet.

### 3. Découverte en deux temps : ICMP puis « TCP ping »

- **Choix** : tenter d'abord `ping` (ICMP via `subprocess`), puis, en secours,
  une connexion TCP sur quelques ports courants.
- **Raisons** :
  - L'ICMP via le binaire système évite les raw sockets : le binaire `ping` est
    déjà habilité à émettre de l'ICMP, donc aucun privilège requis côté NetScan.
  - De nombreuses machines (Windows, équipements durcis) **bloquent l'ICMP** :
    sans repli, elles seraient déclarées mortes à tort. Le TCP ping les
    rattrape. Subtilité exploitée : un `ConnectionRefusedError` (RST) prouve lui
    aussi que l'hôte est vivant.
- **Compromis** : dépendance au binaire `ping` du système et à ses options,
  gérées par branche selon `platform.system()`.

### 4. Concurrence par threads (et non asyncio ni multiprocessing)

- **Choix** : `concurrent.futures.ThreadPoolExecutor` (64 threads pour la
  découverte, 200 pour le scan de ports).
- **Raisons** : la charge est **I/O-bound** (attente réseau), pas CPU-bound.
  Pendant un appel socket bloquant, le GIL est relâché : les threads
  progressent réellement en parallèle. Le gain est décisif — 254 IP × 1 s de
  timeout en séquentiel ≈ 4 min, contre quelques secondes en parallèle.
- **Compromis** : `asyncio` monterait plus haut en nombre de connexions
  simultanées, mais imposerait une API asynchrone sur tout le code et ne se
  justifie pas à cette échelle. `multiprocessing` n'apporterait rien ici (pas
  de calcul lourd) tout en coûtant la sérialisation inter-processus.

### 5. Table de services locale plutôt que `socket.getservbyport`

- **Choix** : un dictionnaire `COMMON_PORTS` embarqué.
- **Raisons** : résultat **déterministe et identique** sur Linux, macOS et
  Windows (les fichiers `/etc/services` diffèrent), et possibilité d'ajouter des
  entrées utiles en sécurité (Grafana 3000, Portainer 9000, Prometheus 9090…).
- **Compromis** : table à maintenir à la main. Elle reflète une **convention**
  (IANA), pas une preuve : un service SSH peut parfaitement écouter sur 2222 —
  d'où l'intérêt de la bannière pour confirmer.

### 6. Un modèle de données unique pour tous les formats de sortie

- **Choix** : `build_summary()` transforme les dataclasses (`HostResult`,
  `PortResult`) en un `dict` unique, consommé par les quatre rendus.
- **Raisons** : séparer **collecte** et **présentation**. Ajouter un format ne
  touche ni au scan ni aux autres rendus ; les formats ne peuvent pas diverger
  puisqu'ils partent de la même structure. Les `@dataclass` suppriment le code
  répétitif et `asdict()` fait la sérialisation.
- **Compromis** : une couche d'indirection (objets → dict) de plus, négligeable
  au regard de la cohérence gagnée.

### 7. Échappement HTML systématique des données distantes

- **Choix** : `html.escape()` sur toute valeur issue du réseau (bannières,
  noms d'hôte) avant insertion dans le rapport HTML.
- **Raisons** : une bannière est contrôlée par la **cible**, donc non fiable.
  Une bannière contenant `<script>…</script>` deviendrait du code exécuté à
  l'ouverture du rapport — une injection XSS stockée. L'échappement neutralise
  ce vecteur. C'est la règle « ne jamais faire confiance à une entrée externe »
  appliquée à un outil… de sécurité.
- **Compromis** : aucun significatif.

### 8. Validation stricte en entrée et codes de sortie Unix

- **Choix** : `cli.py` valide ports, cible et formats **avant** tout scan et
  renvoie le code `2` en cas d'erreur d'usage (`0` = succès, convention Unix).
- **Raisons** : échouer tôt et clairement ; rester composable dans un script
  shell qui teste le code de retour.
- **Garde-fou** : `MAX_HOSTS = 4096` interrompt un `/8` saisi par erreur
  (≈ 16 millions d'adresses) avant qu'il ne parte.

## Performance

- Deux pools dimensionnés selon la phase : la découverte (64 threads) précède
  un scan de ports beaucoup plus large (200 threads).
- Le timeout est le principal levier : court pour le scan (`0.5 s` par défaut),
  relevé à `≥ 1 s` pour la découverte, moins tolérante au bruit.
- Complexité dominée par les E/S : durée ≈ `(ports × hôtes / threads) × timeout`
  dans le pire cas (ports filtrés qui vont jusqu'au timeout).

## Sécurité et cadre légal

- **Surface réduite** : zéro dépendance tierce, donc zéro CVE transitive à
  suivre ; pas de privilèges requis.
- **XSS** : voir décision 7.
- **Cadre légal** : scanner un réseau sans autorisation est illégal
  (en France, art. 323-1 du Code pénal). L'aide de la CLI et les rapports
  rappellent explicitement l'usage autorisé uniquement.

## Stratégie de test

- **Sans réseau externe** : les tests démarrent un serveur TCP local (port `0`
  → le noyau attribue un port libre) qui imite une bannière SSH.
- **Couverture ciblée sur la logique à risque** : parsing des ports (cas
  valides et hors plage), expansion CIDR, détection open/closed, lecture de
  bannière (texte **et** binaire façon MySQL), TCP ping, et un test de bout en
  bout de la CLI qui produit réellement les trois fichiers de rapport.
- **`main(argv)`** accepte une liste d'arguments injectable : la CLI est
  testable comme une fonction, sans sous-processus.

## Limites connues et évolutions

- Pas de scan **UDP** (DNS, SNMP, DHCP) : UDP sans réponse est ambigu
  (ouvert ou filtré) et demande des sondes par protocole.
- Identification de service par port + bannière, sans empreinte de version fine.
- Pistes : découverte **ARP** (Scapy) sur le LAN, scan UDP, **diff** entre deux
  scans (ports nouvellement ouverts), export vers Prometheus/Grafana.
