# Journal des modifications

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [versionnage sémantique](https://semver.org/lang/fr/).

## [1.0.0] - 2026-12-20

### Ajouté
- Découverte d'hôtes sur une IP, un réseau CIDR ou un nom d'hôte
  (ping ICMP + « TCP ping » de secours).
- Scan de ports TCP multithreadé (connect scan) avec états
  `open` / `closed` / `filtered`.
- Identification des services (~50 ports courants) et récupération de bannière.
- Détection des ports exposés à risque, avec explication.
- Résolution DNS inverse des hôtes trouvés.
- Rapports console, JSON, CSV et HTML.
- Lab Docker (5 machines + scanner) pour tester sans réseau réel.
- Tests pytest et intégration continue GitHub Actions (Python 3.10, 3.12, 3.13).
