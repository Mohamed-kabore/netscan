# Lab Docker pour NetScan

Un petit réseau isolé (`172.30.0.0/24`) qui tourne entièrement dans Docker, sur Mac (Intel ou Apple Silicon), Linux ou Windows. Il sert à tester NetScan sur plusieurs « machines ».

| Machine | IP | Services | Pourquoi elle est là |
|---|---|---|---|
| legacy | 172.30.0.10 | FTP 21, SSH 22, Telnet 23 | Vieux serveur, protocoles en clair |
| web | 172.30.0.20 | HTTP 80 | Serveur web nginx |
| database | 172.30.0.30 | MySQL 3306 | Base de données |
| cache | 172.30.0.40 | Redis 6379 | Redis sans mot de passe |
| nosql | 172.30.0.50 | MongoDB 27017 | MongoDB sans authentification |
| scanner | 172.30.0.100 | (aucun) | Conteneur qui lance NetScan |

## Utilisation

```bash
cd lab
docker compose up -d --build      # démarre les 5 machines (1re fois : quelques minutes)
docker compose ps                 # vérifie qu'elles sont "Up"
docker compose run --rm scanner   # lance NetScan sur 172.30.0.0/24
docker compose down               # arrête et supprime le lab
```

Les rapports arrivent dans `reports/lab/`.

## Comparer avec nmap

Cette commande installe `nmap` dans un conteneur temporaire, branché sur le réseau du lab, et teste les mêmes ports que NetScan :

```bash
docker compose run --rm scanner sh -c "apk add --no-cache -q nmap && nmap -sT -p 1-1024,3306,6379,8080,27017 172.30.0.0/24"
```

