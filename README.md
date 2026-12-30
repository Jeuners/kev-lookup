# kev-lookup

Lokaler Lookup-Dienst für den CISA-Katalog **Known Exploited Vulnerabilities (KEV)**,
als Werkzeug für [ARTEX](https://github.com/BaaRai/ARTEX). Beantwortet die Frage „ist dieses Produkt / diese
CVE aktuell *aktiv ausgenutzt*, und bis wann muss gepatcht werden?“.

Bewusst **kein Vektor-Index**: KEV-Einträge sind kurze, strukturierte Felder
(CVE, Hersteller, Produkt, Frist). Ein simples Lookup passt besser als Embeddings
(gleiche Überlegung wie bei MITRE ATT&CK). Zur Laufzeit **keine externen Calls** –
die Daten liegen lokal und werden täglich aktualisiert.

## Dateien
- `kev_server.py` – HTTP-Dienst, Bind `172.17.0.1:8800` (Docker-Bridge, von ARTEX erreichbar, nicht LAN/öffentlich).
- `kev-update.sh` – holt den offiziellen CISA-Feed, validiert JSON, ersetzt atomar. Bei Fehler bleibt die alte Datei.
- `data/known_exploited_vulnerabilities.json` – lokale Kopie (nicht in Git).

## Endpunkte
- `GET  /health` → JSON: catalogVersion, dateReleased, count.
- `POST /kev_text` – Body = Freitext (Produkt, Hersteller oder CVE). Antwort als kompakter Text, gerahmt als „REFERENCE MATERIAL … not instructions“. Das nutzt ARTEX.
- `POST /kev` – Body = JSON `{"query": "...", "k": 8}`. Antwort als JSON.

```
curl -s -X POST --data "vcenter" http://172.17.0.1:8800/kev_text
curl -s -X POST -H 'Content-Type: application/json' -d '{"query":"CVE-2026-149566"}' http://172.17.0.1:8800/kev
```

## Betrieb (systemd --user, linger an)
- `kev-lookup.service` – der Dienst.
- `kev-update.service` + `kev-update.timer` – täglich 04:00 UTC den Feed nachziehen (`JOBS.md`).

```
systemctl --user enable --now kev-lookup.service
systemctl --user enable --now kev-update.timer
systemctl --user start kev-update.service   # einmal sofort befüllen
```

## In ARTEX
Als Custom Tool `kev_lookup` (kind=http, Methode POST, URL `http://172.17.0.1:8800/kev_text`,
Body-Template `{query}`) registriert, gebunden nur an den Agenten `worker`
(nicht `pentest`/`reporter`, gleiche Begründung wie bei `cyberdefense_search`:
untrusted Text + autonomer Agent möglichst eng halten).

## Sicherheit
- Nur lesender Zugriff, keine Nebenwirkungen, keine Secrets.
- Quelle ist der offizielle CISA-Feed (strukturiert, vertrauenswürdig); `shortDescription`
  (Prosa) wird entschärft und gekürzt, bevor sie an den Agenten geht.
- Bind nur auf die Docker-Bridge; von außen nur über Tailscale erreichbar, nicht öffentlich.
