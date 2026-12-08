# IOC Enrichment and Threat Intelligence Agent

A FastAPI prototype that validates individual indicators or CSV batches, then looks up IPs and domains in ThreatFox, URLs in URLhaus, and file hashes in MalwareBazaar. The results link to feed evidence when records match and distinguish no records from a failed lookup.

## Run locally

From Git Bash:

```bash
python -m venv .venv
# On Windows use .venv/Scripts/python.exe in place of .venv/bin/python.
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
bash scripts/start-server.sh
```

Set `THREATFOX_AUTH_KEY` in `.env` using your own abuse.ch key to enable live lookup. Open http://127.0.0.1:8767 and click **Load sample CSV** for synthetic inputs and three public-feed examples verified when added. Live records may age out. Treat sample values as data and use the feed record links to inspect evidence. **Look up indicators** sends supported indicator values to the appropriate external feed.

Use **Ask** for a lookup described in plain English, a summary of the pasted batch, or a seven-day malware-family ranking. That ranking counts IOC records first seen in the period. It does not measure attacks or infections.

The optional `bash scripts/init-db.sh` command seeds a local SQLite database. The web app does not require that database.

## Hosting

Vercel supports FastAPI. Import the repository as a new project and set `THREATFOX_AUTH_KEY` in project environment variables for live queries. Protect a hosted demo that uses your key so strangers cannot spend its API quota. The local SQLite initializer is optional and is not part of hosted request handling.
