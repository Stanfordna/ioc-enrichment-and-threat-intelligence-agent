# IOC Enrichment and Threat Intelligence Agent

[Open the live demo](https://ioc-enrichment-and-threat-intellige.vercel.app/) · [Explore the live API docs](https://ioc-enrichment-and-threat-intellige.vercel.app/docs)

A FastAPI prototype that validates individual indicators or CSV batches, then looks up IPs and domains in ThreatFox, URLs in URLhaus, and file hashes in MalwareBazaar. The results link to feed evidence when records match and distinguish no records from a failed lookup.

## Try the demo

1. Click **Load sample CSV**, then **Validate indicators** to see how the input was parsed.
2. Click **Look up indicators** for batch totals. Expand a row for the reason and any matching feed records.
3. Expand **Example questions**, click **What malware families were most active in the last 7 days?**, then click **Ask**. The ranking counts ThreatFox IOC records first seen in the last seven days. Live feed results can change.

## Where the code runs

| Area | GitHub source |
| --- | --- |
| Form and sample-question buttons | [HTML form](app/index.html#L35) · [button handler](app/app.js#L177) |
| Input validation and type inference | [CSV parser](app/main.py#L108) · [type inference](app/main.py#L71) |
| Feed and question routing | [feed routing](app/main.py#L159) · [question parser and router](app/main.py#L168) |
| ThreatFox IP and domain lookup | [record matching](app/threatfox.py#L68) · [read-only lookup](app/threatfox.py#L87) |
| URLhaus and MalwareBazaar | [URL and hash adapters](app/abusech.py#L73) |
| Batch totals and cited evidence | [batch totals](app/app.js#L22) · [per-indicator evidence](app/app.js#L46) |
| Seven-day family ranking | [ThreatFox record aggregation](app/threatfox.py#L14) |
| Demo data and optional local database | [sample CSV](data/sample_iocs.csv) · [SQLite initializer](scripts/init-db.sh#L24) |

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
