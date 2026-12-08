import csv
import ipaddress
import io
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .abusech import lookup_url_or_hash
from .threatfox import lookup_ip_or_domain, recent_family_counts

APP_DIR = Path(__file__).resolve().parent
SAMPLE_CSV = APP_DIR.parent / "data" / "sample_iocs.csv"
LOOKUP_WORKERS = ThreadPoolExecutor(max_workers=5)
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
FILE_HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")

app = FastAPI(title="IOC Enrichment")


class IndicatorBatch(BaseModel):
    csv_text: str = Field(max_length=250_000)


class ThreatFoxLookup(BaseModel):
    indicator: str = Field(min_length=1, max_length=253)
    type: Literal["ip", "domain"]


class AnalystQuestion(IndicatorBatch):
    question: str = Field(min_length=1, max_length=2_000)


def normalize_indicator(value: str, kind: str) -> str:
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "domain":
        domain = value.removesuffix(".").lower()
        labels = domain.split(".")
        if (
            len(domain) > 253
            or len(labels) < 2
            or labels[-1].isdigit()
            or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)
        ):
            raise ValueError("Enter a valid domain.")
        return domain
    if kind == "hash":
        value = value.lower()
        if not FILE_HASH.fullmatch(value):
            raise ValueError("Enter an MD5, SHA-1, or SHA-256 hex digest.")
        return value
    if kind == "url":
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or any(char.isspace() or ord(char) < 32 for char in value)
        ):
            raise ValueError("Enter a valid HTTP or HTTPS URL.")
        _ = parsed.port  # Validate explicit ports.
        return value
    raise ValueError("Type must be ip, domain, url, or hash.")


def infer_type(value: str) -> str:
    for kind in ("ip", "url", "hash", "domain"):
        try:
            normalize_indicator(value, kind)
        except ValueError:
            continue
        return kind
    raise ValueError("Couldn't recognize this indicator. Enter an IP, domain, URL, or file hash.")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(APP_DIR / "index.html")


@app.get("/app.js", include_in_schema=False)
def javascript():
    return FileResponse(APP_DIR / "app.js", media_type="text/javascript")


@app.get("/api/sample-iocs", include_in_schema=False)
def sample_indicators():
    if not SAMPLE_CSV.is_file():
        raise HTTPException(status_code=404, detail="The local sample IOC CSV is missing.")
    return FileResponse(SAMPLE_CSV, media_type="text/csv", headers={"Cache-Control": "no-store"})


@app.post("/api/threatfox/lookup")
def lookup_threatfox(request: ThreatFoxLookup):
    try:
        indicator = normalize_indicator(request.indicator.strip(), request.type)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return lookup_ip_or_domain(indicator, request.type)


@app.post("/api/indicators/validate")
def validate_indicators(batch: IndicatorBatch):
    accepted = []
    errors = []
    seen = set()
    duplicates = 0
    first_row = True

    for line_number, line in enumerate(batch.csv_text.removeprefix("\ufeff").splitlines(), 1):
        if not line.strip():
            continue
        try:
            fields = [field.strip() for field in next(csv.reader([line], strict=True))]
        except csv.Error:
            fields = []

        if first_row:
            first_row = False
            if [field.lower() for field in fields] == ["indicator", "type"]:
                continue

        if len(fields) not in (1, 2) or not all(fields):
            errors.append({"line": line_number, "message": 'Use one indicator per line or indicator,type CSV. Quote CSV values that contain commas.'})
            continue

        value = fields[0]
        try:
            kind = fields[1].lower() if len(fields) == 2 else infer_type(value)
            indicator = normalize_indicator(value, kind)
        except ValueError as error:
            errors.append({"line": line_number, "message": str(error)})
            continue

        key = (kind, indicator)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        accepted.append({"indicator": indicator, "type": kind})

    if not accepted and not errors:
        errors.append({"line": None, "message": "Paste at least one indicator row."})

    return {"indicators": accepted, "errors": errors, "duplicates": duplicates}


@app.post("/api/threatfox/batch")
def lookup_threatfox_batch(batch: IndicatorBatch):
    return lookup_batch(batch, {"ip": lookup_ip_or_domain, "domain": lookup_ip_or_domain})


@app.post("/api/enrich")
def enrich_batch(batch: IndicatorBatch):
    return lookup_batch(batch, {
        "ip": lookup_ip_or_domain,
        "domain": lookup_ip_or_domain,
        "url": lookup_url_or_hash,
        "hash": lookup_url_or_hash,
    })


def question_indicators(question: str):
    tokens = re.findall(r'https?://[^\s<>"“”]+|[a-z0-9:][a-z0-9.:_%\-]*', question, re.IGNORECASE)
    for token in tokens:
        candidate = token.strip(".?!,;()")
        try:
            yield candidate, infer_type(candidate)
        except ValueError:
            continue


@app.post("/api/question")
def answer_question(request: AnalystQuestion):
    question = request.question.strip()
    if re.search(r"\bmalware famil(?:y|ies)\b", question, re.I) and re.search(
        r"\b(?:most active|top|(?:7|seven)[ -]days?|last week)\b", question, re.I
    ):
        return {"operation": "families", **recent_family_counts()}

    indicators = list(question_indicators(question))
    if indicators:
        csv_buffer = io.StringIO()
        writer = csv.writer(csv_buffer)
        writer.writerow(("indicator", "type"))
        writer.writerows(indicators)
        batch = IndicatorBatch(csv_text=csv_buffer.getvalue())
    elif re.search(r"\b(?:summari[sz]e|summary|batch|these|this set|which ones)\b", question, re.I):
        if not request.csv_text.strip():
            return {"operation": "clarify", "message": "Paste the indicators in the batch field first."}
        batch = IndicatorBatch(csv_text=request.csv_text)
    else:
        return {"operation": "clarify", "message": "Include an IP, domain, URL, or file hash, or ask for a batch summary or seven-day malware families."}
    return {"operation": "indicators", **enrich_batch(batch)}


def lookup_batch(batch, adapters):
    result = validate_indicators(batch)
    rows = result["indicators"]
    supported = [row for row in rows if row["type"] in adapters]
    if len(supported) > 100:
        raise HTTPException(status_code=422, detail="Send up to 100 unique indicators at a time.")

    futures = [
        LOOKUP_WORKERS.submit(adapters[row["type"]], row["indicator"], row["type"])
        for row in supported
    ]
    results = iter(future.result() for future in futures)
    result["lookups"] = [
        next(results) if row["type"] in adapters else {
            **row,
            "status": "unsupported",
            "reason": "This lookup supports IP addresses and domains.",
            "matches": [],
        }
        for row in rows
    ]
    return result
