import ipaddress
import json
import os
from collections import Counter
from contextlib import closing
from http.client import HTTPException, HTTPSConnection

HOST = "threatfox-api.abuse.ch"
API_PATH = "/api/v1/"
RECORDS_URL = "https://threatfox.abuse.ch/"
MAX_RESPONSE_BYTES = 2_000_000


def recent_family_counts():
    result = {
        "source": "ThreatFox",
        "source_url": "https://threatfox.abuse.ch/api/#recent",
        "days": 7,
        "measure": "ThreatFox IOC records first seen in the last 7 days",
    }
    key = os.environ.get("THREATFOX_AUTH_KEY", "").strip()
    if not key:
        return {**result, "status": "unavailable", "reason": "ThreatFox authentication key is not configured."}
    try:
        with closing(HTTPSConnection(HOST, timeout=20)) as connection:
            connection.request("POST", API_PATH, json.dumps({"query": "get_iocs", "days": 7}), {
                "Auth-Key": key, "Content-Type": "application/json", "Accept": "application/json",
            })
            with connection.getresponse() as response:
                if response.status != 200:
                    return {**result, "status": "unavailable", "reason": f"ThreatFox returned HTTP {response.status}."}
                limit = 64 * 1024 * 1024
                raw = response.read(limit + 1)
        if len(raw) > limit:
            return {**result, "status": "unavailable", "reason": "The seven-day feed exceeded the response size limit."}
        data = json.loads(raw)
    except (OSError, HTTPException, ValueError):
        return {**result, "status": "unavailable", "reason": "Could not read the seven-day ThreatFox feed."}

    if isinstance(data, dict) and data.get("query_status") == "no_result":
        records = []
    elif isinstance(data, dict) and data.get("query_status") == "ok" and isinstance(data.get("data"), list):
        records = data["data"]
    else:
        return {**result, "status": "unavailable", "reason": "ThreatFox did not return recent records successfully."}

    counts = Counter()
    names = {}
    unclassified = 0
    for row in records:
        if not isinstance(row, dict):
            return {**result, "status": "unavailable", "reason": "The feed returned an invalid record."}
        name = str(row.get("malware_printable") or row.get("malware") or "").strip()
        if not name or name.casefold() in {"unknown", "unknown malware", "n/a"}:
            unclassified += 1
            continue
        family = str(row.get("malware") or name).casefold()
        counts[family] += 1
        names.setdefault(family, name)

    return {
        **result, "status": "ok", "total_records": len(records),
        "unclassified_records": unclassified, "family_count": len(counts),
        "families": [{"family": names[key], "records": count} for key, count in counts.most_common(10)],
    }


def matches_indicator(record: dict, indicator: str, kind: str) -> bool:
    value = record.get("ioc")
    if not isinstance(value, str):
        return False
    value = value.strip()
    if kind == "domain":
        return record.get("ioc_type") == "domain" and value.removesuffix(".").lower() == indicator
    if record.get("ioc_type") not in {"ip", "ip:port"}:
        return False
    if record["ioc_type"] == "ip:port":
        host, separator, port = value.rpartition(":")
        if separator and host and port.isascii() and port.isdecimal():
            value = host.removeprefix("[").removesuffix("]")
    try:
        return ipaddress.ip_address(value) == ipaddress.ip_address(indicator)
    except ValueError:
        return False


def lookup_ip_or_domain(indicator: str, kind: str) -> dict:
    result = {
        "indicator": indicator,
        "type": kind,
        "source": "ThreatFox",
        "source_url": RECORDS_URL,
        "status": "unavailable",
        "matches": [],
    }
    auth_key = os.environ.get("THREATFOX_AUTH_KEY", "").strip()
    if not auth_key:
        return {**result, "reason": "ThreatFox authentication key is not configured on the server."}

    # An IP search can return address-and-port candidates. Compare addresses locally.
    body = json.dumps({
        "query": "search_ioc",
        "search_term": indicator,
        "exact_match": kind == "domain",
    })
    try:
        with closing(HTTPSConnection(HOST, timeout=8)) as connection:
            connection.request("POST", API_PATH, body=body, headers={
                "Auth-Key": auth_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
            with connection.getresponse() as response:
                if response.status != 200:
                    return {**result, "reason": f"ThreatFox returned HTTP {response.status}."}
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            return {**result, "reason": "ThreatFox returned more data than this lookup can process."}
        data = json.loads(raw)
    except (OSError, HTTPException, ValueError):
        return {**result, "reason": "The ThreatFox response could not be retrieved or read."}

    if not isinstance(data, dict):
        return {**result, "reason": "ThreatFox returned an unexpected response."}
    status = data.get("query_status")
    if status == "no_result":
        return {**result, "status": "no_match", "reason": "ThreatFox returned no records."}
    records = data.get("data")
    if status != "ok" or not isinstance(records, list):
        return {**result, "reason": "ThreatFox did not complete the lookup successfully."}

    for record in records:
        if not isinstance(record, dict) or not matches_indicator(record, indicator, kind):
            continue
        record_id = str(record.get("id", ""))
        result["matches"].append({
            "ioc": record["ioc"],
            "source_url": f"{RECORDS_URL}ioc/{record_id}/" if record_id.isascii() and record_id.isdigit() else RECORDS_URL,
            "classification": record.get("threat_type"),
            "malware": record.get("malware_printable") or record.get("malware"),
            "confidence": record.get("confidence_level"),
            "first_seen": record.get("first_seen"),
            "last_seen": record.get("last_seen"),
        })
    if result["matches"]:
        return {**result, "status": "matched", "reason": "At least one ThreatFox record matched the indicator."}
    return {**result, "status": "no_match", "reason": "No returned ThreatFox record matched the normalized indicator."}
