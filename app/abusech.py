import json
import os
import re
import ssl
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from urllib.parse import urlencode

import truststore

MAX_RESPONSE_BYTES = 2_000_000


def post_form(host, path, fields, key):
    # Use system trust so Windows can retrieve missing intermediate certificates.
    tls = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with closing(HTTPSConnection(host, timeout=8, context=tls)) as connection:
        connection.request("POST", path, body=urlencode(fields), headers={
            "Auth-Key": key,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        })
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"Feed returned HTTP {response.status}.")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Feed response exceeded the size limit.")
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise ValueError("Feed returned unreadable JSON.") from error
    if not isinstance(data, dict):
        raise ValueError("Feed returned an unexpected response.")
    return data


def lookup_url(url, data, source_url):
    if data.get("url") != url:
        raise ValueError("The returned URL did not match the submitted URL.")
    record_id = str(data.get("id", ""))
    return [{
        "ioc": url,
        "source_url": f"{source_url}url/{record_id}/" if re.fullmatch(r"[0-9]+", record_id) else source_url,
        "classification": data.get("threat"),
        "feed_status": data.get("url_status"),
        "first_seen": data.get("date_added"),
        "last_seen": data.get("last_online"),
    }]


def lookup_hash(digest, data, source_url):
    field = {32: "md5_hash", 40: "sha1_hash", 64: "sha256_hash"}[len(digest)]
    rows = data.get("data")
    if not isinstance(rows, list):
        raise ValueError("Feed did not return hash metadata.")
    matches = []
    for row in rows:
        if not isinstance(row, dict) or str(row.get(field, "")).lower() != digest:
            continue
        sha256 = str(row.get("sha256_hash", "")).lower()
        matches.append({
            "ioc": digest,
            "source_url": f"{source_url}sample/{sha256}/" if re.fullmatch(r"[0-9a-f]{64}", sha256) else source_url,
            "classification": row.get("file_type"),
            "malware": row.get("signature"),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
        })
    return matches


def lookup_url_or_hash(indicator, kind):
    if kind == "url":
        source, root = "URLhaus", "https://urlhaus.abuse.ch/"
        host, path = "urlhaus-api.abuse.ch", "/v1/url/"
        fields, no_match = {"url": indicator}, "no_results"
        key_name, parse = "URLHAUS_AUTH_KEY", lookup_url
    else:
        source, root = "MalwareBazaar", "https://bazaar.abuse.ch/"
        host, path = "mb-api.abuse.ch", "/api/v1/"
        fields, no_match = {"query": "get_info", "hash": indicator}, "hash_not_found"
        key_name, parse = "MALWAREBAZAAR_AUTH_KEY", lookup_hash

    result = {
        "indicator": indicator, "type": kind, "source": source, "source_url": root,
        "status": "unavailable", "matches": [],
    }
    key = next((value for name in (key_name, "ABUSECH_AUTH_KEY", "THREATFOX_AUTH_KEY")
                if (value := os.environ.get(name, "").strip())), None)
    if not key:
        return {**result, "reason": f"{source} authentication key is not configured on the server."}
    try:
        data = post_form(host, path, fields, key)
        status = data.get("query_status")
        if status == no_match:
            return {**result, "status": "no_match", "reason": f"{source} returned no records."}
        if status != "ok":
            return {**result, "reason": f"{source} did not complete the lookup successfully."}
        matches = parse(indicator, data, root)
    except (OSError, HTTPException):
        return {**result, "reason": f"{source} could not be reached."}
    except ValueError as error:
        return {**result, "reason": str(error)}
    if not matches:
        return {**result, "status": "no_match", "reason": f"No returned {source} record matched the indicator."}
    return {**result, "status": "matched", "reason": f"{source} returned matching metadata.", "matches": matches}
