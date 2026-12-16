"""
Project #3 — mitmproxy addon to scan YOUR OWN phone's TLS traffic for biometric
exfiltration. Run your device through mitmproxy (with its CA installed on the
device) and load this addon; it records every destination and flags any
request/response whose body or headers contain biometric-looking data.

Run:
    mitmdump -s biometric_scan.py --set confdir=~/.mitmproxy
    # point the phone's Wi-Fi proxy at <laptop-ip>:8080 and install the mitm CA

Output: biometric_hits.jsonl (flagged flows) + console summary.
Scope: a device you own, for this course study only.
"""
import json
import re
import time
from mitmproxy import http

SUSPECT = re.compile(
    rb"(finger|biometric|template|minuti|faceid|face_id|iris|voiceprint|"
    rb"android\.hardware\.fingerprint|BiometricPrompt)", re.I)

HITS = "biometric_hits.jsonl"
seen_hosts = {}


def _scan(blob: bytes):
    if not blob:
        return []
    return sorted(set(m.group(0).decode("latin1").lower()
                      for m in SUSPECT.finditer(blob)))


def request(flow: http.HTTPFlow):
    host = flow.request.pretty_host
    seen_hosts[host] = seen_hosts.get(host, 0) + 1
    hits = _scan(flow.request.raw_content or b"") + \
        _scan("\n".join(f"{k}: {v}" for k, v in flow.request.headers.items()).encode())
    if hits:
        rec = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "direction": "request",
            "host": host,
            "url": flow.request.pretty_url,
            "method": flow.request.method,
            "matched": hits,
            "body_preview": (flow.request.get_text(strict=False) or "")[:300],
        }
        with open(HITS, "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"[BIOMETRIC-HIT] {flow.request.method} {host} -> {hits}")


def response(flow: http.HTTPFlow):
    hits = _scan(flow.response.raw_content or b"")
    if hits:
        print(f"[BIOMETRIC-HIT:resp] {flow.request.pretty_host} -> {hits}")


def done():
    print("\n=== Destinations contacted (host: count) ===")
    for h, c in sorted(seen_hosts.items(), key=lambda x: -x[1]):
        print(f"  {c:5d}  {h}")
    print(f"\nFlagged flows written to {HITS}")
