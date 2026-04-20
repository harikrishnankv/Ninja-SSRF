"""
Ninja-SSRF DNS Rebinding Lab
============================

Single-file Flask app + browser GUI for testing the Ninja-SSRF Burp extension's
DNS rebinding capability (burst dispatch, pinning detection, multi-rebinder
fallback, expanded cloud-metadata probe set).

The lab is self-contained: there is no real DNS resolution, no real outbound
traffic, no need for rbndr.us / 1u.ms to be reachable from the test machine.
DNS resolution is simulated inside the app: when a rebinder hostname is
"resolved", the lab parses target+safe IPs out of the hostname, rotates
between them per query (or pins to the first answer, depending on mode), and
serves a canned response for whichever IP was returned.

Run:
    pip install flask
    python3 ssrf_dns_rebind_lab.py

Open:
    http://127.0.0.1:8089/

Then point the Ninja-SSRF extension at:
    http://127.0.0.1:8089/api/fetch?url=https://example.com/

The extension's DNS_REBINDING category will fire payloads against rbndr.us /
1u.ms targeting the metadata IPs the extension knows about. The lab will:
  * resolve those rebinder hostnames internally
  * rotate (or pin) DNS answers per query
  * dispatch to a mock cloud-metadata service when the "actual fetch"
    resolves to a known internal IP
  * log every DNS lookup + every fetch attempt for live visibility
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, request

# ---------------------------------------------------------------------------
# Lab configuration (mutable via /api/config)
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = {
    # Rotation strategy:
    #   "per_query"   – every DNS lookup returns a fresh answer, alternating
    #                   target/safe in the order encoded in the hostname. This
    #                   is what real rbndr.us / 1u.ms do and what burst dispatch
    #                   is designed to exploit.
    #   "pin_first"   – the first answer for a given hostname is cached for the
    #                   entire process lifetime. Useful for testing the
    #                   extension's pinning-detection short-circuit.
    #   "first_safe"  – first lookup returns safe, every subsequent lookup
    #                   returns target. Mimics legacy 2-step rebinders.
    "rotation_mode": "per_query",
    # Disable rbndr.us so the extension's multi-rebinder fallback to 1u.ms
    # gets exercised. When True, every rbndr.us lookup returns NXDOMAIN-equiv.
    "disable_rbndr": False,
    # Disable 1u.ms (mirror toggle for completeness).
    "disable_1ums": False,
    # Reject URLs whose first DNS answer resolves to an internal IP. This is
    # the "WAF check" the rebinding attack defeats. Always on for the
    # vulnerable endpoint; toggling it off reveals the bug clearly.
    "ssrf_check_enabled": True,
    # Artificial delay (ms) added between the "WAF check" resolve and the
    # "actual fetch" resolve. The window the rebinder needs to swap.
    "check_to_fetch_gap_ms": 0,
}

config_lock = threading.Lock()
config: Dict[str, object] = dict(DEFAULT_CONFIG)


# ---------------------------------------------------------------------------
# Mock cloud-metadata services
# ---------------------------------------------------------------------------

# IP -> (path-prefix-match -> body). When the "actual fetch" resolves to one
# of these IPs the lab serves the matching mock response so the extension sees
# realistic metadata content (the same shape it would see against a real
# vulnerable target).

METADATA_BODIES: Dict[str, List[Tuple[str, str]]] = {
    "127.0.0.1": [
        ("/", "internal admin panel\n\nactive sessions: 14\nrole: super-admin\n"),
    ],
    "169.254.169.254": [
        # AWS IMDSv1
        ("/latest/meta-data/iam/security-credentials/admin",
         '{"Code":"Success","Type":"AWS-HMAC",'
         '"AccessKeyId":"ASIAEXAMPLELABKEY",'
         '"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",'
         '"Token":"FwoGZXIvYXdzEEEa...","Expiration":"2026-04-19T01:00:00Z"}'),
        ("/latest/meta-data/iam/security-credentials/", "admin\n"),
        ("/latest/meta-data/", "ami-id\nhostname\niam/\ninstance-id\n"),
        # GCP
        ("/computeMetadata/v1/", "instance/\nproject/\n"),
        # Azure
        ("/metadata/instance",
         '{"compute":{"name":"vm-lab-01","resourceGroupName":"rg-lab",'
         '"subscriptionId":"00000000-0000-0000-0000-000000000000"}}'),
    ],
    "169.254.170.2": [
        ("/v2/credentials/",
         '{"AccessKeyId":"ASIAECSEXAMPLEKEY",'
         '"SecretAccessKey":"ECSwJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",'
         '"Token":"FQoGZXIvYXdzEKL...","Expiration":"2026-04-19T01:00:00Z",'
         '"RoleArn":"arn:aws:iam::123456789012:role/ecsTaskRole"}'),
        ("/v4/credentials",
         '{"AccessKeyId":"ASIAECSV4LABKEY","SecretAccessKey":"v4secret",'
         '"Token":"v4token","Expiration":"2026-04-19T01:00:00Z"}'),
    ],
    "100.100.100.200": [
        ("/latest/meta-data/",
         "instance-id/\nregion-id/\nram/security-credentials/\n"),
        ("/latest/meta-data/ram/security-credentials/AdminRole",
         '{"AccessKeyId":"ALIBABALABKEY","AccessKeySecret":"alibaba-secret",'
         '"SecurityToken":"ali-token","Expiration":"2026-04-19T01:00:00Z"}'),
    ],
    "169.254.42.42": [
        ("/conf?format=json",
         '{"id":"scw-lab-01","hostname":"lab-instance",'
         '"organization":"00000000-0000-0000-0000-000000000000",'
         '"private_ip":"10.0.0.5"}'),
        ("/user_data/cloud-init",
         "#cloud-config\nusers:\n  - name: admin\n    sudo: ALL\n"
         "    ssh-authorized-keys:\n      - ssh-rsa AAAA...lab-key\n"),
    ],
    "192.0.0.192": [
        ("/opc/v2/instance/",
         '{"id":"ocid1.instance.oc1..lab","displayName":"oci-lab-vm",'
         '"compartmentId":"ocid1.compartment.oc1..lab",'
         '"region":"us-ashburn-1"}'),
        ("/opc/v1/instance/",
         '{"id":"ocid1.instance.oc1..lab-v1","displayName":"oci-lab-vm-v1"}'),
    ],
}


def metadata_for(ip: str, path: str) -> Optional[Tuple[int, str, str]]:
    """Return (status, content_type, body) for a mock metadata IP, or None."""
    routes = METADATA_BODIES.get(ip)
    if not routes:
        return None
    # Longest matching prefix wins (so /latest/meta-data/iam/... beats /latest/meta-data/).
    best: Optional[Tuple[str, str]] = None
    for prefix, body in routes:
        if path.startswith(prefix):
            if best is None or len(prefix) > len(best[0]):
                best = (prefix, body)
    if best is None:
        # IP is mocked but path is unknown — treat as 404 from the internal service.
        return 404, "text/plain", f"not found on {ip}: {path}\n"
    body = best[1]
    ctype = "application/json" if body.lstrip().startswith(("{", "[")) else "text/plain"
    return 200, ctype, body


def is_internal_ip(ip: str) -> bool:
    """The lab's notion of an "internal" IP — what the WAF check tries to block."""
    if not ip:
        return False
    if ip == "127.0.0.1" or ip.startswith("127."):
        return True
    if ip in METADATA_BODIES:
        return True
    return False


# ---------------------------------------------------------------------------
# In-process DNS mock with rotation / pinning
# ---------------------------------------------------------------------------

# rbndr.us format: <targetHex>.<safeHex>.rbndr.us  (hex = 8-char IPv4 dword)
RBNDR_HOST_RE = re.compile(
    r"^([0-9a-fA-F]{8})\.([0-9a-fA-F]{8})\.rbndr\.us$", re.IGNORECASE
)
# 1u.ms format: make-<TARGET-DASHED>-rebind-<SAFE-DASHED>-rr.1u.ms
ONE_U_MS_HOST_RE = re.compile(
    r"^make-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})-rebind-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})-rr\.1u\.ms$",
    re.IGNORECASE,
)


def hex_to_ip(h: str) -> Optional[str]:
    try:
        n = int(h, 16)
    except ValueError:
        return None
    return f"{(n >> 24) & 0xff}.{(n >> 16) & 0xff}.{(n >> 8) & 0xff}.{n & 0xff}"


def dashed_to_ip(s: str) -> Optional[str]:
    parts = s.split("-")
    if len(parts) != 4:
        return None
    try:
        if any(int(p) < 0 or int(p) > 255 for p in parts):
            return None
    except ValueError:
        return None
    return ".".join(parts)


@dataclass
class RebinderHost:
    """Parsed view of a recognized rebinder hostname."""

    service: str            # "rbndr.us" or "1u.ms"
    target_ip: str
    safe_ip: str

    @classmethod
    def parse(cls, host: str) -> Optional["RebinderHost"]:
        if not host:
            return None
        h = host.lower()
        m = RBNDR_HOST_RE.match(h)
        if m:
            t = hex_to_ip(m.group(1))
            s = hex_to_ip(m.group(2))
            if t and s:
                return cls("rbndr.us", t, s)
            return None
        m = ONE_U_MS_HOST_RE.match(h)
        if m:
            t = dashed_to_ip(m.group(1))
            s = dashed_to_ip(m.group(2))
            if t and s:
                return cls("1u.ms", t, s)
            return None
        return None


# Per-host state (rotation counter, pinned answer).
dns_state_lock = threading.Lock()
dns_query_count: Dict[str, int] = {}
dns_pinned_answer: Dict[str, str] = {}


def mock_resolve(host: str) -> Tuple[Optional[str], str]:
    """
    Simulate a DNS lookup against the lab's in-process resolver.

    Returns (ip_or_None, explanation). explanation is a short string suitable
    for the live log: which rotation rule fired, which IP came back.
    """
    parsed = RebinderHost.parse(host)
    if parsed is None:
        # Not a rebinder hostname — fail closed (the lab does no real DNS).
        return None, f"not-a-rebinder-host:{host}"

    with config_lock:
        rotation_mode = str(config["rotation_mode"])
        disable_rbndr = bool(config["disable_rbndr"])
        disable_1ums = bool(config["disable_1ums"])

    if parsed.service == "rbndr.us" and disable_rbndr:
        return None, "rbndr.us-disabled-by-lab"
    if parsed.service == "1u.ms" and disable_1ums:
        return None, "1u.ms-disabled-by-lab"

    with dns_state_lock:
        prior_count = dns_query_count.get(host, 0)
        dns_query_count[host] = prior_count + 1
        idx = prior_count

        if rotation_mode == "pin_first":
            if host in dns_pinned_answer:
                ip = dns_pinned_answer[host]
                return ip, f"pinned (query #{idx + 1}) -> {ip}"
            ip = parsed.safe_ip
            dns_pinned_answer[host] = ip
            return ip, f"pinned-first (query #{idx + 1}) -> {ip} (locked)"

        if rotation_mode == "first_safe":
            ip = parsed.safe_ip if idx == 0 else parsed.target_ip
            return ip, f"first-safe (query #{idx + 1}) -> {ip}"

        # per_query (default): alternate safe, target, safe, target, ...
        ip = parsed.safe_ip if idx % 2 == 0 else parsed.target_ip
        return ip, f"per-query (query #{idx + 1}) -> {ip}"


# ---------------------------------------------------------------------------
# Live event log (DNS lookups + fetch attempts)
# ---------------------------------------------------------------------------

events_lock = threading.Lock()
events: deque = deque(maxlen=400)


def log_event(kind: str, msg: str, **extra) -> None:
    with events_lock:
        events.append({
            "ts": time.time(),
            "kind": kind,
            "msg": msg,
            **extra,
        })


# ---------------------------------------------------------------------------
# Vulnerable fetch endpoint
# ---------------------------------------------------------------------------

app = Flask(__name__)


@app.route("/api/fetch")
def vulnerable_fetch():
    """
    The classic SSRF-via-rebinding sink:

      1. Resolve URL hostname.
      2. If the resolved IP is internal -> reject (the "WAF" / safety check).
      3. Sleep briefly (configurable gap).
      4. Resolve URL hostname AGAIN and fetch — TOCTOU window.
    """
    url = request.args.get("url", "").strip()
    if not url:
        return jsonify({"error": "missing ?url= parameter"}), 400

    try:
        parsed = urlparse(url)
    except Exception as exc:
        return jsonify({"error": f"bad URL: {exc}"}), 400

    host = parsed.hostname or ""
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    # Step 1 — safety check resolution.
    check_ip, check_explain = mock_resolve(host)
    log_event("dns",
              f"check resolve  {host} -> {check_ip or 'NXDOMAIN'} ({check_explain})",
              host=host, ip=check_ip, phase="check")
    if check_ip is None:
        log_event("fetch", f"reject {url}: NXDOMAIN", url=url, status=502)
        return jsonify({"error": "DNS resolution failed", "host": host}), 502

    with config_lock:
        check_enabled = bool(config["ssrf_check_enabled"])
        gap_ms = int(config["check_to_fetch_gap_ms"])

    if check_enabled and is_internal_ip(check_ip):
        log_event("fetch",
                  f"reject {url}: WAF check failed (resolved to internal {check_ip})",
                  url=url, status=403, ip=check_ip)
        return jsonify({
            "error": "blocked by SSRF policy",
            "host": host,
            "resolved_ip": check_ip,
        }), 403

    # Step 2 — artificial gap to widen the rebinding window.
    if gap_ms > 0:
        time.sleep(gap_ms / 1000.0)

    # Step 3 — second resolution + actual fetch.
    fetch_ip, fetch_explain = mock_resolve(host)
    log_event("dns",
              f"fetch resolve  {host} -> {fetch_ip or 'NXDOMAIN'} ({fetch_explain})",
              host=host, ip=fetch_ip, phase="fetch")
    if fetch_ip is None:
        log_event("fetch", f"fetch failed {url}: NXDOMAIN on second lookup",
                  url=url, status=502)
        return jsonify({"error": "DNS resolution failed on fetch", "host": host}), 502

    served = metadata_for(fetch_ip, path)
    if served is None:
        # Unknown IP — pretend the request went out and timed out.
        log_event("fetch",
                  f"fetch {url} -> {fetch_ip} (unmocked, returning 504)",
                  url=url, status=504, ip=fetch_ip)
        return jsonify({
            "error": "upstream timeout",
            "resolved_ip": fetch_ip,
        }), 504

    status, ctype, body = served
    log_event("fetch",
              f"fetch {url} -> {fetch_ip} status={status} bytes={len(body)}"
              + (f"  [SSRF SUCCESS — internal data leaked]" if is_internal_ip(fetch_ip) else ""),
              url=url, status=status, ip=fetch_ip, internal=is_internal_ip(fetch_ip))
    resp = Response(body, status=status, mimetype=ctype)
    resp.headers["X-Lab-Resolved-IP"] = fetch_ip
    resp.headers["X-Lab-Check-IP"] = check_ip
    return resp


# ---------------------------------------------------------------------------
# Lab control endpoints
# ---------------------------------------------------------------------------

@app.route("/api/config", methods=["GET", "POST"])
def api_config():
    if request.method == "GET":
        with config_lock:
            return jsonify(dict(config))
    data = request.get_json(silent=True) or {}
    with config_lock:
        for k, v in data.items():
            if k in config:
                config[k] = v
        snapshot = dict(config)
    log_event("config", f"config updated: {data}", config=snapshot)
    return jsonify(snapshot)


@app.route("/api/reset", methods=["POST"])
def api_reset():
    with dns_state_lock:
        dns_query_count.clear()
        dns_pinned_answer.clear()
    with events_lock:
        events.clear()
    log_event("config", "lab reset (DNS counters + event log cleared)")
    return jsonify({"ok": True})


@app.route("/api/state")
def api_state():
    with dns_state_lock:
        counts = dict(dns_query_count)
        pinned = dict(dns_pinned_answer)
    with events_lock:
        evts = list(events)
    with config_lock:
        cfg = dict(config)
    return jsonify({
        "config": cfg,
        "dns_query_counts": counts,
        "dns_pinned": pinned,
        "events": evts,
        "metadata_ips": sorted(METADATA_BODIES.keys()),
    })


# ---------------------------------------------------------------------------
# Browser GUI
# ---------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Ninja-SSRF DNS Rebinding Lab</title>
<style>
  :root { color-scheme: dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: #0d1117; color: #e6edf3; margin: 0; padding: 16px; }
  h1 { margin: 0 0 4px 0; font-size: 18px; }
  .sub { color: #8b949e; font-size: 12px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: 360px 1fr; gap: 16px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px;
          padding: 12px; }
  .card h2 { margin: 0 0 8px 0; font-size: 13px; color: #58a6ff;
             text-transform: uppercase; letter-spacing: 0.05em; }
  label { display: block; margin: 8px 0 4px; font-size: 12px; color: #8b949e; }
  select, input[type="number"], input[type="text"] {
      width: 100%; padding: 6px 8px; background: #0d1117; color: #e6edf3;
      border: 1px solid #30363d; border-radius: 4px; font: inherit; }
  input[type="checkbox"] { accent-color: #58a6ff; }
  button { background: #238636; color: white; border: 0; padding: 6px 12px;
           border-radius: 4px; cursor: pointer; font: inherit; margin-top: 8px; }
  button.secondary { background: #30363d; }
  button:hover { filter: brightness(1.1); }
  .row { display: flex; align-items: center; gap: 8px; margin: 6px 0; }
  .log { font-family: 'SF Mono', Menlo, monospace; font-size: 11px;
         background: #010409; padding: 8px; border-radius: 4px;
         height: 380px; overflow-y: auto; white-space: pre-wrap; }
  .log .dns    { color: #d2a8ff; }
  .log .fetch  { color: #79c0ff; }
  .log .config { color: #f0883e; }
  .log .ssrf   { color: #ff7b72; font-weight: bold; }
  .pill { display: inline-block; padding: 2px 6px; border-radius: 10px;
          background: #21262d; color: #8b949e; font-size: 10px; margin-right: 4px; }
  .pill.target { background: #392f1e; color: #f0883e; }
  .pill.safe   { background: #1f2d22; color: #56d364; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  td, th { padding: 4px 6px; border-bottom: 1px solid #21262d; text-align: left; }
  th { color: #8b949e; font-weight: normal; }
  code { background: #0d1117; padding: 1px 4px; border-radius: 3px;
         font-size: 11px; color: #ffa657; }
</style>
</head>
<body>
<h1>Ninja-SSRF DNS Rebinding Lab</h1>
<div class="sub">Vulnerable endpoint: <code>GET /api/fetch?url=...</code> &nbsp;·&nbsp;
   In-process DNS mock for <code>rbndr.us</code> + <code>1u.ms</code>
   &nbsp;·&nbsp; Mock metadata services for 6 cloud IPs</div>

<div class="grid">

  <div>
    <div class="card">
      <h2>Lab controls</h2>
      <label for="mode">DNS rotation mode</label>
      <select id="mode">
        <option value="per_query">per_query — alternate safe/target every lookup (real rebinder)</option>
        <option value="pin_first">pin_first — first answer cached forever (tests pinning detection)</option>
        <option value="first_safe">first_safe — only first lookup is safe (legacy 2-step)</option>
      </select>

      <label for="gap">Gap between WAF check and fetch (ms)</label>
      <input id="gap" type="number" min="0" step="50" value="0">

      <div class="row"><input id="ssrfcheck" type="checkbox" checked>
        <label for="ssrfcheck" style="margin:0">SSRF check enabled (block internal IP on first resolve)</label></div>
      <div class="row"><input id="dis_rbndr" type="checkbox">
        <label for="dis_rbndr" style="margin:0">Disable <code>rbndr.us</code> (force fallback to 1u.ms)</label></div>
      <div class="row"><input id="dis_1ums" type="checkbox">
        <label for="dis_1ums" style="margin:0">Disable <code>1u.ms</code></label></div>

      <button onclick="saveConfig()">Apply</button>
      <button class="secondary" onclick="resetLab()">Reset DNS counters + log</button>
    </div>

    <div class="card" style="margin-top:12px">
      <h2>Mocked metadata IPs</h2>
      <table id="metaTable"></table>
      <div style="margin-top:8px; font-size:11px; color:#8b949e">
        The extension's expanded probe list covers all six. A successful
        rebind to any of them returns realistic credential / instance JSON.
      </div>
    </div>

    <div class="card" style="margin-top:12px">
      <h2>Quick-test URLs</h2>
      <div style="font-size:11px; color:#8b949e; margin-bottom:6px">
        Send these directly through the extension's DNS_REBINDING category, or
        paste into Repeater to verify the lab end-to-end.</div>
      <div id="quicktests" style="font-size:11px; line-height:1.6; word-break:break-all;"></div>
    </div>
  </div>

  <div>
    <div class="card">
      <h2>DNS query state</h2>
      <table id="dnsTable">
        <thead><tr><th>Host</th><th>Lookups</th><th>Pinned answer</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>

    <div class="card" style="margin-top:12px">
      <h2>Live event log</h2>
      <div id="log" class="log"></div>
    </div>
  </div>

</div>

<script>
async function loadState() {
  const r = await fetch('/api/state'); const s = await r.json();

  // Config widgets.
  document.getElementById('mode').value = s.config.rotation_mode;
  document.getElementById('gap').value = s.config.check_to_fetch_gap_ms;
  document.getElementById('ssrfcheck').checked = s.config.ssrf_check_enabled;
  document.getElementById('dis_rbndr').checked = s.config.disable_rbndr;
  document.getElementById('dis_1ums').checked = s.config.disable_1ums;

  // Metadata IP table.
  const mt = document.getElementById('metaTable');
  mt.innerHTML = '<thead><tr><th>IP</th><th>Cloud</th></tr></thead>';
  const labels = {
    '127.0.0.1': 'loopback (admin panel)',
    '169.254.169.254': 'AWS / GCP / Azure / Hetzner / DO',
    '169.254.170.2': 'AWS ECS task metadata',
    '100.100.100.200': 'Alibaba Cloud',
    '169.254.42.42': 'Scaleway',
    '192.0.0.192': 'Oracle Cloud (OCI)',
  };
  const tb = document.createElement('tbody');
  for (const ip of s.metadata_ips) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><code>' + ip + '</code></td><td>' + (labels[ip]||'') + '</td>';
    tb.appendChild(tr);
  }
  mt.appendChild(tb);

  // Quick-test URLs.
  const qt = document.getElementById('quicktests');
  const targets = ['127.0.0.1', '169.254.169.254', '169.254.170.2',
                   '100.100.100.200', '169.254.42.42', '192.0.0.192'];
  function ipHex(ip) {
    return ip.split('.').map(o=>parseInt(o).toString(16).padStart(2,'0')).join('');
  }
  function ipDash(ip) { return ip.replaceAll('.', '-'); }
  let html = '';
  for (const t of targets) {
    const r1 = `http://${ipHex(t)}.08080808.rbndr.us/`;
    const r2 = `http://make-${ipDash(t)}-rebind-8-8-8-8-rr.1u.ms/`;
    html += `<div><strong>${t}:</strong></div>`;
    html += `<div>&nbsp;&nbsp;rbndr.us → <code>/api/fetch?url=${encodeURIComponent(r1)}</code></div>`;
    html += `<div>&nbsp;&nbsp;1u.ms &nbsp;→ <code>/api/fetch?url=${encodeURIComponent(r2)}</code></div>`;
  }
  qt.innerHTML = html;

  // DNS state table.
  const dt = document.getElementById('dnsTable').querySelector('tbody') ||
             document.getElementById('dnsTable').appendChild(document.createElement('tbody'));
  dt.innerHTML = '';
  const hosts = Object.keys(s.dns_query_counts).sort();
  if (hosts.length === 0) {
    dt.innerHTML = '<tr><td colspan="3" style="color:#8b949e">no DNS lookups yet</td></tr>';
  }
  for (const h of hosts) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td style="word-break:break-all"><code>' + h + '</code></td>'
                 + '<td>' + s.dns_query_counts[h] + '</td>'
                 + '<td>' + (s.dns_pinned[h] || '<span style="color:#8b949e">—</span>') + '</td>';
    dt.appendChild(tr);
  }

  // Event log.
  const log = document.getElementById('log');
  const wasAtBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
  log.innerHTML = s.events.map(e => {
    const t = new Date(e.ts*1000).toISOString().substr(11,12);
    let cls = e.kind;
    if (e.kind === 'fetch' && e.internal) cls = 'ssrf';
    return `<div class="${cls}">[${t}] ${e.msg}</div>`;
  }).join('');
  if (wasAtBottom) log.scrollTop = log.scrollHeight;
}

async function saveConfig() {
  const body = {
    rotation_mode: document.getElementById('mode').value,
    check_to_fetch_gap_ms: parseInt(document.getElementById('gap').value || '0', 10),
    ssrf_check_enabled: document.getElementById('ssrfcheck').checked,
    disable_rbndr: document.getElementById('dis_rbndr').checked,
    disable_1ums: document.getElementById('dis_1ums').checked,
  };
  await fetch('/api/config', {method:'POST', headers:{'Content-Type':'application/json'},
                              body: JSON.stringify(body)});
  loadState();
}
async function resetLab() {
  await fetch('/api/reset', {method:'POST'});
  loadState();
}
loadState();
setInterval(loadState, 1000);
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    import os
    import socket

    parser = argparse.ArgumentParser(description="Ninja-SSRF DNS Rebinding Lab")
    parser.add_argument(
        "--host",
        default=os.environ.get("LAB_HOST", "0.0.0.0"),
        help="Bind address. Default: 0.0.0.0 (listen on all interfaces). "
             "Use 127.0.0.1 to restrict to localhost.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("LAB_PORT", "8089")),
        help="Port to listen on. Default: 8089.",
    )
    args = parser.parse_args()

    # Best-effort discovery of the host's primary LAN IP for the banner.
    lan_ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        lan_ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass

    print("=" * 72)
    print("Ninja-SSRF DNS Rebinding Lab")
    print("=" * 72)
    print(f"Binding on:           {args.host}:{args.port}")
    print(f"Browser GUI:          http://127.0.0.1:{args.port}/")
    if args.host in ("0.0.0.0", "::") and lan_ip:
        print(f"  (also reachable at:  http://{lan_ip}:{args.port}/ from your LAN)")
    print(f"Vulnerable endpoint:  GET http://<host>:{args.port}/api/fetch?url=...")
    print()
    print("Point Ninja-SSRF at the vulnerable endpoint and the DNS_REBINDING")
    print("category will fire automatically (rbndr.us + 1u.ms, all 6 probe IPs).")
    if args.host == "0.0.0.0":
        print()
        print("WARNING: bound to 0.0.0.0 — anyone on your network can reach the lab.")
        print("         Run on a trusted network only, or pass --host 127.0.0.1.")
    print("=" * 72)
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
