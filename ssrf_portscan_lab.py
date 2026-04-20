"""SSRF Port-Scan Validation Lab (single-file, browser GUI).

Mirrors the port topology you provided so you can point Ninja-SSRF at
http://<lab-host>:8765/api/fetch?url=... and verify the new scoring +
service-fingerprint pipeline classifies every port correctly:

  open     -> realistic banner / HTTP body returned via the SSRF endpoint
  filtered -> the SSRF endpoint sleeps then returns 504 (no body)
  closed   -> the SSRF endpoint returns 502 with ECONNREFUSED-style body

Default lab-bind port is 8765 so it does not collide with anything in the
emulated topology.  Override with PORT_LAB_PORT env var if you need to.

Run:    python3 ssrf_portscan_lab.py
Open:   http://<host>:8765/

Endpoints:
  GET  /                  -> Browser GUI (live log + topology + manual fetch)
  GET  /api/fetch?url=... -> SSRF-vulnerable proxy (the SUT for Ninja-SSRF)
  GET  /api/state         -> JSON: configured topology + recent log entries
  POST /api/clear-log     -> Clear the in-memory request log
  POST /api/toggle?port=N -> Flip a port's state (open <-> filtered <-> closed)

The fetch endpoint deliberately accepts any URL (no allow-list) and routes
based on the URL host:port and scheme so SSRF probes (http, https, gopher)
behave the way a real proxy-style fetcher would.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlsplit, unquote

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

LAB_BIND = os.environ.get("PORT_LAB_BIND", "0.0.0.0")
LAB_PORT = int(os.environ.get("PORT_LAB_PORT", "8765"))
FILTERED_DELAY_S = float(os.environ.get("PORT_LAB_FILTERED_DELAY", "2.5"))

REQUEST_LOG: List[dict] = []
LOG_LOCK = threading.Lock()
LOG_MAX = 2000


# ---------------------------------------------------------------------------
# Port topology (matches the nmap output supplied by the user)
# ---------------------------------------------------------------------------

@dataclass
class PortSpec:
    port: int
    state: str            # "open" | "filtered" | "closed"
    service: str          # human-readable label
    proto_hint: str       # "http" | "tcp"
    banner_http: str = ""    # used when probed via http(s)://host:port/
    banner_raw: str = ""     # used when probed via gopher:// or non-HTTP scheme
    headers: Dict[str, str] = field(default_factory=dict)


def _http(html: str, server: str = "nginx", ctype: str = "text/html; charset=utf-8") -> Dict:
    return {"banner_http": html, "headers": {"Server": server, "Content-Type": ctype}}


PORTS: Dict[int, PortSpec] = {}


def add_port(spec: PortSpec) -> None:
    PORTS[spec.port] = spec


# Filtered ports (drop / timeout) ------------------------------------------------
for p, svc in [
    (20, "ftp-data"),
    (21, "ftp"),
    (25, "smtp"),
    (80, "http"),
    (443, "https"),
    (5431, "park-agent"),
    (50000, "ibm-db2 / unknown"),
]:
    add_port(PortSpec(port=p, state="filtered", service=svc, proto_hint="tcp"))


# Open ports with realistic banners --------------------------------------------
add_port(PortSpec(
    port=22, state="open", service="ssh", proto_hint="tcp",
    banner_raw="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
))
add_port(PortSpec(
    port=111, state="open", service="rpcbind", proto_hint="tcp",
    banner_raw=("\x80\x00\x00\x28" "\x00\x00\x00\x00" "\x00\x00\x00\x01" "rpcbind v4 portmap ready\n"),
))
add_port(PortSpec(
    port=2049, state="open", service="nfs", proto_hint="tcp",
    banner_raw=("\x80\x00\x00\x18NFSv4 OK\n"),
))
add_port(PortSpec(
    port=2222, state="open", service="EtherNetIP-1 / SSH-alt", proto_hint="tcp",
    banner_raw="SSH-2.0-OpenSSH_for_Ethernet/IP_bridge\r\n",
))
add_port(PortSpec(
    port=3389, state="open", service="ms-wbt-server (RDP)", proto_hint="tcp",
    # Connection cookie + X.224 negotiation reject (typical RDP banner-ish bytes)
    banner_raw=("\x03\x00\x00\x13\x0e\xd0\x00\x00\x00\x00\x00\x02\x00\x08\x00\x00\x00\x00\x00"),
))
add_port(PortSpec(
    port=5000, state="open", service="upnp / docker-registry", proto_hint="http",
    banner_http=(
        '<?xml version="1.0"?>\n'
        '<root xmlns="urn:schemas-upnp-org:device-1-0">\n'
        '  <specVersion><major>1</major><minor>0</minor></specVersion>\n'
        '  <device>\n'
        '    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>\n'
        '    <friendlyName>SSRF Lab UPnP</friendlyName>\n'
        '    <UDN>uuid:b4f6e3c0-1234-4abc-9def-aabbccddeeff</UDN>\n'
        '  </device>\n'
        '</root>'
    ),
    headers={"Server": "MiniUPnPd/2.2.1 SSRF-LAB", "Content-Type": "text/xml"},
))
add_port(PortSpec(
    port=5001, state="open", service="commplex-link / generic", proto_hint="http",
    banner_http='{"status":"ok","name":"commplex-link","version":"1.0.3"}',
    headers={"Server": "commplex/1.0.3", "Content-Type": "application/json"},
))
add_port(PortSpec(
    port=5903, state="open", service="vnc-3", proto_hint="tcp",
    banner_raw="RFB 003.008\n",
))
add_port(PortSpec(
    port=6969, state="open", service="acmsoda / bittorrent-tracker", proto_hint="http",
    banner_http='<html><head><title>SSRF-LAB tracker</title></head><body><h1>It works.</h1></body></html>',
    headers={"Server": "acmsoda/0.1", "Content-Type": "text/html"},
))
add_port(PortSpec(
    port=8001, state="open", service="vcom-tunnel / HTTP-alt", proto_hint="http",
    banner_http='<!DOCTYPE html><html><head><title>vcom admin</title></head><body><h1>vcom-tunnel admin</h1><p>build 2024.07</p></body></html>',
    headers={"Server": "vcom/0.9", "Content-Type": "text/html"},
))
add_port(PortSpec(
    port=8002, state="open", service="teradata-ordbms / HTTP-alt", proto_hint="http",
    banner_http='<html><head><title>Teradata Restful</title></head><body><h2>Teradata REST API</h2><pre>200 OK</pre></body></html>',
    headers={"Server": "teradata-rest/16.20", "Content-Type": "text/html"},
))
add_port(PortSpec(
    port=8088, state="open", service="radan-http (Hadoop YARN UI)", proto_hint="http",
    banner_http='<!DOCTYPE html><html><head><title>All Applications - Hadoop ResourceManager</title></head><body><h1>Hadoop ResourceManager</h1><table><tr><th>Application ID</th></tr></table></body></html>',
    headers={"Server": "Jetty(9.4.43.v20210629)", "Content-Type": "text/html"},
))
add_port(PortSpec(
    port=8090, state="open", service="opsmessaging / Confluence", proto_hint="http",
    banner_http='<!DOCTYPE html><html><head><title>Log in - Confluence</title><meta name="ajs-version-number" content="7.19.0"></head><body><h1>Confluence</h1></body></html>',
    headers={"Server": "Apache-Coyote/1.1", "X-Confluence-Version": "7.19.0", "Content-Type": "text/html"},
))
add_port(PortSpec(
    port=9099, state="open", service="unknown HTTP-alt", proto_hint="http",
    banner_http='{"name":"unknown-svc","ok":true,"build":"e51bc7"}',
    headers={"Server": "go-httpd/1.0", "Content-Type": "application/json"},
))


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def log_request(entry: dict) -> None:
    entry["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with LOG_LOCK:
        REQUEST_LOG.append(entry)
        if len(REQUEST_LOG) > LOG_MAX:
            del REQUEST_LOG[: len(REQUEST_LOG) - LOG_MAX]


# ---------------------------------------------------------------------------
# SSRF-vulnerable fetch endpoint
# ---------------------------------------------------------------------------

_HOST_PORT_RE = re.compile(r"^([^/?#:]+)(?::(\d+))?$")


def _resolve_target(url: str) -> Optional[dict]:
    """Parse url and return {scheme, host, port, path} or None."""
    if not url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    netloc = parts.netloc or parts.path  # gopher://x:y
    m = _HOST_PORT_RE.match(netloc)
    if not m:
        return None
    host = m.group(1)
    port_str = m.group(2)
    if port_str is None:
        port = {"http": 80, "https": 443, "gopher": 70, "ftp": 21}.get(scheme)
    else:
        try:
            port = int(port_str)
        except ValueError:
            return None
    if port is None:
        return None
    return {"scheme": scheme, "host": host, "port": port, "path": parts.path or "/"}


def _proxy_response(spec: Optional[PortSpec], scheme: str, path: str) -> Response:
    """Translate a simulated TCP/HTTP target into a Flask response."""
    # Closed: ECONNREFUSED-style 502 (matches what real fetch wrappers return).
    if spec is None or spec.state == "closed":
        body = json.dumps({
            "error": "fetch_failed",
            "reason": "ECONNREFUSED: connection refused",
        })
        return Response(body, status=502, mimetype="application/json")

    # Filtered: drop / timeout.  We sleep so the scanner sees a slow + 504,
    # which is what its FILTERED classifier expects.
    if spec.state == "filtered":
        time.sleep(FILTERED_DELAY_S)
        body = json.dumps({
            "error": "fetch_failed",
            "reason": "ETIMEDOUT: upstream did not respond",
        })
        return Response(body, status=504, mimetype="application/json")

    # Open: route by scheme.
    if scheme in ("http", "https"):
        if spec.proto_hint == "http" and spec.banner_http:
            headers = dict(spec.headers)
            return Response(spec.banner_http, status=200, headers=headers,
                            mimetype=headers.get("Content-Type", "text/html; charset=utf-8"))
        # HTTP probe against a non-HTTP port: simulate an immediate close after
        # banner, which a forgiving proxy turns into 502 with raw banner bytes.
        body = spec.banner_raw or ""
        return Response(body, status=502, mimetype="application/octet-stream")

    if scheme == "gopher":
        body = spec.banner_raw or spec.banner_http or ""
        return Response(body, status=200, mimetype="application/octet-stream")

    # Other schemes: 502 with banner bytes if any.
    return Response(spec.banner_raw or "", status=502, mimetype="application/octet-stream")


@app.route("/api/fetch", methods=["GET", "POST"])
def api_fetch():
    url = request.args.get("url") or request.form.get("url") or ""
    url = unquote(url)
    target = _resolve_target(url)
    if target is None:
        log_request({"url": url, "status": 400, "note": "invalid url"})
        return jsonify({"error": "invalid_url"}), 400
    spec = PORTS.get(target["port"])
    state = spec.state if spec else "closed"
    log_request({
        "url": url,
        "scheme": target["scheme"],
        "host": target["host"],
        "port": target["port"],
        "state": state,
        "service": spec.service if spec else "",
    })
    return _proxy_response(spec, target["scheme"], target["path"])


# ---------------------------------------------------------------------------
# Topology + log API
# ---------------------------------------------------------------------------

@app.route("/api/state")
def api_state():
    topology = []
    for p in sorted(PORTS):
        s = PORTS[p]
        topology.append({
            "port": s.port,
            "state": s.state,
            "service": s.service,
            "proto": s.proto_hint,
            "has_http_banner": bool(s.banner_http),
            "has_raw_banner": bool(s.banner_raw),
        })
    with LOG_LOCK:
        recent = list(REQUEST_LOG[-300:])
    return jsonify({
        "lab_bind": LAB_BIND,
        "lab_port": LAB_PORT,
        "filtered_delay_s": FILTERED_DELAY_S,
        "topology": topology,
        "log": recent,
    })


@app.route("/api/clear-log", methods=["POST"])
def api_clear_log():
    with LOG_LOCK:
        REQUEST_LOG.clear()
    return jsonify({"ok": True})


@app.route("/api/toggle", methods=["POST"])
def api_toggle():
    try:
        port = int(request.args.get("port") or request.form.get("port") or 0)
    except ValueError:
        return jsonify({"error": "bad_port"}), 400
    spec = PORTS.get(port)
    if spec is None:
        return jsonify({"error": "unknown_port"}), 404
    order = ["open", "filtered", "closed"]
    spec.state = order[(order.index(spec.state) + 1) % len(order)] if spec.state in order else "open"
    return jsonify({"port": port, "new_state": spec.state})


# ---------------------------------------------------------------------------
# Browser GUI
# ---------------------------------------------------------------------------

INDEX_HTML = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"/>
<title>SSRF Port-Scan Validation Lab</title>
<style>
  :root { color-scheme: dark; }
  body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; background:#0e1116; color:#e6e6e6; margin:0; padding:18px; }
  h1 { margin:0 0 4px 0; font-size:20px; }
  .sub { color:#9aa3af; margin-bottom:18px; font-size:13px; }
  .grid { display:grid; grid-template-columns: minmax(360px, 1fr) 2fr; gap:18px; }
  .card { background:#171b22; border:1px solid #232a34; border-radius:10px; padding:14px; }
  .card h2 { margin:0 0 10px 0; font-size:14px; color:#cbd5e1; text-transform:uppercase; letter-spacing:0.5px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #232a34; }
  th { color:#9aa3af; font-weight:600; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
  .pill.open { background:#0f3a22; color:#4ade80; }
  .pill.filtered { background:#3a2f0f; color:#facc15; }
  .pill.closed { background:#3a0f15; color:#f87171; }
  .pill.http { background:#1f2937; color:#93c5fd; margin-left:6px; }
  button { background:#2563eb; color:white; border:0; padding:6px 10px; border-radius:6px; cursor:pointer; font-size:12px; }
  button.secondary { background:#374151; }
  button:hover { filter:brightness(1.15); }
  input[type=text] { width:100%; padding:8px 10px; background:#0e1116; color:#e6e6e6; border:1px solid #232a34; border-radius:6px; font-family:ui-monospace,monospace; font-size:12px; }
  pre { background:#0a0d12; color:#cbd5e1; padding:10px; border-radius:6px; font-size:11px; overflow:auto; max-height:280px; }
  .row { display:flex; gap:8px; align-items:center; margin-bottom:8px; }
  .row > * { flex-shrink:0; }
  .row > input { flex:1; }
  .stat { color:#9aa3af; font-size:12px; margin-bottom:6px; }
  .stat b { color:#e6e6e6; }
  code { color:#fbbf24; background:#1f2937; padding:1px 5px; border-radius:3px; font-size:11px; }
  .log-row { font-family:ui-monospace,monospace; font-size:11px; padding:4px 8px; border-bottom:1px solid #1f2937; }
  .log-row .ts { color:#6b7280; margin-right:8px; }
  .log-row .url { color:#cbd5e1; }
  .log-row .meta { color:#9aa3af; margin-left:8px; }
  #log-container { max-height: 460px; overflow-y: auto; background:#0a0d12; border-radius:6px; }
  .footer { margin-top:14px; color:#6b7280; font-size:11px; }
</style>
</head>
<body>
  <h1>SSRF Port-Scan Validation Lab</h1>
  <div class="sub">
    SSRF endpoint:
    <code id="ep">http://&lt;host&gt;:8765/api/fetch?url=http://127.0.0.1:&lt;port&gt;/</code>
    &nbsp;&middot;&nbsp; configure Ninja-SSRF to scan this parameter and watch the live log.
  </div>

  <div class="grid">
    <div>
      <div class="card">
        <h2>Topology</h2>
        <div class="stat">
          <b id="open-count">0</b> open &middot;
          <b id="filt-count">0</b> filtered &middot;
          <b id="other-count">0</b> closed/unknown
        </div>
        <table id="topo">
          <thead><tr><th>Port</th><th>State</th><th>Service</th><th></th></tr></thead>
          <tbody></tbody>
        </table>
      </div>

      <div class="card" style="margin-top:14px;">
        <h2>Manual fetch (preview)</h2>
        <div class="row">
          <input id="manual-url" type="text" placeholder="http://127.0.0.1:22/" />
          <button id="manual-go">GET</button>
        </div>
        <pre id="manual-out">(no fetch yet)</pre>
      </div>
    </div>

    <div>
      <div class="card">
        <h2>Live request log</h2>
        <div class="row">
          <span class="stat">Showing last 300 fetches against <code>/api/fetch</code></span>
          <button class="secondary" id="clear-log">Clear</button>
        </div>
        <div id="log-container"></div>
      </div>
    </div>
  </div>

  <div class="footer">
    States cycle <b>open &rarr; filtered &rarr; closed</b> when you click a port; useful for testing the
    classifier transitions. Filtered ports sleep <code id="delay">2.5</code>s before responding 504.
  </div>

<script>
async function refresh(){
  const r = await fetch('/api/state'); const j = await r.json();
  document.getElementById('delay').textContent = j.filtered_delay_s;
  document.getElementById('ep').textContent = `http://${location.hostname}:${j.lab_port}/api/fetch?url=http://127.0.0.1:<port>/`;
  let openC=0, filtC=0, otherC=0;
  const tbody = document.querySelector('#topo tbody'); tbody.innerHTML='';
  for (const p of j.topology) {
    if (p.state==='open') openC++; else if (p.state==='filtered') filtC++; else otherC++;
    const tr = document.createElement('tr');
    const protoTag = p.proto==='http' ? '<span class="pill http">HTTP</span>' : '';
    tr.innerHTML = `<td><code>${p.port}</code></td>
      <td><span class="pill ${p.state}">${p.state}</span></td>
      <td>${p.service}${protoTag}</td>
      <td><button class="secondary" data-port="${p.port}">cycle</button></td>`;
    tbody.appendChild(tr);
  }
  document.getElementById('open-count').textContent = openC;
  document.getElementById('filt-count').textContent = filtC;
  document.getElementById('other-count').textContent = otherC;

  const lc = document.getElementById('log-container');
  const wasAtBottom = (lc.scrollHeight - lc.scrollTop - lc.clientHeight) < 20;
  lc.innerHTML='';
  for (const e of j.log) {
    const div = document.createElement('div'); div.className='log-row';
    const port = e.port ?? '?', state = e.state ?? '?';
    const stateCls = ['open','filtered','closed'].includes(state)? state : 'closed';
    div.innerHTML = `<span class="ts">${e.ts||''}</span>
      <span class="url">${(e.url||'').replace(/&/g,'&amp;').replace(/</g,'&lt;')}</span>
      <span class="meta">port=${port} <span class="pill ${stateCls}">${state}</span> ${e.service?('svc='+e.service):''}</span>`;
    lc.appendChild(div);
  }
  if (wasAtBottom) lc.scrollTop = lc.scrollHeight;
}

document.addEventListener('click', async (ev)=>{
  if (ev.target.matches('button[data-port]')) {
    const port = ev.target.getAttribute('data-port');
    await fetch('/api/toggle?port='+port, {method:'POST'});
    refresh();
  } else if (ev.target.id === 'clear-log') {
    await fetch('/api/clear-log', {method:'POST'});
    refresh();
  } else if (ev.target.id === 'manual-go') {
    const u = document.getElementById('manual-url').value.trim();
    if (!u) return;
    const r = await fetch('/api/fetch?url='+encodeURIComponent(u));
    const txt = await r.text();
    document.getElementById('manual-out').textContent =
      'HTTP '+r.status+'\\n'+txt.slice(0, 4000);
    refresh();
  }
});

refresh();
setInterval(refresh, 1500);
</script>
</body></html>
"""


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _print_banner() -> None:
    open_ports = [p for p, s in PORTS.items() if s.state == "open"]
    filt_ports = [p for p, s in PORTS.items() if s.state == "filtered"]
    print(f"[*] SSRF Port-Scan Lab listening on http://{LAB_BIND}:{LAB_PORT}/")
    print(f"[*] SSRF endpoint: http://<host>:{LAB_PORT}/api/fetch?url=http://127.0.0.1:<port>/")
    print(f"[*] Open ports     ({len(open_ports)}): {sorted(open_ports)}")
    print(f"[*] Filtered ports ({len(filt_ports)}): {sorted(filt_ports)}")
    print(f"[*] Filtered delay: {FILTERED_DELAY_S}s   (set PORT_LAB_FILTERED_DELAY to change)")
    print("[*] Open the URL above in a browser for the live GUI.")


if __name__ == "__main__":
    _print_banner()
    # threaded=True so concurrent SSRF probes from the scanner are handled in
    # parallel (otherwise filtered-port sleeps serialize the whole scan).
    app.run(host=LAB_BIND, port=LAB_PORT, threaded=True, debug=False)
