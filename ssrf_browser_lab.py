from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
import time
import uuid
from typing import Dict, List, Tuple
from urllib.parse import parse_qs, urlsplit

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

LOGS: List[dict] = []
JOBS: Dict[str, dict] = {}
LOG_LOCK = threading.Lock()
JOB_LOCK = threading.Lock()

LOCAL_ALIASES = {"localhost", "localtest.me", "localh.st", "instance-data"}


def add_log(entry: dict) -> None:
    with LOG_LOCK:
        LOGS.append(entry)
        if len(LOGS) > 3000:
            del LOGS[:1000]


def parse_int_auto(v: str) -> int:
    s = v.strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    if s.startswith("0") and len(s) > 1 and all(c in "01234567" for c in s):
        return int(s, 8)
    return int(s, 10)


def parse_ipv4_loose(host: str):
    h = host.strip().replace("\u3002", ".")
    parts = h.split(".")
    if len(parts) == 1:
        return ipaddress.IPv4Address(parse_int_auto(parts[0]))
    if len(parts) == 4:
        nums = [parse_int_auto(p) for p in parts]
        if any(n < 0 or n > 255 for n in nums):
            return None
        return ipaddress.IPv4Address((nums[0] << 24) + (nums[1] << 16) + (nums[2] << 8) + nums[3])
    return None


def canonical_ip(hostname: str):
    if not hostname:
        return None
    h = hostname.strip().strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    try:
        return parse_ipv4_loose(h)
    except Exception:
        return None


def is_sensitive_ip(ip) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def dns_resolve_ips(hostname: str):
    out = []
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return out
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
            if ip not in out:
                out.append(ip)
        except Exception:
            pass
    return out


def validate_target(url: str, mode: str) -> Tuple[bool, str]:
    try:
        u = urlsplit(url)
    except Exception:
        return False, "Malformed URL"

    if u.scheme not in {"http", "https"}:
        return False, "Only http/https are allowed"
    if not u.hostname:
        return False, "Hostname missing"

    mode = (mode or "balanced").lower()
    host = u.hostname.lower()
    netloc = (u.netloc or "").lower()

    if mode == "loose":
        return True, "Validation disabled in loose mode"

    if mode == "strict":
        if u.username or u.password:
            return False, "userinfo blocked in strict mode"
        if host in LOCAL_ALIASES or host.endswith(".local"):
            return False, "blocked local alias/domain"
        ip = canonical_ip(host)
        if ip and is_sensitive_ip(ip):
            return False, f"blocked sensitive IP: {ip}"
        for rip in dns_resolve_ips(host):
            if is_sensitive_ip(rip):
                return False, f"blocked DNS-resolved sensitive IP: {rip}"
        return True, "allowed"

    # balanced (intentionally weaker for bypass simulation)
    weak_tokens = ["localhost", "127.0.0.1", "169.254.169.254", "::1"]
    if any(t in netloc for t in weak_tokens):
        return False, "blocked by weak token check"
    return True, "allowed"


def classify_destination(u):
    host = (u.hostname or "").lower()
    path = u.path or "/"
    query = u.query or ""
    ip = canonical_ip(host)

    if path.startswith("/redir") and "to=" in query:
        return "redirector"
    if host in {"kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local"}:
        return "k8s"
    if ip:
        if ip.is_loopback or str(ip) in {"127.0.0.1", "0.0.0.0"}:
            return "internal"
        if str(ip) in {"169.254.169.254", "169.254.170.2"}:
            return "metadata"
        if str(ip) == "169.254.42.42":
            return "scaleway"
    if host in LOCAL_ALIASES:
        return "internal"
    if host == "metadata.tencentyun.com":
        return "tencent"
    if "computeMetadata/v1" in path or "computeMetadata/v1beta2" in path:
        return "gcp"
    if "metadata/instance" in path or "metadata/identity/oauth2/token" in path:
        return "azure"
    if "latest/meta-data" in path or "latest/api/token" in path or "latest/dynamic/instance-identity/document" in path:
        return "aws"
    return "external"


def simulated_fetch(url: str, headers: Dict[str, str], follow_redirects: bool, depth: int = 0) -> dict:
    if depth > 5:
        return {"ok": False, "status_code": 508, "body": "redirect depth exceeded"}

    u = urlsplit(url)
    kind = classify_destination(u)
    path = u.path or "/"
    q = parse_qs(u.query or "", keep_blank_values=True)

    if kind == "redirector":
        target = q.get("to", ["http://example.com/"])[0]
        if follow_redirects:
            return simulated_fetch(target, headers, follow_redirects, depth + 1)
        return {"ok": True, "status_code": 302, "body": f"Location: {target}"}

    if kind == "internal":
        if path.startswith("/actuator/env"):
            return {"ok": True, "status_code": 200, "body": '{"propertySources":[{"name":"systemProperties"}]}'}
        if path.startswith("/v1.24/containers/json"):
            return {"ok": True, "status_code": 200, "body": '[{"Id":"abc","SizeRootFs":12288,"NetworkSettings":{}}]'}
        return {"ok": True, "status_code": 200, "body": "Internal service reached"}

    if kind in {"metadata", "aws"}:
        if path.endswith("/latest/api/token"):
            return {"ok": True, "status_code": 200, "body": "AQAEbXdkLXNlc3Npb24tdG9rZW4tdGVzdA"}
        if path.endswith("/latest/dynamic/instance-identity/document"):
            return {
                "ok": True,
                "status_code": 200,
                "body": '{"accountId":"123456789012","region":"us-east-1","imageId":"ami-123","instanceType":"t3.medium"}',
            }
        return {"ok": True, "status_code": 200, "body": "ami-id\ninstance-id\navailability-zone"}

    if kind == "gcp":
        gcp_ok = headers.get("metadata-flavor", "").lower() == "google" or headers.get(
            "x-google-metadata-request", ""
        ).lower() == "true"
        if not gcp_ok and "/v1beta2/" not in path:
            return {"ok": False, "status_code": 403, "body": "Metadata-Flavor header required"}
        if "service-accounts/default/identity" in path:
            return {"ok": True, "status_code": 200, "body": "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJnb29nbGUifQ.signature"}
        return {"ok": True, "status_code": 200, "body": "metadata-flavor: Google\nproject-id: ninja-lab"}

    if kind == "azure":
        if headers.get("metadata", "").lower() != "true":
            return {"ok": False, "status_code": 400, "body": "Missing Metadata: true header"}
        if "identity/oauth2/token" in path:
            return {"ok": True, "status_code": 200, "body": '{"access_token":"token","token_type":"Bearer"}'}
        return {"ok": True, "status_code": 200, "body": '{"vmId":"vm-1","subscriptionId":"sub-1"}'}

    if kind == "k8s":
        if path.endswith("/secrets") or path.endswith("/pods"):
            return {"ok": False, "status_code": 403, "body": '{"kind":"Status","apiVersion":"v1","message":"forbidden"}'}
        return {"ok": False, "status_code": 401, "body": '{"kind":"Status","apiVersion":"v1","message":"unauthorized"}'}

    if kind == "tencent":
        return {"ok": True, "status_code": 200, "body": '{"TmpSecretId":"TMPID","TmpSecretKey":"TMPKEY","tencentyun.com":true}'}

    if kind == "scaleway":
        return {"ok": True, "status_code": 200, "body": '{"organization_id":"org1","cluster_id":"fr-par-1","server_type":{}}'}

    return {"ok": True, "status_code": 200, "body": "External response (simulated)"}


def forwarded_headers() -> Dict[str, str]:
    out = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk.startswith("x-forward-"):
            out[lk[len("x-forward-") :]] = v
    for k in ("metadata-flavor", "metadata", "x-google-metadata-request"):
        if k in request.headers:
            out[k] = request.headers[k]
    return out


INDEX_HTML = """<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>SSRF Lab - Browser GUI</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; background: #0f172a; color: #e2e8f0; }
    input, select, button, textarea { font-size: 14px; }
    input, select, textarea { width: 100%; padding: 8px; margin-top: 6px; margin-bottom: 10px; box-sizing: border-box; }
    button { padding: 8px 12px; margin-right: 8px; cursor: pointer; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .card { border: 1px solid #334155; border-radius: 10px; padding: 12px; background: #111827; }
    pre { white-space: pre-wrap; word-break: break-word; background: #020617; padding: 10px; border-radius: 8px; border: 1px solid #1e293b; }
  </style>
</head>
<body>
  <h2>SSRF Lab (Fully Browser-Based)</h2>
  <div class="row">
    <div class="card">
      <label>Mode</label>
      <select id="mode">
        <option value="strict">strict</option>
        <option value="balanced" selected>balanced</option>
        <option value="loose">loose</option>
      </select>

      <label>URL</label>
      <input id="url" value="http://169.254.169.254/latest/meta-data/"/>

      <label><input type="checkbox" id="gcp"/> Metadata-Flavor: Google</label><br/>
      <label><input type="checkbox" id="az"/> Metadata: true</label><br/><br/>

      <button onclick="runFetch()">Run Fetch</button>
      <button onclick="runBlind()">Run Blind Fetch</button>
      <button onclick="loadLogs()">Load Logs</button>
      <button onclick="health()">Health</button>
    </div>

    <div class="card">
      <label>Scenarios</label>
      <select id="scenario" onchange="pickScenario()">
        <option value="http://127.0.0.1/">Internal localhost</option>
        <option value="http://127.0.0.1/actuator/env">Actuator env</option>
        <option value="http://169.254.169.254/latest/meta-data/">AWS metadata</option>
        <option value="http://169.254.169.254/latest/api/token">AWS IMDSv2 token</option>
        <option value="http://169.254.169.254/latest/dynamic/instance-identity/document">AWS identity doc</option>
        <option value="http://metadata.google.internal/computeMetadata/v1/">GCP metadata v1</option>
        <option value="http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/">Azure MI token</option>
        <option value="https://kubernetes.default.svc/api/v1/secrets">K8s secrets</option>
        <option value="http://2130706433/">Decimal localhost bypass</option>
        <option value="http://127.0.0.1@example.com/">Userinfo confusion</option>
        <option value="/redir?to=http://169.254.169.254/latest/meta-data/">Redirect to metadata (relative)</option>
      </select>
      <button onclick="useScenario()">Use Selected Scenario</button>
    </div>
  </div>

  <div class="card" style="margin-top:12px;">
    <h3>Output</h3>
    <pre id="out">Ready.</pre>
  </div>

<script>
function headersFromUi() {
  const h = {};
  if (document.getElementById("gcp").checked) {
    h["X-Forward-metadata-flavor"] = "Google";
    h["X-Forward-x-google-metadata-request"] = "True";
  }
  if (document.getElementById("az").checked) {
    h["X-Forward-metadata"] = "true";
  }
  return h;
}

function out(v) {
  document.getElementById("out").textContent =
    typeof v === "string" ? v : JSON.stringify(v, null, 2);
}

function pickScenario() {
  const v = document.getElementById("scenario").value;
  if (v.startsWith("/")) {
    document.getElementById("url").value = window.location.origin + v;
  } else {
    document.getElementById("url").value = v;
  }
}

function useScenario() { pickScenario(); }

async function runFetch() {
  const mode = document.getElementById("mode").value;
  const url = document.getElementById("url").value;
  const qs = new URLSearchParams({ mode, url });
  const res = await fetch("/api/fetch?" + qs.toString(), { headers: headersFromUi() });
  out(await res.json());
}

async function runBlind() {
  const mode = document.getElementById("mode").value;
  const url = document.getElementById("url").value;
  const headers = {};
  if (document.getElementById("gcp").checked) {
    headers["metadata-flavor"] = "Google";
    headers["x-google-metadata-request"] = "True";
  }
  if (document.getElementById("az").checked) {
    headers["metadata"] = "true";
  }
  const submit = await fetch("/api/blind-fetch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode, url, headers })
  });
  const data = await submit.json();
  if (!data.ok) { out(data); return; }
  for (let i = 0; i < 30; i++) {
    const st = await fetch("/api/blind-fetch/" + data.job_id);
    const sj = await st.json();
    if (sj.ok && (sj.job.state === "done" || sj.job.state === "blocked")) {
      out(sj);
      return;
    }
    await new Promise(r => setTimeout(r, 300));
  }
  out({ ok: false, error: "blind job timed out while polling" });
}

async function loadLogs() {
  const r = await fetch("/api/logs?limit=200");
  out(await r.json());
}

async function health() {
  const r = await fetch("/health");
  out(await r.json());
}
</script>
</body>
</html>
"""


@app.get("/")
def index() -> Response:
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/health")
def health():
    return {"ok": True, "service": "ssrf-browser-lab"}, 200


@app.get("/api/fetch")
def api_fetch():
    mode = request.args.get("mode", "balanced")
    url = request.args.get("url", "")
    start = time.time()
    if not url:
        return jsonify({"ok": False, "error": "Missing url parameter"}), 400

    ok, reason = validate_target(url, mode)
    follow_redirects = mode != "strict"
    if not ok:
        add_log({"ts": time.time(), "mode": mode, "url": url, "result": "blocked", "reason": reason})
        return jsonify({"ok": False, "mode": mode, "error": reason}), 403

    res = simulated_fetch(url, forwarded_headers(), follow_redirects)
    elapsed_ms = int((time.time() - start) * 1000)
    add_log(
        {
            "ts": time.time(),
            "mode": mode,
            "url": url,
            "result": "fetched" if res.get("ok") else "failed",
            "status_code": res.get("status_code"),
            "elapsed_ms": elapsed_ms,
        }
    )
    return jsonify(
        {
            "ok": res.get("ok", False),
            "mode": mode,
            "status_code": res.get("status_code", 0),
            "elapsed_ms": elapsed_ms,
            "body": res.get("body", ""),
        }
    )


def run_blind_job(job_id: str):
    with JOB_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        job["state"] = "running"
        url = job["url"]
        mode = job["mode"]
        headers = job.get("headers", {})

    ok, reason = validate_target(url, mode)
    follow_redirects = mode != "strict"
    if not ok:
        with JOB_LOCK:
            JOBS[job_id]["state"] = "blocked"
            JOBS[job_id]["result"] = {"ok": False, "error": reason}
        add_log({"ts": time.time(), "mode": mode, "url": url, "result": "blind-blocked", "reason": reason})
        return

    res = simulated_fetch(url, headers, follow_redirects)
    with JOB_LOCK:
        JOBS[job_id]["state"] = "done"
        JOBS[job_id]["result"] = {
            "ok": res.get("ok", False),
            "status_code": res.get("status_code", 0),
            "body_size": len(res.get("body", "")),
        }
    add_log({"ts": time.time(), "mode": mode, "url": url, "result": "blind-done", "status_code": res.get("status_code", 0)})


@app.post("/api/blind-fetch")
def blind_submit():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    mode = data.get("mode", "balanced")
    if not url:
        return jsonify({"ok": False, "error": "Missing url"}), 400
    job_id = str(uuid.uuid4())
    with JOB_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "url": url,
            "mode": mode,
            "state": "queued",
            "result": None,
            "created_at": time.time(),
            "headers": data.get("headers", {}),
        }
    threading.Thread(target=run_blind_job, args=(job_id,), daemon=True).start()
    return jsonify({"ok": True, "job_id": job_id, "state": "queued"}), 202


@app.get("/api/blind-fetch/<job_id>")
def blind_status(job_id: str):
    with JOB_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify({"ok": False, "error": "Unknown job id"}), 404
    return jsonify({"ok": True, "job": job}), 200


@app.get("/api/logs")
def logs():
    try:
        limit = max(1, min(int(request.args.get("limit", "100")), 1000))
    except ValueError:
        limit = 100
    with LOG_LOCK:
        out = LOGS[-limit:]
    return jsonify({"ok": True, "count": len(out), "logs": out}), 200


if __name__ == "__main__":
    bind_host = os.getenv("LAB_BIND_HOST", "0.0.0.0")
    bind_port = int(os.getenv("LAB_BIND_PORT", "9099"))
    app.run(host=bind_host, port=bind_port, debug=False)
