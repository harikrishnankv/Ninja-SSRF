# Turbo Intruder Research – Applicability to Ninja SSRF Scanning

## How Turbo Intruder Gets Its Speed

Turbo Intruder (PortSwigger) is built for **high request throughput** (reportedly up to **~30,000 RPS** in ideal conditions). Main techniques:

### 1. **Custom HTTP stack (not Burp’s)**

- Implements its **own** TCP/HTTP layer in Kotlin (e.g. `SpikeEngine.kt`, `SpikeConnection.kt`).
- **Connection reuse**: many requests over the same TCP connection (HTTP/1.1 keep-alive, pipelining).
- **Connection pooling**: `concurrentConnections` × `requestsPerConnection` to tune throughput.
- **HTTP/2**: optional `Engine.HTTP2` for multiplexing many requests over one connection.

So most of its speed comes from **bypassing** Burp’s normal request path and talking to the server directly with a hand-tuned stack.

### 2. **Engine choices**

- **Engine.THREADED** / **Engine.HTTP2**: custom stack → maximum speed.
- **Engine.BURP** / **Engine.BURP2**: use Burp’s `makeHttpRequest` → slower, but keeps proxy/TLS/integration.

When using **BURP** engine, Turbo Intruder is limited by the same Burp API we use; the main lever is **concurrentConnections** (number of threads).

### 3. **Other optimizations**

- **Smaller requests**: strip headers/cookies, minimal payloads.
- **Smaller responses**: HEAD, Range header, `Accept-Encoding: identity` (or similar) to reduce body size.
- **Streaming**: avoid loading full wordlists into memory; stream payloads.
- **Lightweight callbacks**: avoid heavy work (e.g. regex, lots of `table.add()`) on the hot path; batch or filter before updating the UI.

---

## Can We Use This in Ninja SSRF?

### What we **cannot** do (without leaving Burp’s API)

- **Custom HTTP stack / connection reuse / pipelining**  
  We send every request via `IBurpExtenderCallbacks.makeHttpRequest()`. That is one request → one response per call; we don’t control connections or pipelining. To get Turbo Intruder–style connection reuse we’d need either:
  - A **custom HTTP client** inside the extension (large change, duplicate of Burp’s proxy/TLS/logging), or  
  - A **separate tool** (e.g. a Turbo Intruder script) that performs the requests and another way to feed results back.

- **HTTP/2 multiplexing**  
  We don’t control whether Burp uses HTTP/2; that’s Burp’s decision. We can’t “turn on” Turbo’s HTTP/2 engine from our code.

So **the main Turbo Intruder “magic” (custom stack + connection reuse + HTTP/2) is not available inside our extension** as long as we keep using `makeHttpRequest`.

### What we **can** do (still using Burp’s API)

1. **More concurrency (threads)**  
   Same idea as Turbo’s `concurrentConnections` when using the BURP engine: more threads → more parallel `makeHttpRequest` calls. We can increase:
   - Port scan: thread pool size (e.g. 150 → 200) and/or reduce delay between requests.
   - Main engine: `MAX_THREADS` for OOB/metadata/protocol payloads.

2. **Lower delay between requests**  
   We already use a small delay (e.g. 5–8 ms) to avoid hammering the server. We can tune it down a bit more where the server allows (and where we’re not worried about WAF/rate limits).

3. **Lighter / batched UI updates**  
   Turbo recommends avoiding heavy work in the callback (e.g. `table.add()`). We can:
   - Add results in **batches** instead of one `add()` per response.
   - Or only add to the table when we have a **finding** (e.g. success/confirmed), and keep the rest in memory or log.

4. **Smaller requests (if Burp API allows)**  
   We could try to strip unnecessary headers from the base request before calling `makeHttpRequest`, so each request is as small as possible. This depends on what the Burp API exposes for editing the request.

5. **Streaming payloads**  
   We already generate payloads on the fly (port list, bypass list, etc.) and don’t load huge wordlists; we’re already in a “streaming” style.

---

## Summary

| Technique              | Turbo Intruder | Usable in Ninja SSRF? |
|------------------------|----------------|------------------------|
| Custom HTTP stack      | Yes            | **No** (we use `makeHttpRequest`) |
| Connection reuse       | Yes            | **No** (one req/resp per call)   |
| HTTP/2 engine          | Yes            | **No** (Burp decides)            |
| More threads           | Yes (BURP)     | **Yes** – increase parallelism   |
| Less delay between req | Yes            | **Yes** – tune RATE_MS / rate limit |
| Batch / light UI       | Yes            | **Yes** – batch or filter adds   |
| Smaller requests       | Yes            | **Partially** – if we can trim headers |

So we **can** adopt the “more threads + less delay + lighter UI” ideas that also apply when Turbo uses the BURP engine; we **cannot** use the custom stack, connection reuse, or HTTP/2 engine without leaving the current Burp-based design.

---

## References

- [Turbo Intruder: Embracing the billion-request attack](https://portswigger.net/research/turbo-intruder-embracing-the-billion-request-attack) (PortSwigger Research)
- [Turbo Intruder GitHub](https://github.com/PortSwigger/turbo-intruder)
- Engine options and tuning: `pipeline`, `requestsPerConnection`, `concurrentConnections` (see Turbo Intruder docs/examples)
