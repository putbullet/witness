# WITNESS AI Engine

The canonical FastAPI service is built from this directory by the root Compose
stack. It exposes `/health` and internal packet-preview and validation routes,
used only by the authenticated Spring backend:

```text
GET /internal/captures/{server-generated-key}/preview?expected_size_bytes={stored-size}
POST /internal/captures/{server-generated-key}/validate?expected_size_bytes={stored-size}&expected_sha256={stored-digest}
```

The engine port is not published outside the Compose network, and both routes
require the shared `WITNESS_ENGINE_INTERNAL_TOKEN` bearer credential. They
accept only server-generated UUID capture keys and read the captures volume
read-only. Validation verifies the stored size and SHA-256, parses the full
capture through EOF with Scapy, and returns a packet count or a structured,
safe error code. It rejects malformed, truncated, empty, unsupported, or
integrity-mismatched captures, but accepts non-IP packets and snaplen-truncated
payloads. It does not perform flow extraction, prediction, or SHAP explanations.

Preview requires the backend to verify ownership and `AVAILABLE` status first.
It streams the complete capture for statistics and returns at most 50 packet
rows. Preview and validation reuse Scapy's capture parser.

Runtime dependencies are pinned in `requirements.txt` and resolved in
`requirements-lock.txt`. The engine has no database credentials. Its API docs
are available internally at `http://engine:8000/docs` while the Compose stack is
running.
