# WITNESS AI Engine

The canonical FastAPI service is built from this directory by the root Compose
stack. It exposes `/health` and an internal packet-preview route used only by
the authenticated backend:

```text
GET /internal/captures/{server-generated-key}/preview?expected_size_bytes={stored-size}
```

The preview route is not published outside the Compose network. It accepts only
server-generated UUID capture keys, verifies the file against the stored size,
and reads the captures volume read-only. Scapy processes packets as a stream;
the response contains at most 50 packet rows and statistics aggregated across
the complete capture. It does not calculate flow statistics. The backend must
first verify ownership and `AVAILABLE` status; pending captures are not
submitted. Prediction, validation, and SHAP explanations are not implemented
by the engine.

Runtime dependencies are pinned in `requirements.txt` and resolved in
`requirements-lock.txt`. The engine has no database credentials. Its API docs
are available internally at `http://engine:8000/docs` while the Compose stack is
running.
