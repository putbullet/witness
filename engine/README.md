# WITNESS AI Engine

The canonical FastAPI service is built from this directory by the root Compose
stack. It currently exposes `/health` only; capture processing, prediction, and
SHAP explanations are not implemented.

Runtime dependencies are pinned in `requirements.txt` and resolved in
`requirements-lock.txt`. The engine has no database credentials. Its API docs
are available internally at `http://engine:8000/docs` while the Compose stack is
running.
