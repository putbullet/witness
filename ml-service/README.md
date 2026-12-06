# WITNESS ML Service

> This is the original WIT-39 scaffold, retained for source continuity. The
> canonical AI service built by the root Compose stack is in `engine/`. Use
> `engine/requirements.txt`, `engine/requirements-lock.txt`, and
> [docs/infrastructure.md](../docs/infrastructure.md) for current runtime
> configuration.

An independent Python **FastAPI** service foundation for the **WITNESS** Explainable AI (XAI) Network Intrusion Detection System.

At this stage (`WIT-39`), the service provides only the core FastAPI application skeleton, a health check endpoint, interactive API documentation, and an automated health test—without any ML model training, CatBoost, SHAP, CICFlowMeter, or PCAP processing logic yet.

---

## Directory Structure

```text
ml-service/
├── app/
│   ├── __init__.py
│   └── main.py
├── tests/
│   └── test_health.py
├── requirements.txt
└── README.md
```

---

## Local Setup

Run the following commands from inside the `ml-service/` directory:

```bash
cd ml-service
```

### 1. Create a virtual environment

```bash
python -m venv .venv
```

### 2. Activate the virtual environment

On **Windows (PowerShell)**:

```powershell
.venv\Scripts\Activate.ps1
```

On **Linux / macOS**:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

---

## Running the Service

Start the development server from inside `ml-service/`:

```bash
uvicorn app.main:app --reload
```

By default, the service listens on `http://127.0.0.1:8000`.

### Available endpoints

- **Health check:** `GET http://127.0.0.1:8000/health` → returns `{"status": "ok"}`
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **OpenAPI schema:** `http://127.0.0.1:8000/openapi.json`

---

## Running Tests

From inside `ml-service/` with your virtual environment activated:

```bash
pytest
```
