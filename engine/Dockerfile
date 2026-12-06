FROM python:3.12.16-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-lock.txt requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements-lock.txt \
    && python -m pip check \
    && python -c "import fastapi, uvicorn, cicflowmeter, catboost, shap, pandas, numpy, sklearn, pydantic, scapy"

COPY app/ ./app/
RUN groupadd --system --gid 10001 witness \
    && useradd --system --uid 10001 --gid witness --home-dir /app --shell /usr/sbin/nologin witness \
    && mkdir -p /data/captures /data/results \
    && chown -R witness:witness /app /data/captures /data/results \
    && chmod 2770 /data/captures /data/results

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=45s --retries=6 \
    CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
