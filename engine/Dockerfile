FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

WORKDIR /app

# Each explanation has one bounded worker and small matrices. Avoid multiplying
# host-sized BLAS/OpenMP pools in the server and every short-lived worker.
ENV OPENBLAS_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1 \
    MPLCONFIGDIR=/tmp/matplotlib

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY engine/requirements-lock.txt ./requirements-lock.txt
RUN python -m pip install --no-cache-dir -r requirements-lock.txt

COPY engine/app/ ./app/
COPY docs/api/xai/v1/schemas.json ./xai/schemas.json

RUN groupadd --gid 10001 witness \
    && useradd --uid 10001 --gid witness --create-home --home-dir /home/witness --shell /usr/sbin/nologin witness \
    && mkdir -p /data/captures /data/results /models \
    && chown 10001:10001 /home/witness /data/captures /data/results \
    && chmod 2770 /data/captures /data/results \
    && chmod 755 /models

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
