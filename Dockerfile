# Reproducible container: pinned interpreter image, zero third-party runtime
# dependencies, the full invariant suite runs at build time (a broken invariant
# fails the build), and the default command audits a full day of 100,000 calls.
# Tag for readability, digest for bit-for-bit reproducibility.
FROM python:3.11.11-slim-bookworm@sha256:081075da77b2b55c23c088251026fb69a7b2bf92471e491ff5fd75c192fd38e5

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY src ./src
COPY tests ./tests
COPY data ./data

RUN python -m unittest discover -s tests -t . \
 && useradd --create-home --uid 10001 auditor \
 && mkdir -p /app/out && chown auditor:auditor /app/out
USER auditor

CMD ["python", "-m", "src.cli", "run"]
