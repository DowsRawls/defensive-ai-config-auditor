ARG PYTHON_VERSION=3.11.16-slim-trixie
FROM python:${PYTHON_VERSION} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_CONSTRAINT=/app/requirements/test-constraints.txt \
    PIP_ROOT_USER_ACTION=ignore
WORKDIR /app
COPY requirements/test-constraints.txt requirements/test-constraints.txt
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
COPY benchmark/ benchmark/
COPY schemas/ schemas/
RUN python -m pip install --no-cache-dir .

FROM base AS test
COPY examples/ examples/
COPY tests/ tests/
RUN python -m pip install --no-cache-dir "pytest>=8,<9"
CMD ["sh", "-c", "da-config-audit validate benchmark && da-config-audit evaluate examples/predictions.json benchmark >/dev/null && python -m pytest"]

FROM base AS runtime
USER 65534:65534
CMD ["da-config-dashboard","--host","0.0.0.0","--port","8080"]
