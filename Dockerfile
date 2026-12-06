FROM ghcr.io/astral-sh/uv:0.11.4 AS uv
FROM python:3.12-slim AS base
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iputils-ping procps && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock hatch_build.py ./
COPY src ./src
RUN uv sync --locked --extra collector --no-dev
RUN groupadd --gid 10001 fleetdoctor && useradd --uid 10001 --gid 10001 --create-home fleetdoctor
USER fleetdoctor
EXPOSE 8000
CMD ["/app/.venv/bin/uvicorn", "fleetdoctor.collector:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers", "--no-access-log"]

FROM base AS test
USER root
COPY tests ./tests
COPY docs/postmortems ./docs/postmortems
COPY docs/ci-coverage.json ./docs/ci-coverage.json
COPY .github/workflows ./.github/workflows
COPY scripts ./scripts
COPY deploy ./deploy
COPY infra ./infra
COPY monitoring ./monitoring
COPY compose.yaml Dockerfile ./
RUN uv sync --locked --all-extras
CMD ["/app/.venv/bin/python", "-m", "pytest", "-q"]


FROM test AS disk-test
USER root
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs util-linux mount && rm -rf /var/lib/apt/lists/*
CMD ["/app/.venv/bin/python", "scripts/disk_helper_probe.py"]

FROM test AS dns-resolved-test
USER root
RUN apt-get update && apt-get install -y --no-install-recommends systemd-resolved dbus && rm -rf /var/lib/apt/lists/*
CMD ["/app/.venv/bin/python", "scripts/dns_resolved_integration_probe.py"]

FROM base AS production
