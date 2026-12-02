# syntax=docker/dockerfile:1.7
# The ACTIVE run image: strix-sandbox with all three engines and the pipeline preinstalled.
# Build for linux/amd64.

FROM golang:1.26.10 AS xalgorix
ARG XALGORIX_COMMIT=dcfbfa4407297617dee0269ea9d07749f7f6e3ec
WORKDIR /src
RUN git init -q . \
    && git fetch -q --depth 1 https://github.com/satoridev01/xalgorix.git "$XALGORIX_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && CGO_ENABLED=0 GOTOOLCHAIN=local go build -o /xalgorix ./cmd/xalgorix

FROM ghcr.io/usestrix/strix-sandbox:1.3.1@sha256:78df914f3029464c9d00580f531ec51025c251c422ec3b09c3f19c5fa6d80c30
USER root

# Strix: into the image's own /app/.venv, which is first on its PATH.
ARG STRIX_RELEASE=https://github.com/satoridev01/strix/releases/download/v1.7.0-satori.4
ADD --checksum=sha256:d49d2e34f0e6f0e05f050e38bfb460a51e3fcf7612e3f608d4cd5557b433c0fc \
    ${STRIX_RELEASE}/requirements.txt /tmp/strix/requirements.txt
ADD --checksum=sha256:0ed31ca351e563c302a19cd97d63f7e52cad10bba4356ae8fae54bcf960edda4 \
    ${STRIX_RELEASE}/strix_agent-1.7.0-py3-none-any.whl /tmp/strix/
RUN pip install --no-cache-dir --require-hashes -r /tmp/strix/requirements.txt \
    && pip install --no-cache-dir --no-deps /tmp/strix/strix_agent-1.7.0-py3-none-any.whl \
    && rm -rf /tmp/strix

# RAPTOR: its own venv on the image's Python, kept off Strix's. run.py reads the checkout's HEAD.
COPY --from=ghcr.io/astral-sh/uv:0.13.4 /uv /usr/local/bin/uv
ARG RAPTOR_COMMIT=a1105a50ce7272f34458a88b18a4cf235cb44e49
RUN git init -q /opt/raptor-active-scan \
    && cd /opt/raptor-active-scan \
    && git fetch -q --depth 1 https://github.com/satoridev01/raptor.git "$RAPTOR_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && env -u VIRTUAL_ENV -u PYTHONPATH UV_PYTHON_DOWNLOADS=never \
       uv sync --no-cache --locked --no-dev --extra web --python /usr/bin/python3.14 \
    && chown -R pentester: /opt/raptor-active-scan

# Xalgorix: chromium, bs4 and requests already ship in the sandbox; the check fails the build if not.
COPY --from=xalgorix /xalgorix /go/bin/xalgorix
ENV PATH="/go/bin:${PATH}"
RUN command -v chromium curl jq git >/dev/null && python3 -c 'import bs4, requests'

# Our own scripts' interpreter, kept off both engines' venvs; active-scan runs pipeline.py with it.
COPY pyproject.toml uv.lock /opt/riskpoint-active/
RUN cd /opt/riskpoint-active \
    && env -u VIRTUAL_ENV -u PYTHONPATH UV_PYTHON_DOWNLOADS=never \
       uv sync --no-cache --locked --no-dev --no-install-project --python /usr/bin/python3.14

# Last, so a script edit rebuilds only these layers. active-scan lays them out in the working
# directory, so output/ lands there (/data/output on Satori).
COPY --chown=pentester:pentester src/ /opt/riskpoint-active/src/
COPY --chmod=755 active-scan /usr/local/bin/active-scan
RUN mkdir -p /data && chown pentester:pentester /data
ENV MODEL=z-ai/glm-5.3-flash ORDER=strix ENGINE_TIMEOUT_SECONDS=21600 BUDGET_USD=10
WORKDIR /data

USER pentester
# The base entrypoint starts Caido for Strix's proxy tools, then exports it as every command's
# proxy; the engines' own traffic, LLM calls included, goes direct.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh", "env", "-u", "http_proxy", "-u", "https_proxy", \
            "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY", "-u", "ALL_PROXY"]
