# OpnAgent sandbox image: Ubuntu Server 26.04 + hermes-agent + opn-shim.
#
# This image is NOT run by docker compose — it is handed to OpenShell:
#   openshell sandbox create --from opnagent-sandbox:latest ...
# deploy/bootstrap.sh builds it with the host Docker engine.
#
# OpenShell requirements honored here:
#  - non-root USER (workload identity; UID >= 1)
#  - WORKDIR becomes the sandbox workspace on the Docker driver
#  - the agent and every tool it needs must be preinstalled
FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# build-essential/python3-dev: without their uv.lock we resolve
# hermes' [all] extra with plain pip, and a dep occasionally sdist-builds.
# (Their [matrix] extra — the one needing libolm — we do not carry.)
# openssh-client/inetutils-telnet/netcat-openbsd: LAN clients for the
# whitelist's host:<port> native-TCP rules (launcher/app/policy.py
# _tcp_binaries binds their exact paths). Baked here — the agent cannot
# apt-install at runtime (no mirror in the whitelist, and binaries are
# policy-bound by path).
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip python3-dev build-essential \
        ca-certificates curl git ripgrep jq \
        openssh-client inetutils-telnet netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# SQLite, pinned: ubuntu bases ship a libsqlite3 hermes blacklists at
# startup (24.04-era: 3.45.1 — WAL-reset corruption bug, sqlite.org/wal.html
# #walresetbug) — every state db then degrades to journal_mode=DELETE
# with a WARNING per process per db. Fix is >=3.51.3, so we build the
# release from source into /usr/local: the system python3's stdlib _sqlite3
# dlopen's libsqlite3.so.0 by soname (stable since 3.x, ABI backward
# compatible) and ldconfig's cache resolves /usr/local/lib (listed first
# via libc.conf) ahead of /usr/lib/x86_64-linux-gnu. The venv python is
# a symlink to the system one, so the hermes interpreter inherits it.
# Pinned to an EXACT version (not "latest"): rebuilds must be bit-stable
# against upstream drift. Bump SQLITE_VER + SQLITE_YEAR together (tarballs
# live under sqlite.org/<release-year>/). The final assert fails the build
# if the pin and the loaded library ever disagree.
ARG SQLITE_VER=3.53.4
ARG SQLITE_YEAR=2026
RUN set -e; \
    VNN=$(echo "$SQLITE_VER" | awk -F. '{printf "%d%02d%02d00", $1, $2, $3}'); \
    curl -fsSLo /tmp/sqlite.tar.gz \
      "https://sqlite.org/${SQLITE_YEAR}/sqlite-autoconf-${VNN}.tar.gz"; \
    tar -xzf /tmp/sqlite.tar.gz -C /tmp; \
    cd /tmp/sqlite-autoconf-${VNN}; \
    ./configure --prefix=/usr/local --disable-static >/dev/null; \
    make -j"$(nproc)" >/dev/null; \
    make install >/dev/null; \
    ldconfig; \
    rm -rf /tmp/sqlite.tar.gz /tmp/sqlite-autoconf-${VNN}; \
    python3 -c "import sqlite3, sys; v = sqlite3.sqlite_version; print('stdlib sqlite3 ->', v); sys.exit(0 if tuple(map(int, v.split('.'))) >= tuple(map(int, '${SQLITE_VER}'.split('.'))) else 1)"

# hermes-agent from a git CHECKOUT at a GitHub date tag. Since 0.20 PyPI
# is not a distribution channel at all (setup.py hard-fails wheel builds)
# and since 0.21 wheels would not carry the web/TUI assets either —
# setup.py's docstring: assets are "resolved at runtime via env-var
# overrides set by the nix wrapper or the source-checkout layout". So we
# ship the checkout itself (their sanctioned layout) and pip-EDITABLE
# install into a dedicated venv: the guard only blocks bdist_wheel/sdist,
# build_editable is explicitly allowed. venv python stays the resolved
# system interpreter OpenShell network rules bind to (on this base:
# /usr/bin/python3.14 — venv's python symlinks there; the launcher names
# that path in policy/profile binaries, launcher/app/policy.py
# BIN_PY_PATH / OPN_SANDBOX_PYTHON); PYTHONDONTWRITEBYTECODE keeps the
# policy-read-only checkout free of runtime .pyc writes.
#
# GitHub publishes both semver tags (current pin v0.22.2) and date tags;
# --build-arg HERMES_REF=<tag> accepts either (git ls-remote --tags to
# check). Historical note: v2026.9.24 WAS version 0.21.5; PyPI's newest
# (0.19.0) is a v2026.7.20-era build carrying a dashboard bug — sessions
# page never leaves "loading" — reproduced against hermes directly with
# our stack fully bypassed, which is why PyPI stays off the table.
ARG HERMES_REF=v0.23.5
RUN set -e; \
    git clone --depth 1 --branch "${HERMES_REF}" \
      https://github.com/NousResearch/hermes-agent.git /opt/hermes; \
    python3 -m venv /opt/hermes-venv; \
    /opt/hermes-venv/bin/pip install --no-cache-dir uv; \
    cd /opt/hermes; \
    /opt/hermes-venv/bin/uv export --frozen --extra all --no-emit-project \
        -o /tmp/hermes-reqs.txt; \
    /opt/hermes-venv/bin/uv pip install --python /opt/hermes-venv/bin/python \
        --no-cache -r /tmp/hermes-reqs.txt -e "/opt/hermes[all]"; \
    rm -f /tmp/hermes-reqs.txt; \
    ln -sf /opt/hermes-venv/bin/hermes /usr/local/bin/hermes; \
    ln -sf /opt/hermes-venv/bin/hermes-agent /usr/local/bin/hermes-agent; \
    ln -sf /opt/hermes-venv/bin/hermes-acp /usr/local/bin/hermes-acp || true

# hermes-webui (github.com/nesquena/hermes-webui): the replacement for
# hermes' built-in dashboard web UI. Pure Python + vanilla JS — no build
# step, no bundler — so the git checkout IS the deployment. It runs the
# agent IN-PROCESS against the same ~/.hermes config.yaml the entrypoint
# generates, so provider/key wiring is unchanged (fake keys -> shim).
# Deps are only pyyaml + cryptography; install into hermes' venv so the
# server imports the agent packages side by side.
# Pinned to a release tag (GHCR images exist too, but we run inside OUR
# sandbox image, not a sidecar — a sidecar would run tools outside the
# OpenShell policy boundary, their two-container limitation #681).
ARG HERMES_WEBUI_REF=v0.52.741
RUN set -e; \
    git clone --depth 1 --branch "${HERMES_WEBUI_REF}" \
      https://github.com/nesquena/hermes-webui.git /opt/hermes-webui; \
    /opt/hermes-venv/bin/pip install --no-cache-dir \
      -r /opt/hermes-webui/requirements.txt; \
    test -f /opt/hermes-webui/server.py; \
    echo "hermes-webui ${HERMES_WEBUI_REF} baked at /opt/hermes-webui"

# Node 26 LTS: hermes' own Dockerfile "pins its toolchain to Node 26
# everywhere" and copies node+npm out of the node:26 image — both the
# build-time vite runs below and the dashboard's embedded chat TUI
# (`node --expose-gc /opt/hermes/ui-tui/dist/entry.js`) use it. The
# hermes-webui swap does NOT need node — the vite dists below are only
# kept so `hermes dashboard`/TUI still work as the entrypoint fallback
# and for manual CLI use inside the sandbox.
# Pre-baked under /usr (already read+exec in the sandbox policy
# baseline) so hermes never downloads node from nodejs.org at runtime —
# keep it out of the URL whitelist. Version looked up from nodejs.org's
# index.json (newest-first) so the patch number never needs hand-
# bumping. (.tar.gz not .tar.xz: the ubuntu base ships no xz binary.)
ARG NODE_MAJOR=26
RUN set -e; \
    NV=$(curl -fsSL https://nodejs.org/dist/index.json \
          | jq -r --arg maj "v${NODE_MAJOR}." \
              '[.[] | select(.version | startswith($maj))][0].version'); \
    test -n "$NV" && test "$NV" != "null"; \
    curl -fsSLo /tmp/node.tar.gz \
      "https://nodejs.org/dist/${NV}/node-${NV}-linux-x64.tar.gz"; \
    mkdir -p /usr/local/node; \
    tar -xzf /tmp/node.tar.gz -C /usr/local/node --strip-components=1; \
    rm /tmp/node.tar.gz; \
    ln -sf /usr/local/node/bin/node /usr/local/bin/node; \
    ln -sf /usr/local/node/bin/npm  /usr/local/bin/npm; \
    ln -sf /usr/local/node/bin/npx  /usr/local/bin/npx; \
    node --version; npm --version


# ============================================================
# Hermes frontend build (official v0.23.5 pipeline)
# ============================================================

ENV HERMES_WEB_DIST=/opt/hermes/hermes_cli/web_dist \
    HERMES_TUI_DIR=/opt/hermes/ui-tui

RUN set -eu; \
    cd /opt/hermes; \
    \
    echo "===== Install pinned pnpm ====="; \
    python3 -c 'from pathlib import Path; from pm import ensure, installed_package; ensure("pnpm", explicit=True); Path("/usr/local/bin/pnpm").symlink_to(installed_package("pnpm").binary)'; \
    pnpm --version; \
    \
    echo "===== Prepare workspace dependencies ====="; \
    node scripts/build/node-deps.mjs \
        --source /opt/hermes \
        --workspace ui-tui \
        --workspace web; \
    \
    echo "===== Verify icon dependencies ====="; \
    /opt/hermes-venv/bin/python -c "import PIL, resvg_py"; \
    \
    echo "===== Generate icons ====="; \
    /opt/hermes-venv/bin/python -I \
        scripts/generate_icons.py \
        --source /opt/hermes \
        --out /tmp/hermes-icons; \
    \
    echo "===== Build TUI ====="; \
    node scripts/build/tui.mjs \
        --source /opt/hermes \
        --out /opt/products/tui; \
    \
    echo "===== Build Web Dashboard ====="; \
    node scripts/build/web.mjs \
        --source /opt/hermes \
        --icons /tmp/hermes-icons \
        --out /opt/products/web; \
    \
    echo "===== Install frontend artifacts ====="; \
    mkdir -p \
        /opt/hermes/ui-tui \
        /opt/hermes/hermes_cli/web_dist; \
    cp -a /opt/products/tui/dist \
        /opt/hermes/ui-tui/; \
    cp -a /opt/products/web/. \
        /opt/hermes/hermes_cli/web_dist/; \
    \
    echo "===== Verify artifacts ====="; \
    test -f /opt/hermes/ui-tui/dist/entry.js; \
    test -f /opt/hermes/hermes_cli/web_dist/index.html; \
    \
    echo "===== Cleanup build artifacts ====="; \
    rm -rf /opt/products /tmp/hermes-icons; \
    \
    echo "Hermes frontend build OK"


# code-server (browser VS Code) — the dev-branch launcher integration mounts
# it at /codeserver/* behind the same users.json login gate (see
# launcher/app/main.py _expose_code_server and deploy/docker-compose.yml
# OPN_CODESERVER_*). Bundled node binary, so the sandbox's node is not
# needed here. Kept OUTSIDE the persistent workspace (~/workspace) on
# purpose: the backup zips (`.hermes` + `workspace`, re-materialised on
# sandbox recreate) would otherwise carry ~250 MB of it. Pinned by exact
# version + sha256 — bump both together.
ARG CODE_SERVER_VERSION=4.146.0
ARG CODE_SERVER_SHA256=cf7e82ca5fe1df664d43a43d900c3c9710f8f3403a5e8d0e18f6a12d10d7401b
RUN set -e; \
    curl -fsSLo /tmp/code-server.tar.gz \
      "https://github.com/coder/code-server/releases/download/v${CODE_SERVER_VERSION}/code-server-${CODE_SERVER_VERSION}-linux-amd64.tar.gz"; \
    echo "${CODE_SERVER_SHA256}  /tmp/code-server.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/code-server; \
    tar -xzf /tmp/code-server.tar.gz -C /tmp; \
    cp -a "/tmp/code-server-${CODE_SERVER_VERSION}-linux-amd64/." /opt/code-server/; \
    rm -rf /tmp/code-server.tar.gz "/tmp/code-server-${CODE_SERVER_VERSION}-linux-amd64"; \
    chmod -R a+rX /opt/code-server; \
    /opt/code-server/bin/code-server --version


# No explicit --uid: the ubuntu base already ships an `ubuntu` user at uid 1000.
# OpenShell only requires non-root; our policies bind binaries by PATH, not uid.
RUN useradd --create-home --shell /bin/bash opn

# opn-shim + entrypoint. Modes explicit (--chmod): host checkouts under
# restrictive umasks otherwise COPY root-owned 0400/0444 trees and the
# supervisor's uid-1000 spawn dies with EACCES.
COPY --chmod=0644 shim/shim.py /opt/opnagent/shim/shim.py
COPY --chmod=0755 entrypoint.sh /opt/opnagent/entrypoint.sh

RUN chmod 755 /opt/opnagent /opt/opnagent/shim && \
    chmod 755 /opt/opnagent/entrypoint.sh && \
    chmod 644 /opt/opnagent/shim/shim.py

USER opn
WORKDIR /home/opn/workspace
ENV HOME=/home/opn

CMD ["/opt/opnagent/entrypoint.sh"]
