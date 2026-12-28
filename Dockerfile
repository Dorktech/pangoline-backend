# syntax=docker/dockerfile:1
#
# Pangoline backend + full external Security Test engines.
#
# The engines (Nuclei + full template library, httpx, katana, ffuf,
# dalfox, sqlmap, commix, nikto, OWASP ZAP, plus the GitHub
# code-scanning engines Semgrep, gitleaks, trufflehog, trivy,
# bandit and ESLint + eslint-plugin-security) are installed
# unmodified under /opt/pentest and invoked by the backend as
# separate processes only; no engine code is merged into
# Pangoline. See THIRD-PARTY-NOTICES.md. Licence texts ship in
# /opt/pentest/licenses and the corresponding source of the
# GPL/LGPL/AGPL tools (sqlmap, commix, nikto, Semgrep,
# trufflehog) ships in /opt/pentest/src. Semgrep runs the
# original Pangoline rules in /opt/pentest/semgrep-rules: the
# Semgrep-maintained registry rules are internal-use-only
# (Semgrep Rules License v1.0) and are not bundled. Trivy's
# vulnerability DB + checks bundle are downloaded at build time
# into /opt/pentest/trivy-cache (about 1.9 GB; the image is
# correspondingly large) and used offline at runtime; rebuild
# the image to refresh the DB.
#
# Every engine is pinned to an exact upstream release/tag below.
# Bump a version here and in THIRD-PARTY-NOTICES.md / README.md
# together; binary downloads are SHA-256 verified at build time.

ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
ARG HTTPX_VERSION=1.13.1
ARG KATANA_VERSION=1.9.0
ARG FFUF_VERSION=2.3.0
ARG DALFOX_VERSION=2.13.2
ARG SQLMAP_VERSION=1.10.12
ARG COMMIX_VERSION=4.2
ARG NIKTO_VERSION=2.6.1
ARG ZAP_VERSION=2.17.1
ARG SEMGREP_VERSION=1.190.0
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.101.0
ARG TRIVY_VERSION=0.77.0
ARG BANDIT_VERSION=1.9.4
ARG ESLINT_VERSION=10.17.0
ARG ESLINT_PLUGIN_SECURITY_VERSION=4.2.1

# ------------------------------------------------------------------
# Stage 1: download/clone the engines (build tools stay in this stage)
# ------------------------------------------------------------------
FROM debian:bookworm-slim AS engines

ARG TARGETARCH
ARG NUCLEI_VERSION
ARG NUCLEI_TEMPLATES_VERSION
ARG HTTPX_VERSION
ARG KATANA_VERSION
ARG FFUF_VERSION
ARG DALFOX_VERSION
ARG SQLMAP_VERSION
ARG COMMIX_VERSION
ARG NIKTO_VERSION
ARG ZAP_VERSION
ARG SEMGREP_VERSION
ARG GITLEAKS_VERSION
ARG TRUFFLEHOG_VERSION
ARG TRIVY_VERSION
ARG BANDIT_VERSION

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git unzip python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      amd64) \
        NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6; \
        HTTPX_SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866; \
        KATANA_SHA256=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f; \
        FFUF_SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb; \
        DALFOX_SHA256=92f75572b40168629af1de80fb640a8a7de2d771cf79a2e41257397f001b4db3; \
        GITLEAKS_ARCH=x64; GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
        TRUFFLEHOG_SHA256=6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67; \
        TRIVY_ARCH=64bit; TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
      arm64) \
        NUCLEI_SHA256=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07; \
        HTTPX_SHA256=b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91; \
        KATANA_SHA256=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db; \
        FFUF_SHA256=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8; \
        DALFOX_SHA256=2ba0f4d3a0698046ac7679564d390e3698c39419bfa1a30ca158a4f6b071f8b4; \
        GITLEAKS_ARCH=arm64; GITLEAKS_SHA256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
        TRUFFLEHOG_SHA256=24238c8ce1fd697755db00a229378c629e1f99bef43649e26632e845c3dcf0ea; \
        TRIVY_ARCH=ARM64; TRIVY_SHA256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
      *) echo "unsupported architecture: ${ARCH} (amd64/arm64 only)" >&2; exit 1 ;; \
    esac; \
    ZAP_SHA256=422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58; \
    mkdir -p /opt/pentest/bin /opt/pentest/licenses /opt/pentest/src /tmp/dl; \
    dl() { curl -fsSL --retry 3 -o "/tmp/dl/$2" "$1"; echo "$3  /tmp/dl/$2" | sha256sum -c -; }; \
    find_bin() { \
      found="$(find "/tmp/x-$1" -type f -iname "$1" | head -n 1)"; \
      if [ -z "${found}" ]; then \
        found="$(find "/tmp/x-$1" -type f \( -iname "$1-*" -o -iname "$1_*" \) | head -n 1)"; \
      fi; \
      if [ -z "${found}" ]; then \
        echo "binary $1 not found in archive; contents:" >&2; \
        find "/tmp/x-$1" -type f >&2; exit 1; \
      fi; \
      install -m 0755 "${found}" "/opt/pentest/bin/$1"; }; \
    install_from_zip() { \
      mkdir -p "/tmp/x-$1"; unzip -q "/tmp/dl/$2" -d "/tmp/x-$1"; find_bin "$1"; }; \
    install_from_tgz() { \
      mkdir -p "/tmp/x-$1"; tar -xzf "/tmp/dl/$2" -C "/tmp/x-$1"; find_bin "$1"; }; \
    dl "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${ARCH}.zip" nuclei.zip "${NUCLEI_SHA256}"; \
    install_from_zip nuclei nuclei.zip; \
    dl "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${ARCH}.zip" httpx.zip "${HTTPX_SHA256}"; \
    install_from_zip httpx httpx.zip; \
    dl "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${ARCH}.zip" katana.zip "${KATANA_SHA256}"; \
    install_from_zip katana katana.zip; \
    dl "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${ARCH}.tar.gz" ffuf.tar.gz "${FFUF_SHA256}"; \
    install_from_tgz ffuf ffuf.tar.gz; \
    dl "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-linux-${ARCH}.tar.gz" dalfox.tar.gz "${DALFOX_SHA256}"; \
    install_from_tgz dalfox dalfox.tar.gz; \
    dl "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz" gitleaks.tar.gz "${GITLEAKS_SHA256}"; \
    install_from_tgz gitleaks gitleaks.tar.gz; \
    dl "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH}.tar.gz" trufflehog.tar.gz "${TRUFFLEHOG_SHA256}"; \
    install_from_tgz trufflehog trufflehog.tar.gz; \
    dl "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" trivy.tar.gz "${TRIVY_SHA256}"; \
    install_from_tgz trivy trivy.tar.gz; \
    dl "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" zap.tar.gz "${ZAP_SHA256}"; \
    mkdir -p /opt/pentest/zap; \
    tar -xzf /tmp/dl/zap.tar.gz -C /opt/pentest/zap --strip-components=1; \
    test -x /opt/pentest/zap/zap.sh; \
    ln -s ../zap/zap.sh /opt/pentest/bin/zap.sh; \
    git clone --depth 1 --branch "v${NUCLEI_TEMPLATES_VERSION}" \
      https://github.com/projectdiscovery/nuclei-templates.git \
      /opt/pentest/nuclei-templates; \
    git clone --depth 1 --branch "${SQLMAP_VERSION}" \
      https://github.com/sqlmapproject/sqlmap.git /opt/pentest/src/sqlmap; \
    git clone --depth 1 --branch "v${COMMIX_VERSION}" \
      https://github.com/commixproject/commix.git /opt/pentest/src/commix; \
    git clone --depth 1 --branch "${NIKTO_VERSION}" \
      https://github.com/sullo/nikto.git /opt/pentest/src/nikto; \
    git clone --depth 1 --branch "v${SEMGREP_VERSION}" \
      https://github.com/semgrep/semgrep.git /opt/pentest/src/semgrep; \
    git clone --depth 1 --branch "v${TRUFFLEHOG_VERSION}" \
      https://github.com/trufflesecurity/trufflehog.git /opt/pentest/src/trufflehog; \
    test -f /opt/pentest/src/sqlmap/sqlmap.py; \
    test -f /opt/pentest/src/commix/commix.py; \
    test -f /opt/pentest/src/nikto/program/nikto.pl; \
    printf '#!/bin/sh\nexec python3 /opt/pentest/src/sqlmap/sqlmap.py "$@"\n' \
      > /opt/pentest/bin/sqlmap; \
    printf '#!/bin/sh\nexec python3 /opt/pentest/src/commix/commix.py "$@"\n' \
      > /opt/pentest/bin/commix; \
    printf '#!/bin/sh\nexec perl /opt/pentest/src/nikto/program/nikto.pl "$@"\n' \
      > /opt/pentest/bin/nikto; \
    chmod 0755 /opt/pentest/bin/sqlmap /opt/pentest/bin/commix /opt/pentest/bin/nikto; \
    curl -fsSL -o /opt/pentest/licenses/nuclei-LICENSE.md \
      "https://raw.githubusercontent.com/projectdiscovery/nuclei/v${NUCLEI_VERSION}/LICENSE.md"; \
    curl -fsSL -o /opt/pentest/licenses/httpx-LICENSE.md \
      "https://raw.githubusercontent.com/projectdiscovery/httpx/v${HTTPX_VERSION}/LICENSE.md"; \
    curl -fsSL -o /opt/pentest/licenses/katana-LICENSE.md \
      "https://raw.githubusercontent.com/projectdiscovery/katana/v${KATANA_VERSION}/LICENSE.md"; \
    curl -fsSL -o /opt/pentest/licenses/ffuf-LICENSE \
      "https://raw.githubusercontent.com/ffuf/ffuf/v${FFUF_VERSION}/LICENSE"; \
    curl -fsSL -o /opt/pentest/licenses/dalfox-LICENSE.txt \
      "https://raw.githubusercontent.com/hahwul/dalfox/v${DALFOX_VERSION}/LICENSE.txt"; \
    curl -fsSL -o /opt/pentest/licenses/nuclei-templates-LICENSE.md \
      "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/v${NUCLEI_TEMPLATES_VERSION}/LICENSE.md"; \
    curl -fsSL -o /opt/pentest/licenses/zap-LICENSE \
      "https://raw.githubusercontent.com/zaproxy/zaproxy/v${ZAP_VERSION}/LICENSE"; \
    curl -fsSL -o /opt/pentest/licenses/zap-LEGALNOTICE.md \
      "https://raw.githubusercontent.com/zaproxy/zaproxy/v${ZAP_VERSION}/LEGALNOTICE.md"; \
    if [ -d /opt/pentest/zap/license ]; then \
      mkdir -p /opt/pentest/licenses/zap-license; \
      cp -r /opt/pentest/zap/license/. /opt/pentest/licenses/zap-license/; \
    fi; \
    cp /opt/pentest/src/sqlmap/LICENSE /opt/pentest/licenses/sqlmap-LICENSE; \
    cp /opt/pentest/src/commix/LICENSE.txt /opt/pentest/licenses/commix-LICENSE.txt; \
    for f in /opt/pentest/src/nikto/COPYING*; do \
      cp "${f}" "/opt/pentest/licenses/nikto-$(basename "${f}")"; \
    done; \
    cp /opt/pentest/src/semgrep/LICENSE /opt/pentest/licenses/semgrep-LICENSE; \
    cp /opt/pentest/src/trufflehog/LICENSE /opt/pentest/licenses/trufflehog-LICENSE; \
    curl -fsSL -o /opt/pentest/licenses/gitleaks-LICENSE \
      "https://raw.githubusercontent.com/gitleaks/gitleaks/v${GITLEAKS_VERSION}/LICENSE"; \
    curl -fsSL -o /opt/pentest/licenses/trivy-LICENSE \
      "https://raw.githubusercontent.com/aquasecurity/trivy/v${TRIVY_VERSION}/LICENSE"; \
    curl -fsSL -o /opt/pentest/licenses/bandit-LICENSE \
      "https://raw.githubusercontent.com/PyCQA/bandit/${BANDIT_VERSION}/LICENSE"; \
    find /opt/pentest/nuclei-templates -name '*.yaml' | wc -l \
      > /opt/pentest/nuclei-templates-count.txt; \
    { \
      echo "nuclei ${NUCLEI_VERSION} https://github.com/projectdiscovery/nuclei/releases/tag/v${NUCLEI_VERSION}"; \
      echo "nuclei-templates ${NUCLEI_TEMPLATES_VERSION} https://github.com/projectdiscovery/nuclei-templates/tree/v${NUCLEI_TEMPLATES_VERSION} commit $(git -C /opt/pentest/nuclei-templates rev-parse HEAD) templates $(cat /opt/pentest/nuclei-templates-count.txt)"; \
      echo "httpx ${HTTPX_VERSION} https://github.com/projectdiscovery/httpx/releases/tag/v${HTTPX_VERSION}"; \
      echo "katana ${KATANA_VERSION} https://github.com/projectdiscovery/katana/releases/tag/v${KATANA_VERSION}"; \
      echo "ffuf ${FFUF_VERSION} https://github.com/ffuf/ffuf/releases/tag/v${FFUF_VERSION}"; \
      echo "dalfox ${DALFOX_VERSION} https://github.com/hahwul/dalfox/releases/tag/v${DALFOX_VERSION}"; \
      echo "sqlmap ${SQLMAP_VERSION} https://github.com/sqlmapproject/sqlmap/tree/${SQLMAP_VERSION} commit $(git -C /opt/pentest/src/sqlmap rev-parse HEAD) source /opt/pentest/src/sqlmap"; \
      echo "commix ${COMMIX_VERSION} https://github.com/commixproject/commix/tree/v${COMMIX_VERSION} commit $(git -C /opt/pentest/src/commix rev-parse HEAD) source /opt/pentest/src/commix"; \
      echo "nikto ${NIKTO_VERSION} https://github.com/sullo/nikto/tree/${NIKTO_VERSION} commit $(git -C /opt/pentest/src/nikto rev-parse HEAD) source /opt/pentest/src/nikto"; \
      echo "zap ${ZAP_VERSION} https://github.com/zaproxy/zaproxy/releases/tag/v${ZAP_VERSION}"; \
      echo "semgrep ${SEMGREP_VERSION} https://github.com/semgrep/semgrep/tree/v${SEMGREP_VERSION} commit $(git -C /opt/pentest/src/semgrep rev-parse HEAD) source /opt/pentest/src/semgrep rules /opt/pentest/semgrep-rules (original Pangoline rules)"; \
      echo "gitleaks ${GITLEAKS_VERSION} https://github.com/gitleaks/gitleaks/releases/tag/v${GITLEAKS_VERSION}"; \
      echo "trufflehog ${TRUFFLEHOG_VERSION} https://github.com/trufflesecurity/trufflehog/tree/v${TRUFFLEHOG_VERSION} commit $(git -C /opt/pentest/src/trufflehog rev-parse HEAD) source /opt/pentest/src/trufflehog"; \
      echo "trivy ${TRIVY_VERSION} https://github.com/aquasecurity/trivy/releases/tag/v${TRIVY_VERSION} db-cache /opt/pentest/trivy-cache"; \
      echo "bandit ${BANDIT_VERSION} https://github.com/PyCQA/bandit/releases/tag/${BANDIT_VERSION}"; \
    } > /opt/pentest/VERSIONS.txt; \
    cat /opt/pentest/VERSIONS.txt; \
    rm -rf /opt/pentest/nuclei-templates/.git \
           /opt/pentest/src/sqlmap/.git \
           /opt/pentest/src/commix/.git \
           /opt/pentest/src/nikto/.git \
           /opt/pentest/src/semgrep/.git \
           /opt/pentest/src/trufflehog/.git \
           /tmp/dl /tmp/x-*; \
    chmod -R a+rX /opt/pentest

# Semgrep + bandit: pinned Python venv (hash-verified wheels,
# engines/python/requirements.txt). The venv interpreter is the
# bookworm /usr/bin/python3, which the runtime stage also ships.
COPY engines/python/requirements.txt /tmp/pangoline-engine-requirements.txt
RUN python3 -m venv /opt/pentest/venv \
 && /opt/pentest/venv/bin/pip install --no-cache-dir --require-hashes \
      --only-binary=:all: -r /tmp/pangoline-engine-requirements.txt \
 && ln -s ../venv/bin/semgrep /opt/pentest/bin/semgrep \
 && ln -s ../venv/bin/bandit /opt/pentest/bin/bandit \
 && /opt/pentest/bin/semgrep --version \
 && /opt/pentest/bin/bandit --version \
 && /opt/pentest/bin/gitleaks version \
 && /opt/pentest/bin/trufflehog --version \
 && /opt/pentest/bin/trivy --version \
 && chmod -R a+rX /opt/pentest

# Trivy offline cache: vulnerability DB + IaC checks bundle are
# downloaded at build time only (about 1.9 GB). Runtime scans use
# --skip-db-update --skip-check-update --offline-scan and never
# download. Rebuild the image to refresh the DB; each scan row
# states the DB date from db/metadata.json.
RUN mkdir -p /opt/pentest/trivy-cache /tmp/trivy-empty \
 && /opt/pentest/bin/trivy fs --download-db-only \
      --cache-dir /opt/pentest/trivy-cache --no-progress \
 && /opt/pentest/bin/trivy fs /tmp/trivy-empty \
      --scanners misconfig,secret --format json \
      --output /tmp/trivy-empty.json \
      --cache-dir /opt/pentest/trivy-cache \
      --skip-db-update --skip-java-db-update --offline-scan \
      --no-progress --exit-code 0 \
 && test -f /opt/pentest/trivy-cache/db/metadata.json \
 && test -d /opt/pentest/trivy-cache/policy \
 && cat /opt/pentest/trivy-cache/db/metadata.json \
 && rm -rf /tmp/trivy-empty /tmp/trivy-empty.json \
 && chmod -R a+rX /opt/pentest/trivy-cache

# ------------------------------------------------------------------
# Stage 1b: ESLint + eslint-plugin-security (pinned by lockfile
# integrity hashes in engines/eslint/package-lock.json)
# ------------------------------------------------------------------
FROM node:22-bookworm-slim AS eslint-engine
WORKDIR /opt/pentest/eslint
COPY engines/eslint/package.json engines/eslint/package-lock.json \
     engines/eslint/eslint.config.mjs ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
 && ./node_modules/.bin/eslint --version \
 && mkdir -p /opt/pentest/licenses \
 && cp node_modules/eslint/LICENSE /opt/pentest/licenses/eslint-LICENSE \
 && cp node_modules/eslint-plugin-security/LICENSE \
      /opt/pentest/licenses/eslint-plugin-security-LICENSE \
 && cp node_modules/@typescript-eslint/parser/LICENSE \
      /opt/pentest/licenses/typescript-eslint-parser-LICENSE \
 && cp node_modules/typescript/LICENSE.txt \
      /opt/pentest/licenses/typescript-LICENSE \
 && chmod -R a+rX /opt/pentest

# ------------------------------------------------------------------
# Stage 2: backend runtime (Node + engine runtimes: Python, Perl, JRE)
# ------------------------------------------------------------------
FROM node:22-bookworm-slim

ARG NUCLEI_VERSION
ARG NUCLEI_TEMPLATES_VERSION
ARG HTTPX_VERSION
ARG KATANA_VERSION
ARG FFUF_VERSION
ARG DALFOX_VERSION
ARG SQLMAP_VERSION
ARG COMMIX_VERSION
ARG NIKTO_VERSION
ARG ZAP_VERSION
ARG SEMGREP_VERSION
ARG GITLEAKS_VERSION
ARG TRUFFLEHOG_VERSION
ARG TRIVY_VERSION
ARG BANDIT_VERSION
ARG ESLINT_VERSION
ARG ESLINT_PLUGIN_SECURITY_VERSION

LABEL org.opencontainers.image.title="pangoline-backend" \
      pangoline.pentest.engines="nuclei=${NUCLEI_VERSION} nuclei-templates=${NUCLEI_TEMPLATES_VERSION} httpx=${HTTPX_VERSION} katana=${KATANA_VERSION} ffuf=${FFUF_VERSION} dalfox=${DALFOX_VERSION} sqlmap=${SQLMAP_VERSION} commix=${COMMIX_VERSION} nikto=${NIKTO_VERSION} zap=${ZAP_VERSION} nmap=debian-bookworm semgrep=${SEMGREP_VERSION} gitleaks=${GITLEAKS_VERSION} trufflehog=${TRUFFLEHOG_VERSION} trivy=${TRIVY_VERSION} bandit=${BANDIT_VERSION} eslint=${ESLINT_VERSION} eslint-plugin-security=${ESLINT_PLUGIN_SECURITY_VERSION}"

ENV NODE_ENV=production \
    PORT=8787 \
    PANGOLINE_DB_PATH=/data/backend.db \
    PANGOLINE_DATA_DIR=/data \
    HOME=/tmp \
    JAVA_TOOL_OPTIONS="-Xmx512m -Djava.awt.headless=true" \
    PANGOLINE_PENTEST_BIN_DIR=/opt/pentest/bin \
    PANGOLINE_HTTPX_BIN=/opt/pentest/bin/httpx \
    PANGOLINE_KATANA_BIN=/opt/pentest/bin/katana \
    PANGOLINE_FFUF_BIN=/opt/pentest/bin/ffuf \
    PANGOLINE_NUCLEI_BIN=/opt/pentest/bin/nuclei \
    PANGOLINE_NUCLEI_TEMPLATES=/opt/pentest/nuclei-templates \
    PANGOLINE_DALFOX_BIN=/opt/pentest/bin/dalfox \
    PANGOLINE_SQLMAP_BIN=/opt/pentest/bin/sqlmap \
    PANGOLINE_COMMIX_BIN=/opt/pentest/bin/commix \
    PANGOLINE_NIKTO_BIN=/opt/pentest/bin/nikto \
    PANGOLINE_ZAP_BIN=/opt/pentest/zap/zap.sh \
    PANGOLINE_NMAP_BIN=/usr/bin/nmap \
    PANGOLINE_FFUF_WORDLIST=/app/engines/wordlists/common-paths.txt \
    PANGOLINE_SEMGREP_BIN=/opt/pentest/bin/semgrep \
    PANGOLINE_SEMGREP_RULES=/opt/pentest/semgrep-rules \
    PANGOLINE_GITLEAKS_BIN=/opt/pentest/bin/gitleaks \
    PANGOLINE_TRUFFLEHOG_BIN=/opt/pentest/bin/trufflehog \
    PANGOLINE_TRIVY_BIN=/opt/pentest/bin/trivy \
    PANGOLINE_TRIVY_CACHE_DIR=/opt/pentest/trivy-cache \
    PANGOLINE_BANDIT_BIN=/opt/pentest/bin/bandit \
    PANGOLINE_ESLINT_BIN=/opt/pentest/eslint/node_modules/.bin/eslint \
    PANGOLINE_ESLINT_CONFIG=/opt/pentest/eslint/eslint.config.mjs \
    PATH="/opt/pentest/bin:${PATH}"

# python3: sqlmap/commix. perl + SSLeay/SSL: nikto (HTTPS targets).
# default-jre-headless: OWASP ZAP headless. nmap: service/version scan. ca-certificates: every
# engine verifying TLS to the authorised target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      python3 \
      perl \
      libnet-ssleay-perl \
      libio-socket-ssl-perl \
      default-jre-headless \
      nmap \
 && rm -rf /var/lib/apt/lists/*

COPY --from=engines /opt/pentest /opt/pentest
COPY --from=eslint-engine /opt/pentest/eslint /opt/pentest/eslint
COPY --from=eslint-engine /opt/pentest/licenses/eslint-LICENSE /opt/pentest/licenses/eslint-LICENSE
COPY --from=eslint-engine /opt/pentest/licenses/eslint-plugin-security-LICENSE /opt/pentest/licenses/eslint-plugin-security-LICENSE
COPY --from=eslint-engine /opt/pentest/licenses/typescript-eslint-parser-LICENSE /opt/pentest/licenses/typescript-eslint-parser-LICENSE
COPY --from=eslint-engine /opt/pentest/licenses/typescript-LICENSE /opt/pentest/licenses/typescript-LICENSE
COPY engines/semgrep-rules /opt/pentest/semgrep-rules

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY guard ./guard
COPY public ./public
COPY scripts ./scripts
COPY guard-routes.json ./
COPY engines ./engines
COPY THIRD-PARTY-NOTICES.md ./
COPY THIRD-PARTY-NOTICES.md /opt/pentest/licenses/THIRD-PARTY-NOTICES.md

RUN mkdir -p /data && chown -R node:node /app /data && chmod -R a+rX /opt/pentest
USER node
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# --experimental-sqlite enables the built-in node:sqlite module on Node 22.
CMD ["node", "--experimental-sqlite", "src/server.js"]
