# Audit Rail — bundled VAPT runner (#69). OPTIONAL: started only with the `vapt` compose profile.
#
# Build from the REPO ROOT:
#     docker build -f _docker/dockerfile/audit-rail-vapt.Dockerfile -t audit-rail-vapt:TAG .
# (_docker/scripts/service_ctl.sh build 6 does this for you.)
#
# LICENSING — read before adding anything to this image. Every tool here is permissively
# licensed, which is what lets AuditRail ship it:
#     Nuclei  MIT          https://github.com/projectdiscovery/nuclei
#     naabu   MIT          https://github.com/projectdiscovery/naabu
#     Trivy   Apache-2.0   https://github.com/aquasecurity/trivy
# The NPSL-licensed network mapper is deliberately ABSENT and must stay absent: its licence does
# not allow bundling in a commercial product. AuditRail only IMPORTS its XML reports, produced
# by the customer's own copy (see _docker/VAPT.md, "Licensing"). Never add it, its companion
# tools, or any package or base image that pulls them in.
#
# OFFLINE BY DESIGN. Templates and the vulnerability database are snapshotted INTO the image
# at build time, and the runner passes -duc / --skip-db-update / --offline-scan, so a running
# scanner never reaches the internet for updates. Refresh them by REBUILDING the image (see
# _docker/VAPT.md for the air-gapped variant that copies pre-downloaded snapshots instead).

ARG NUCLEI_VERSION=3.3.7
ARG NAABU_VERSION=2.3.3
ARG TRIVY_VERSION=0.77.0
ARG NUCLEI_TEMPLATES_VERSION=10.1.1

# ── stage 1: fetch pinned release binaries and the offline data ───────────────────────────
FROM debian:12-slim AS fetch
ARG NUCLEI_VERSION
ARG NAABU_VERSION
ARG TRIVY_VERSION
ARG NUCLEI_TEMPLATES_VERSION
ARG TARGETARCH=amd64
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip tar \
      python3 python3-yaml \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
# The project's own release archives, checked against the project's own checksum files.
# naabu publishes one checksum file per OS (naabu-linux-checksums.txt), not a versioned one.
RUN set -eux; \
    curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt"; \
    grep " nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip$" "nuclei_${NUCLEI_VERSION}_checksums.txt" | sha256sum -c -; \
    unzip -o "nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" nuclei -d /out; \
    curl -fsSLO "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSLO "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu-linux-checksums.txt"; \
    grep " naabu_${NAABU_VERSION}_linux_${TARGETARCH}.zip$" naabu-linux-checksums.txt | sha256sum -c -; \
    unzip -o "naabu_${NAABU_VERSION}_linux_${TARGETARCH}.zip" naabu -d /out; \
    TRIVY_ARCH="$( [ "${TARGETARCH}" = arm64 ] && echo ARM64 || echo 64bit )"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -C /out trivy; \
    chmod 0755 /out/nuclei /out/naabu /out/trivy
# Nuclei templates (MIT): a pinned release snapshot, not "latest", so a rebuild is reproducible.
RUN set -eux; \
    curl -fsSL -o templates.tar.gz "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    mkdir -p /out/nuclei-templates; \
    tar -xzf templates.tar.gz --strip-components=1 -C /out/nuclei-templates; \
    echo "${NUCLEI_TEMPLATES_VERSION}" > /out/nuclei-templates/.version
# The CUSTOM-scope template index (#93): written next to .version, so the runner can refuse
# jobs if the two ever disagree. PyYAML lives in this stage only; the runtime stays stdlib-only.
COPY _docker/vapt/build_index.py /fetch/build_index.py
RUN python3 /fetch/build_index.py /out/nuclei-templates
# Trivy vulnerability DB snapshot, downloaded once here and never again at runtime.
RUN /out/trivy image --download-db-only --cache-dir /out/trivy-cache --no-progress

# ── stage 2: the runtime ─────────────────────────────────────────────────────────────────
FROM python:3.12-slim
# libpcap0.8: the naabu binary links libpcap.so.0.8 and will not start without it, even for
# the connect scan the runner uses. On trixie apt resolves the name to libpcap0.8t64.
# ca-certificates for TLS checks and registry pulls. Nothing else.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libpcap0.8 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 vapt \
 && useradd --system --uid 10001 --gid vapt --home-dir /var/lib/vapt --shell /usr/sbin/nologin vapt
COPY --from=fetch /out/nuclei /out/naabu /out/trivy /usr/local/bin/
COPY --from=fetch --chown=vapt:vapt /out/nuclei-templates /opt/nuclei-templates
COPY --from=fetch --chown=vapt:vapt /out/trivy-cache /opt/trivy-cache
COPY _docker/vapt/runner.py /opt/vapt/runner.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    TRIVY_CACHE_DIR=/opt/trivy-cache \
    VAPT_STATE_DIR=/var/lib/vapt \
    VAPT_WORK_DIR=/tmp/vapt \
    DISABLE_UPDATE_CHECK=true

RUN mkdir -p /var/lib/vapt && chown vapt:vapt /var/lib/vapt
VOLUME ["/var/lib/vapt"]
USER vapt
EXPOSE 8000
HEALTHCHECK --interval=60s --timeout=5s --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8000), 3)" || exit 1
CMD ["python", "/opt/vapt/runner.py"]
