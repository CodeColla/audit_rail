# Audit Rail — agent package builder (#56, profile `agent`).
#
#   ./_docker/scripts/service_ctl.sh build 5
#
# Built WITH internet, once per release; runs WITHOUT it. Building fetches orbit and osqueryd for
# Linux, Windows and macOS from Fleet's update repository and verifies them through its TUF chain
# (_docker/agent/tuf_mirror.py). At runtime the builder signs a local repository over exactly
# those files and runs `fleetctl package --disable-updates` against it on 127.0.0.1.
#
# For an air-gapped site: build here, then `docker save audit-rail-agent-builder | gzip` and
# load it there (_docker/AGENT.md, "Offline images").
#
# The fleetctl image already carries the native packaging tools (dpkg/rpm, Wine + WiX for .msi,
# bomutils/xar for .pkg). It runs as root because its Wine prefix is root-owned.
ARG FLEETCTL_IMAGE=fleetdm/fleetctl:v4.75.0
FROM ${FLEETCTL_IMAGE}

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-cryptography openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/auditrail
COPY _docker/agent/tuf_mirror.py _docker/agent/builder_server.py /opt/auditrail/

# Which orbit/osqueryd to ship. `stable` at build time is pinned into the image: rebuild the
# image to move agents forward.
ARG TUF_SOURCE=https://updates.fleetdm.com
ARG AGENT_CHANNEL=stable
RUN python3 -I /opt/auditrail/tuf_mirror.py fetch --source "${TUF_SOURCE}" \
      --channel "${AGENT_CHANNEL}" --out /opt/auditrail/targets

ENV BUILDER_LISTEN=0.0.0.0:8090 \
    BUILDER_PKI_DIR=/pki \
    BUILDER_GATEWAY_TLS_DIR=/gateway-tls \
    BUILDER_BUILDS_DIR=/builds \
    BUILDER_TUF_DIR=/tuf \
    BUILDER_TARGETS_DIR=/opt/auditrail/targets \
    FLEETCTL_NATIVE_TOOLING=1 \
    USER=builder \
    PYTHONUNBUFFERED=1

VOLUME ["/pki", "/gateway-tls", "/builds", "/tuf"]
EXPOSE 8090
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python3 -I -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=4)"

ENTRYPOINT ["python3", "-I", "/opt/auditrail/builder_server.py"]
