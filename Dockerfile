# Dockerfile — headless SynthHires Bridge for persistent VMs / containers.
#
# The daemon keeps secrets in the OS keyring (Linux: Secret Service), so a
# bare container WITHOUT dbus cannot persist the device token across
# restarts. Two supported shapes:
#
#   A. Full node (recommended for a persistent VM sidecar):
#        docker run -d --name bridge --restart unless-stopped \
#          -v bridge-data:/data \
#          -v "${XDG_RUNTIME_DIR}/bus:${XDG_RUNTIME_DIR}/bus" \
#          -e DBUS_SESSION_BUS_ADDRESS="unix:path=${XDG_RUNTIME_DIR}/bus" \
#          -e SYNTHHIRES_BACKEND_URL=https://synthhires.com \
#          ghcr.io/planobinario/synth-hires-bridge:edge --headless run
#      then pair once: docker exec bridge synth-hires-bridge pair <backend> <code>
#
#   B. Ephemeral runner: same image, no volumes; pair → run → unpair per job.
#
# Build: docker build -t synth-hires-bridge:edge --build-arg TAG=edge .
# Multi-arch: TARGETARCH (amd64/arm64) maps to the matching edge asset.
ARG TAG=edge
ARG TARGETARCH

FROM ubuntu:24.04 AS fetch
ARG TAG
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
  && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH:-amd64}" in \
      amd64) ASSET=synth-hires-bridge-linux-x64 ;; \
      arm64) ASSET=synth-hires-bridge-linux-arm64 ;; \
      *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    curl -fsSL --retry 3 \
      -o /tmp/synth-hires-bridge \
      "https://github.com/planobinario/synth-hires-bridge/releases/download/${TAG}/${ASSET}" && \
    chmod +x /tmp/synth-hires-bridge

FROM ubuntu:24.04
# UID 1000 is ALREADY TAKEN in the base image: `ubuntu:24.04` ships an
# `ubuntu` user with uid 1000, so `useradd -u 1000` dies with "useradd:
# UID 1000 is not unique" and the whole image fails to build.
#
# The uid only has to be STABLE, not 1000: the daemon's state lives in
# the named volume, and the image creates and chowns that volume itself.
# So the bridge user takes the first free uid, and the volume is chowned
# to it in the same layer.

# The RUNTIME libraries the daemon links against. The binary is a GUI
# program with a headless mode, so it still links GTK, GLib and libxdo
# even when it never opens a window — without them the container dies
# with "error while loading shared libraries: libxdo.so.3" before the
# daemon ever starts. (The CI's build dependencies are a different list:
# those compile the daemon, these run it.)
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates dbus libssl3 \
      libglib2.0-0 libgtk-3-0 libxdo3 \
  && rm -rf /var/lib/apt/lists/* \
  && BRIDGE_UID="$(getent passwd 1000 >/dev/null && echo 1001 || echo 1000)" \
  && useradd -m -u "$BRIDGE_UID" bridge
COPY --from=fetch /tmp/synth-hires-bridge /usr/local/bin/synth-hires-bridge
# HOME=/data: the daemon stores state.json + log under the user config dir,
# so a single volume persists pairing across restarts on any feature set.
# The named volume is initialised as root — chown it so the `bridge` user
# (whatever uid it got above) can actually write state.json.
ENV HOME=/data \
    SYNTHHIRES_BACKEND_URL=https://synthhires.com
VOLUME /data
RUN mkdir -p /data && chown bridge:bridge /data
USER bridge
WORKDIR /data
ENTRYPOINT ["synth-hires-bridge"]
CMD ["doctor"]
