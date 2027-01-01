# Multi-stage WhiteDNS build (Ubuntu 22.04)
# pin @sha256:<digest> via Dependabot/CI for immutable reproducible builds.
FROM ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    libjsoncpp-dev \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

RUN cmake -B build -DCMAKE_BUILD_TYPE=Release -DWHITEDNS_RELEASE=ON \
    && cmake --build build --parallel \
    && strip build/whitedns \
    && cmake --install build --prefix /usr/local

# Minimal non-root runtime image (runtime shared libraries only)
# pin @sha256:<digest> via Dependabot/CI for immutable reproducible builds.
FROM ubuntu:22.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libjsoncpp25 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 whitedns \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin whitedns

COPY --from=builder /usr/local/bin/whitedns /usr/local/bin/whitedns

USER whitedns:whitedns

# WhiteDNS is a one-shot CLI tool (not a long-running daemon); no container health probe applies.
HEALTHCHECK NONE

ENTRYPOINT ["whitedns"]
CMD ["-h"]
