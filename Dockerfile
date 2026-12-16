# PrivABAC reproduction image (Linux amd64/arm64). Build from the repository root:
#   docker build -t privabac-repro .
#   docker run --rm privabac-repro test
FROM node:25.4.0-bookworm-slim AS node

FROM rust:1.97.1-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# Circom 2.2.3 compiles the public ZK-EHR circuit for the matched comparison
RUN cargo install --locked --git https://github.com/iden3/circom.git --tag v2.2.3 circom

WORKDIR /privabac
COPY privabac_poc/pyproject.toml privabac_poc/README.md privabac_poc/
COPY privabac_poc/privabac_poc privabac_poc/privabac_poc
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "./privabac_poc[evaluation]"
ENV PATH=/opt/venv/bin:$PATH \
    CARGO_TARGET_DIR=/opt/target \
    RAYON_NUM_THREADS=10

COPY privabac_poc/snark privabac_poc/snark
RUN cargo build --locked --release --manifest-path privabac_poc/snark/Cargo.toml -p privabac-snark-cli \
    && cargo build --locked --release --manifest-path privabac_poc/snark/Cargo.toml -p privabac-circuits --example benchmark_r1cs

COPY . /privabac
RUN bash benchmark/unpack_matrices.sh
RUN chmod +x container/entrypoint.sh
VOLUME /results
ENTRYPOINT ["/privabac/container/entrypoint.sh"]
CMD ["help"]
