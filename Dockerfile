# ---- build stage -------------------------------------------------------------
FROM rust:1.89-slim AS builder

# `jsonwebtoken` pulls in `ring`, which needs a C toolchain to build.
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config build-essential \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked -p authgate-node \
 && strip target/release/authgate

# ---- runtime stage -----------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --user-group --system --no-create-home authgate

COPY --from=builder /app/target/release/authgate /usr/local/bin/authgate

USER 10001
EXPOSE 8082

ENV AUTHGATE_HOST=0.0.0.0 \
    AUTHGATE_PORT=8082 \
    AUTHGATE_LOG_JSON=true \
    RUST_LOG=info,authgate=debug

ENTRYPOINT ["authgate"]
CMD ["serve"]
