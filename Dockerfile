FROM mirror.gcr.io/library/rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p remoteassist-signalling

FROM mirror.gcr.io/library/debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 remoteassist \
    && useradd --system --uid 10001 --gid remoteassist --no-create-home remoteassist
COPY --from=builder /src/target/release/remoteassist-signalling /usr/local/bin/remoteassist-signalling
USER 10001:10001
ENV RA_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/remoteassist-signalling"]
