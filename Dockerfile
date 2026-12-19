FROM rust:slim-bookworm AS builder
WORKDIR /build

COPY Cargo.toml ./
COPY backend ./backend
COPY assets ./assets
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/signapps-server /usr/local/bin/signapps-server
COPY ipas ./ipas
COPY static ./static

ENV PORT=10000
EXPOSE 10000
CMD ["/usr/local/bin/signapps-server"]
