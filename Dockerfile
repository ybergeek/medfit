# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
# Build dependencies first so source edits do not rebuild them.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked && rm -rf src target/release/deps/medfit* target/release/medfit*
COPY migrations migrations
COPY templates templates
COPY static static
COPY src src
# Copied files can be older than the placeholder build; force a rebuild.
RUN find src -type f -exec touch {} + && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home medfit
COPY --from=build /src/target/release/medfit /usr/local/bin/medfit
USER 10001
ENV TZ=Europe/Stockholm RUST_LOG=info
ENTRYPOINT ["medfit"]
CMD ["run"]
