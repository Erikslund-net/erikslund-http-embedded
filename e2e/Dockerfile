# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
ARG TOOLCHAIN_IMAGE=erikslund-http-build

FROM ${TOOLCHAIN_IMAGE} AS builder

COPY . /src

RUN cmake -S /src -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DERIKSLUND_HTTP_BUILD_TESTS=OFF \
        -DERIKSLUND_HTTP_BUILD_EXAMPLES=ON \
        -DERIKSLUND_HTTP_INSTALL=OFF \
        -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
    && cmake --build /build -j"$(nproc)" --target status_server

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Ship the toolchain's OpenSSL: the server links it, and Debian has only the 3.5 line.
COPY --from=builder /usr/local/openssl/lib/libssl.so.4 /usr/local/openssl/lib/libcrypto.so.4 \
    /usr/local/openssl/lib/
COPY --from=builder /usr/local/openssl/lib/ossl-modules/ /usr/local/openssl/lib/ossl-modules/
RUN echo /usr/local/openssl/lib > /etc/ld.so.conf.d/00-openssl.conf && ldconfig

RUN useradd --uid 1000 --user-group --no-create-home --shell /usr/sbin/nologin erikslund \
    && mkdir -p /tls /control \
    && chown 1000:1000 /tls /control

COPY --from=builder /build/examples/status_server /usr/local/bin/status-server

USER 1000:1000
WORKDIR /tmp

EXPOSE 7777 7778

HEALTHCHECK --interval=2s --timeout=2s --start-period=2s --retries=15 \
    CMD ["curl", "--fail", "--silent", "--show-error", "--output", "/dev/null", \
         "http://127.0.0.1:7777/healthz"]

ENTRYPOINT ["/usr/local/bin/status-server"]

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tester

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        openssl \
        jq \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --uid 1000 --user-group --no-create-home --shell /usr/sbin/nologin erikslund \
    && mkdir -p /tls /control \
    && chown 1000:1000 /tls /control

COPY e2e/scripts/generate-test-certificate.sh /usr/local/bin/generate-test-certificate.sh
COPY e2e/scripts/checks.sh /usr/local/bin/e2e-checks.sh
RUN chmod +x /usr/local/bin/generate-test-certificate.sh /usr/local/bin/e2e-checks.sh

USER 1000:1000
WORKDIR /tmp

ENTRYPOINT ["/usr/local/bin/e2e-checks.sh"]
