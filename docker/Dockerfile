# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# One pinned image backs every build and analysis gate.
FROM gcc:16.2.0-trixie@sha256:b69972d6afe6d5f6c7f91ae30027caf8a50549ee25b63031071383d00941bf2f

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        cmake \
        make \
        zlib1g-dev \
        doctest-dev \
        clang-tidy \
        cppcheck \
        pkg-config \
        ca-certificates \
    && apt-get purge -y abigail-tools python3-git \
    && rm -rf /var/lib/apt/lists/*

# Drop the base image's OpenSSL 3.5 headers so only the source build below is visible.
RUN apt-get purge -y libssl-dev

ADD --checksum=sha256:55f8a675397c505f9bee6c160e1c26b0085868f185d04d7a7727531fdbff4bd4 \
    https://codeload.github.com/stephenberry/glaze/tar.gz/refs/tags/v9.1.0 \
    /tmp/glaze.tar.gz
RUN mkdir /tmp/glaze \
    && tar -xzf /tmp/glaze.tar.gz --strip-components=1 -C /tmp/glaze \
    && cp -r /tmp/glaze/include/glaze /usr/local/include/glaze \
    && rm -rf /tmp/glaze /tmp/glaze.tar.gz

# Build the newest OpenSSL release from source; Debian ships only the 3.5 LTS line.
# -fPIC lets a consumer link the static libraries into a PIE executable.
ADD --checksum=sha256:cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 \
    https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz \
    /tmp/openssl.tar.gz
RUN mkdir /tmp/openssl \
    && tar -xzf /tmp/openssl.tar.gz --strip-components=1 -C /tmp/openssl \
    && cd /tmp/openssl \
    && ./Configure --prefix=/usr/local/openssl --libdir=lib \
        --openssldir=/usr/local/openssl/ssl no-docs -fPIC \
    && make -j"$(nproc)" \
    && make install_sw install_ssldirs \
    && echo /usr/local/openssl/lib > /etc/ld.so.conf.d/00-openssl.conf \
    && ldconfig \
    && rm -rf /tmp/openssl /tmp/openssl.tar.gz

# FindOpenSSL looks here first, so the build never mixes in another OpenSSL.
ENV OPENSSL_ROOT_DIR=/usr/local/openssl
ENV PATH=/usr/local/openssl/bin:${PATH}

COPY build-entrypoint.sh /usr/local/bin/build-entrypoint.sh
COPY clang-tidy.sh /usr/local/bin/clang-tidy.sh
COPY cppcheck.sh /usr/local/bin/cppcheck.sh
COPY reflection-build.sh /usr/local/bin/reflection-build.sh
COPY lts-openssl-build.sh /usr/local/bin/lts-openssl-build.sh
RUN chmod +x /usr/local/bin/build-entrypoint.sh /usr/local/bin/clang-tidy.sh \
        /usr/local/bin/cppcheck.sh /usr/local/bin/reflection-build.sh \
        /usr/local/bin/lts-openssl-build.sh

WORKDIR /build
ENTRYPOINT ["/usr/local/bin/build-entrypoint.sh"]
