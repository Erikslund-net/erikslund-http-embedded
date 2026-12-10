# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# One pinned image backs every build and analysis gate.
# Tools are the newest packaged releases; only OpenSSL is built, as no 4.x package exists.
FROM gcc:16.2.0-trixie@sha256:05005d4d1cb504925eb8241930b9fb8c8ade4b09d031b14943781391d6086cde

ENV DEBIAN_FRONTEND=noninteractive

# LLVM's apt repository has the newest clang-tidy; trixie-backports newer CMake and cppcheck.
# Signing key fingerprint 6084 F3CF 814B 57C1 CF12 EFD5 15CF 4D18 AF4F 7421.
ADD --checksum=sha256:8b2a587ffd672c4687e7581dad4b2f6c1bb2ad6b480cd9771ba2ff48e0b8c75d \
    https://apt.llvm.org/llvm-snapshot.gpg.key \
    /etc/apt/keyrings/apt.llvm.org.asc
RUN chmod 0644 /etc/apt/keyrings/apt.llvm.org.asc \
    && printf '%s\n' \
        'Types: deb' \
        'URIs: https://apt.llvm.org/trixie/' \
        'Suites: llvm-toolchain-trixie-23' \
        'Components: main' \
        'Signed-By: /etc/apt/keyrings/apt.llvm.org.asc' \
        > /etc/apt/sources.list.d/apt.llvm.org.sources \
    && printf '%s\n' \
        'Types: deb' \
        'URIs: http://deb.debian.org/debian' \
        'Suites: trixie-backports' \
        'Components: main' \
        'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/trixie-backports.sources

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        cmake/trixie-backports \
        make \
        zlib1g-dev \
        clang-tidy-23 \
        cppcheck/trixie-backports \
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

# doctest ships as one header; ADD from a URL leaves it mode 0600.
ADD --checksum=sha256:cfd518a3ef90f67e1f3ba514df23fb3627437de1a2feeba78cf5062a40021421 \
    https://raw.githubusercontent.com/doctest/doctest/v2.5.3/doctest/doctest.h \
    /tmp/doctest.h
RUN install -D -m 0644 /tmp/doctest.h /usr/local/include/doctest/doctest.h \
    && rm /tmp/doctest.h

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
COPY floor-cmake-build.sh /usr/local/bin/floor-cmake-build.sh
RUN chmod +x /usr/local/bin/build-entrypoint.sh /usr/local/bin/clang-tidy.sh \
        /usr/local/bin/cppcheck.sh /usr/local/bin/reflection-build.sh \
        /usr/local/bin/lts-openssl-build.sh /usr/local/bin/floor-cmake-build.sh

WORKDIR /build
ENTRYPOINT ["/usr/local/bin/build-entrypoint.sh"]
