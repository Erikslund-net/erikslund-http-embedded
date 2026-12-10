# erikslund-http

An embedded C++26 HTTP/1.1 and TLS 1.3 server library for the operator surfaces of Erikslund
services -- status page, `/metrics`, health probes -- in ten lines and one CMake target.

It is a **library**, not a daemon. There is no `main()` to deploy, no configuration file it insists
on, and no reverse proxy in the way. A service links `erikslund::http`, hands it a `Router`, and
gets a status page and a Prometheus endpoint on a port of its own.

Linux only, and by design: the reactor is `epoll` plus `eventfd`, the accept model is
`SO_REUSEPORT`, and the Unix-socket listener is `AF_UNIX`. None of the three has a portable
substitute worth the abstraction layer that would hide it.

## Requirements

| Dependency | Supported | Tested in CI |
| --- | --- | --- |
| GCC | 16, for C++26 contracts and reflection | 16.2.0 |
| CMake | 3.31 or later | 4.3.4 and 3.31 |
| Glaze | 9.1.0, fetched when not installed | 9.1.0 |
| OpenSSL (TLS) | 3.5 LTS or later; use the newest release | 4.1.1 and the 3.5 LTS |
| zlib (gzip) | Any; use the newest release | 1.3.1 |

- **OpenSSL older than 3.5 is refused.** `ERIKSLUND_HTTP_TLS=ON` stops the configure; `AUTO`
  builds without TLS and says why in the summary.
- **The toolchain image already has the newest OpenSSL.** `docker/Dockerfile` builds it from source,
  so `scripts/build.sh` and CI test against it.

## License

[MIT](LICENSE). Copyright (c) 2026 Erik Olof Gunnar Andersson.
