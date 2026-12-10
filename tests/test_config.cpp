
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <ios>
#include <iterator>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>

#include "erikslund/http/config.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/tls.hpp"
#include "internal/buffer.hpp"

namespace erikslund::http {

namespace {

constexpr size_t kBodyAtTheBudgetBoundary = 100'000;

[[nodiscard]] std::string shortest_head_for_body(size_t body_bytes) {
    return std::format("GET / HTTP/1.0\r\nContent-Length:{}\r\n\r\n", body_bytes);
}

[[nodiscard]] std::string rejection_reason(const ServerConfig& config) {
    try {
        static_cast<void>(to_options(config));
    } catch (const ServerError& refusal) {
        return refusal.what();
    }
    return {};
}

class TemporaryDirectory {
public:
    TemporaryDirectory() : path_(unique_path()) {
        std::error_code failure;
        std::filesystem::create_directories(path_, failure);
        REQUIRE_MESSAGE(!failure, "the suite needs a writable temporary directory");
    }

    ~TemporaryDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete("owns a directory on disk");
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete("owns a directory on disk");

    [[nodiscard]] std::filesystem::path write(std::string_view file_name,
                                              std::string_view text) const {
        const std::filesystem::path file = path_ / file_name;
        std::ofstream stream(file, std::ios::binary | std::ios::trunc);
        REQUIRE(stream.good());
        stream.write(text.data(), static_cast<std::streamsize>(text.size()));
        stream.close();
        REQUIRE(std::filesystem::exists(file));
        return file;
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    [[nodiscard]] static std::filesystem::path unique_path() {
        static int sequence = 0;
        ++sequence;
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        return std::filesystem::temp_directory_path() /
               std::format("erikslund-http-config-{}-{}", stamp, sequence);
    }

    std::filesystem::path path_;
};

[[nodiscard]] std::filesystem::path example_config_path() {
    std::vector<std::filesystem::path> candidates;
    candidates.push_back(std::filesystem::path(__FILE__).parent_path().parent_path() / "conf" /
                         "http.example.yml");
#ifdef ERIKSLUND_HTTP_TEST_SOURCE_DIR
    candidates.push_back(std::filesystem::path(ERIKSLUND_HTTP_TEST_SOURCE_DIR) / "conf" /
                         "http.example.yml");
#endif
    candidates.emplace_back("/src/conf/http.example.yml");
    candidates.emplace_back("conf/http.example.yml");
    candidates.emplace_back("../conf/http.example.yml");
    candidates.emplace_back("../../conf/http.example.yml");

    for (const std::filesystem::path& candidate : candidates) {
        std::error_code ignored;
        if (std::filesystem::is_regular_file(candidate, ignored))
            return candidate;
    }
    return {};
}

[[nodiscard]] std::string file_text(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    REQUIRE(stream.good());
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

constexpr std::string_view kExpectedServerHeader = "first";

constexpr std::array kYamlWithContentPastItsDocument{
    std::string_view{"server_header: \"first\"\n---\nallow_cidrs:\n  - 10.0.0.0/8\n"},
    std::string_view{"server_header: \"first\"\n---\n"},
    std::string_view{"server_header: \"first\"\n# between\n--- # second\nallow_cidrs: []\n"},
    std::string_view{"server_header: \"first\"\n...\ngarbage after the marker\n"},
    std::string_view{"server_header: \"first\"\n... garbage on the marker line\n"},
    std::string_view{"server_header: \"first\"\n...\n---\nallow_cidrs:\n  - 10.0.0.0/8\n"},
    std::string_view{"server_header: \"first\"\n...\nallow_cidrs:\n  - 10.0.0.0/8\n"},
    std::string_view{"server_header: \"first\"\n...\n%YAML 1.2\n---\nallow_cidrs: []\n"},
    std::string_view{"server_header: \"first\"\n...\n...\n"},
    std::string_view{"{server_header: \"first\"}\n---\nallow_cidrs: []\n"},
    std::string_view{"{server_header: \"first\"}\n  ...\n"},
    std::string_view{"server_header: \"first\"\n...#not a comment without a space\n"},
    std::string_view{"allow_cidrs:\n    - 10.0.0.0/8\n  - 10.0.0.1/32\nreuse_port: false\n"},
    std::string_view{"server_header: \"first\"\n...\n# c\rallow_cidrs: [10.0.0.0/8]\n"},
    std::string_view{"server_header: \"first\"\r...\r# c\rallow_cidrs: [10.0.0.0/8]\r"},
    std::string_view{"server_header: \"first\"\n... # c\rallow_cidrs: [10.0.0.0/8]\n"},
    std::string_view{"server_header: \"first\"\n...\n# c\r---\rallow_cidrs: []\n"},
};

constexpr std::array kYamlWithAcceptableEndings{
    std::string_view{"server_header: \"first\"\n...\n"},
    std::string_view{"---\nserver_header: \"first\"\n...\n"},
    std::string_view{"server_header: \"first\"\n... # the end\n# a closing comment\n\n"},
    std::string_view{"server_header: \"first\"\n# a closing comment\n\n"},
    std::string_view{"server_header: \"first\"\r\n...\r\n"},
    std::string_view{"server_header: \"first\"\n..."},
    std::string_view{"{server_header: \"first\"}\n...\n"},
    std::string_view{"{server_header: \"first\"}  # inline\n\n"},
    std::string_view{"server_header: \"first\"\r...\r"},
    std::string_view{"server_header: \"first\"\r# a closing comment\r"},
    std::string_view{"server_header: \"first\"\r\n... # the end\r\n# a closing comment\r\n"},
};

constexpr std::array kJsonWithContentPastItsValue{
    std::string_view{"{\"server_header\": \"first\"}\n{\"allow_cidrs\": [\"10.0.0.0/8\"]}\n"},
    std::string_view{"{\"server_header\": \"first\"}{\"allow_cidrs\": []}"},
    std::string_view{"{\"server_header\": \"first\"} trailing garbage\n"},
    std::string_view{"{\"server_header\": \"first\"}]"},
    std::string_view{"{\"server_header\": \"first\"}\n// a comment JSON does not have\n"},
};

constexpr std::array kJsonWithAcceptableEndings{
    std::string_view{"{\"server_header\": \"first\"}"},
    std::string_view{"{\"server_header\": \"first\"}\n"},
    std::string_view{"{\"server_header\": \"first\"}  \r\n\t\n"},
};

constexpr std::array kYamlWithRepeatedKey{
    std::string_view{"allow_cidrs:\n  - 10.0.0.0/8\nallow_cidrs: []\n"},
    std::string_view{"server_header: \"a\"\nserver_header: \"b\"\n"},
    std::string_view{"limits:\n  max_body_bytes: 1\n  max_body_bytes: 2\n"},
    std::string_view{"limits:\n  max_body_bytes: 1\nlimits:\n  max_target_bytes: 2\n"},
    std::string_view{"listeners:\n  - port: 1\n    port: 2\n"},
    std::string_view{"listeners:\n  - tls:\n      enabled: false\n      enabled: true\n"},
    std::string_view{"{allow_cidrs: [\"10.0.0.0/8\"], allow_cidrs: []}\n"},
    std::string_view{"limits: {max_body_bytes: 1, max_body_bytes: 2}\n"},
    std::string_view{"\"allow_cidrs\": [\"10.0.0.0/8\"]\nallow_cidrs: []\n"},
    std::string_view{"'allow_cidrs': [\"10.0.0.0/8\"]\n\"allow_cidrs\": []\n"},
    std::string_view{"\"\\x61llow_cidrs\": [\"10.0.0.0/8\"]\nallow_cidrs: []\n"},
    std::string_view{"server_header: True Blue\nserver_header: ~/x\n"},
    std::string_view{"server_header: -5 degrees\nallow_cidrs: []\nallow_cidrs: []\n"},
    std::string_view{"server_header: ~foo\nlimits:\n  max_body_bytes: 1\n  max_body_bytes: 2\n"},
    std::string_view{"listeners:\n  - tls:\n      private_key_file: ~/a\n"
                     "      private_key_file: -5 degrees\n"},
    std::string_view{"listeners:\n- port: 1\n  port: 2\n"},
    std::string_view{"listeners:\n- port: 1\n- tls:\n    enabled: false\n    enabled: true\n"},
    std::string_view{"listeners: [{port: 1, port: 2}]\n"},
    std::string_view{"limits: !!map\n  max_body_bytes: 1\n  max_body_bytes: 2\n"},
    std::string_view{"limits: &anchored\n  max_body_bytes: 1\n  max_body_bytes: 2\n"},
    std::string_view{"listeners:\n  - tls:\n      private_key_file: a\n"
                     "      certificate_chain_file: -9front\n      private_key_file: b\n"},
    std::string_view{"limits: {\n  # bytes\n  max_body_bytes: 1,\n  max_body_bytes: 2\n}\n"},
    std::string_view{"limits: { # a\n  max_body_bytes: 1, # b\n"
                     "  # c\n  max_body_bytes: 2 # d\n}\n"},
    std::string_view{"limits: &anchored\n  # bytes\n  max_body_bytes: 1\n  max_body_bytes: 2\n"},
    std::string_view{"listeners: [{ # first\n  port: 1,\n  # second\n  port: 2\n}]\n"},
    std::string_view{"listeners: [port: 1, {tls: {enabled: false, enabled: true}}]\n"},
    std::string_view{"? reuse_port\n: false\nreuse_port: true\n"},
};

constexpr std::array kPlainScalarsThatResembleOtherYamlTypes{
    std::string_view{"True Blue"},
    std::string_view{"TRUE story"},
    std::string_view{"false positive"},
    std::string_view{"False alarm"},
    std::string_view{"Null Island"},
    std::string_view{"~~"},
    std::string_view{"~/x"},
    std::string_view{"~foo bar"},
    std::string_view{"-1.2.3"},
    std::string_view{"-.5x"},
    std::string_view{"-5 degrees"},
    std::string_view{"1 2"},
    std::string_view{"1,2"},
    std::string_view{"-9front"},
    std::string_view{"~/tls/fullchain.pem"},
    std::string_view{"~user/tls/fullchain.pem"},
    std::string_view{"-1/key.pem"},
};

constexpr std::array kScalarsYamlForbidsUnquoted{
    std::string_view{"-"},
    std::string_view{"%x"},
};

constexpr std::array kYamlShapesWithoutRepeatedKeys{
    std::string_view{"{server_header: True Blue, reuse_port: false}\n"},
    std::string_view{"listeners:\n- port: 8081\n- port: 8082\n"},
    std::string_view{"listeners:\n- port: 8081\n  tls:\n    enabled: false\n- port: 8082\n"},
    std::string_view{"allow_cidrs:\n- 10.0.0.0/8\n- ::1/128\nreuse_port: false\n"},
    std::string_view{"allow_cidrs: [10.0.0.0/8, ::1/128]\n"},
    std::string_view{"allow_cidrs:\n  # first\n  - 10.0.0.0/8 # lan\n\n  - ::1/128\n"},
    std::string_view{"limits: {max_body_bytes: 5, max_target_bytes: 6}\nreuse_port: false\n"},
    std::string_view{"limits: !!map\n  max_body_bytes: 5\n"},
    std::string_view{"limits: &anchored\n  max_body_bytes: 5\nreuse_port: false\n"},
    std::string_view{"server_header: &named 10.0.0.0/8\nallow_cidrs: [*named]\n"},
    std::string_view{"server_header: !!str 1\n"},
    std::string_view{"server_header: >-\n  folded\n  text\nreuse_port: false\n"},
    std::string_view{"server_header: multi\n  line\nreuse_port: false\n"},
    std::string_view{"listeners:\n  - tls:\n      group_list: MLKEM1024:X25519MLKEM768\n"},
    std::string_view{"reuse_port: yes\nlisten_backlog: 0x80\n"},
    std::string_view{"limits: {\n  # bytes\n  max_body_bytes: 1\n}\n"},
    std::string_view{"limits: { # bytes\n  max_body_bytes: 1\n}\n"},
    std::string_view{"limits: {\n  max_body_bytes: 1 # bytes\n}\n"},
    std::string_view{"limits: {\n  max_body_bytes: 1, # bytes\n  max_target_bytes: 6\n}\n"},
    std::string_view{"limits: {\n  max_body_bytes: 1,\n  # bytes\n  max_target_bytes: 6\n}\n"},
    std::string_view{"limits: {\n  max_body_bytes: 1\n  # bytes\n}\n"},
    std::string_view{"{ # top\n  reuse_port: false\n}\n"},
    std::string_view{"listeners: [{ # first\n  port: 8081\n}]\n"},
    std::string_view{"listeners:\n  - { # first\n      tls: { # nested\n"
                     "        enabled: false\n  } }\n"},
    std::string_view{"limits: &anchored\n  # bytes\n  max_body_bytes: 5\n"},
    std::string_view{"listeners: [port: 8081, bind_address: a]\n"},
    std::string_view{"listeners: [port: 8081, port: 8082, port: 8083]\n"},
};

constexpr size_t kFlowMappingBodyBytes = 5;
constexpr size_t kFlowMappingTargetBytes = 6;

constexpr std::array kYamlFlowMappingTokens{
    std::string_view{"{"},
    std::string_view{"max_body_bytes"},
    std::string_view{":"},
    std::string_view{"5"},
    std::string_view{","},
    std::string_view{"max_target_bytes"},
    std::string_view{":"},
    std::string_view{"6"},
    std::string_view{"}"},
};

constexpr std::array kYamlFlowMappingTokensWithRepeatedKey{
    std::string_view{"{"},
    std::string_view{"max_body_bytes"},
    std::string_view{":"},
    std::string_view{"5"},
    std::string_view{","},
    std::string_view{"max_body_bytes"},
    std::string_view{":"},
    std::string_view{"6"},
    std::string_view{"}"},
};

[[nodiscard]] std::string yaml_limits_with_comment_after_token(
    std::span<const std::string_view> tokens, size_t commented_token) {
    std::string text = "limits:";
    for (size_t index = 0; index < tokens.size(); ++index) {
        text += ' ';
        text += tokens[index];
        if (index == commented_token)
            text += " # note\n ";
    }
    text += '\n';
    return text;
}

constexpr std::array kJsonWithRepeatedKey{
    std::string_view{"{\"allow_cidrs\": [\"10.0.0.0/8\"], \"allow_cidrs\": []}"},
    std::string_view{"{\"limits\": {\"max_body_bytes\": 1, \"max_body_bytes\": 2}}"},
    std::string_view{"{\"listeners\": [{\"port\": 1, \"port\": 2}]}"},
    std::string_view{"{\"listeners\": [{\"tls\": {\"enabled\": false, \"enabled\": true}}]}"},
    std::string_view{"{\"allow_cidrs\": [\"10.0.0.0/8\"], \"\\u0061llow_cidrs\": []}"},
};

void check_tls_options_match(const TlsOptions& left, const TlsOptions& right) {
    CHECK(left.enabled == right.enabled);
    CHECK(left.certificate_chain_file == right.certificate_chain_file);
    CHECK(left.private_key_file == right.private_key_file);
    CHECK(left.certificate_chain_pem == right.certificate_chain_pem);
    CHECK(left.private_key_pem == right.private_key_pem);
    CHECK(left.minimum_version == right.minimum_version);
    CHECK(left.client_ca_file == right.client_ca_file);
    CHECK(left.client_crl_file == right.client_crl_file);
    CHECK(left.require_client_certificate == right.require_client_certificate);
    CHECK(left.alpn_protocols == right.alpn_protocols);
    CHECK(left.group_list == right.group_list);
    CHECK(left.session_tickets == right.session_tickets);
    CHECK(left.early_data == right.early_data);
    CHECK(left.kernel_tls == right.kernel_tls);
    CHECK(left.strict_transport_security == right.strict_transport_security);
    CHECK(left.hsts_max_age_seconds == right.hsts_max_age_seconds);
}

void check_options_match(const ServerOptions& left, const ServerOptions& right) {
    REQUIRE(left.listeners.size() == right.listeners.size());
    for (size_t index = 0; index < left.listeners.size(); ++index) {
        CHECK(left.listeners[index].bind_address == right.listeners[index].bind_address);
        CHECK(left.listeners[index].port == right.listeners[index].port);
        CHECK(left.listeners[index].unix_socket_path == right.listeners[index].unix_socket_path);
        check_tls_options_match(left.listeners[index].tls, right.listeners[index].tls);
    }

    CHECK(left.worker_threads == right.worker_threads);
    CHECK(left.limits.max_request_line_bytes == right.limits.max_request_line_bytes);
    CHECK(left.limits.max_header_block_bytes == right.limits.max_header_block_bytes);
    CHECK(left.limits.max_header_count == right.limits.max_header_count);
    CHECK(left.limits.max_target_bytes == right.limits.max_target_bytes);
    CHECK(left.limits.max_body_bytes == right.limits.max_body_bytes);
    CHECK(left.max_connections == right.max_connections);
    CHECK(left.max_connections_per_source == right.max_connections_per_source);
    CHECK(left.source_ipv4_prefix_bits == right.source_ipv4_prefix_bits);
    CHECK(left.source_ipv6_prefix_bits == right.source_ipv6_prefix_bits);
    CHECK(left.max_buffered_request_bytes == right.max_buffered_request_bytes);
    CHECK(left.max_requests_per_connection == right.max_requests_per_connection);
    CHECK(left.handshake_timeout == right.handshake_timeout);
    CHECK(left.first_byte_timeout == right.first_byte_timeout);
    CHECK(left.header_timeout == right.header_timeout);
    CHECK(left.body_timeout == right.body_timeout);
    CHECK(left.write_timeout == right.write_timeout);
    CHECK(left.keep_alive_idle == right.keep_alive_idle);
    CHECK(left.request_deadline == right.request_deadline);
    CHECK(left.listen_backlog == right.listen_backlog);
    CHECK(left.reuse_port == right.reuse_port);
    CHECK(left.tcp_nodelay == right.tcp_nodelay);
    CHECK(left.warn_on_public_bind == right.warn_on_public_bind);
    CHECK(left.allow_cidrs == right.allow_cidrs);
    CHECK(left.server_header == right.server_header);
}

constexpr std::string_view kEquivalentYaml = R"YAML(listeners:
  - bind_address: "127.0.0.1"
    port: 8080
    unix_socket_path: ""
    tls:
      enabled: false
      certificate_chain_file: ""
      private_key_file: ""
      minimum_version: "1.3"
      client_ca_file: ""
      client_crl_file: "/etc/erikslund/tls/clients.crl"
      require_client_certificate: false
      alpn_protocols: "http/1.1"
      group_list: "X25519MLKEM768"
      session_tickets: false
      early_data: true
      kernel_tls: false
      strict_transport_security: true
worker_threads: 3
limits:
  max_request_line_bytes: 4096
  max_header_block_bytes: 8192
  max_header_count: 32
  max_target_bytes: 1024
  max_body_bytes: 2048
max_connections: 64
max_connections_per_source: 16
max_requests_per_connection: 20
handshake_timeout_ms: 1000
header_timeout_ms: 1500
body_timeout_ms: 2000
write_timeout_ms: 2500
keep_alive_idle_ms: 3000
request_deadline_ms: 3500
listen_backlog: 32
reuse_port: false
tcp_nodelay: false
warn_on_public_bind: false
allow_cidrs:
  - "127.0.0.1/32"
  - "::1/128"
server_header: "erikslund-http-test"
)YAML";

constexpr std::string_view kEquivalentJson = R"JSON({
  "listeners": [
    {
      "bind_address": "127.0.0.1",
      "port": 8080,
      "unix_socket_path": "",
      "tls": {
        "enabled": false,
        "certificate_chain_file": "",
        "private_key_file": "",
        "minimum_version": "1.3",
        "client_ca_file": "",
        "client_crl_file": "/etc/erikslund/tls/clients.crl",
        "require_client_certificate": false,
        "alpn_protocols": "http/1.1",
        "group_list": "X25519MLKEM768",
        "session_tickets": false,
        "early_data": true,
        "kernel_tls": false,
        "strict_transport_security": true
      }
    }
  ],
  "worker_threads": 3,
  "limits": {
    "max_request_line_bytes": 4096,
    "max_header_block_bytes": 8192,
    "max_header_count": 32,
    "max_target_bytes": 1024,
    "max_body_bytes": 2048
  },
  "max_connections": 64,
  "max_connections_per_source": 16,
  "max_requests_per_connection": 20,
  "handshake_timeout_ms": 1000,
  "header_timeout_ms": 1500,
  "body_timeout_ms": 2000,
  "write_timeout_ms": 2500,
  "keep_alive_idle_ms": 3000,
  "request_deadline_ms": 3500,
  "listen_backlog": 32,
  "reuse_port": false,
  "tcp_nodelay": false,
  "warn_on_public_bind": false,
  "allow_cidrs": ["127.0.0.1/32", "::1/128"],
  "server_header": "erikslund-http-test"
})JSON";

} // namespace

TEST_CASE("every config error carries its own explanatory sentence") {
    constexpr std::array<ConfigError, 6> kEveryError{
        ConfigError::NotFound,      ConfigError::Unreadable,    ConfigError::UnknownFormat,
        ConfigError::MalformedYaml, ConfigError::MalformedJson, ConfigError::InvalidValue};

    for (const ConfigError error : kEveryError)
        CHECK_FALSE(config_error_message(error).empty());

    for (size_t left = 0; left < kEveryError.size(); ++left)
        for (size_t right = left + 1; right < kEveryError.size(); ++right)
            CHECK(config_error_message(kEveryError[left]) !=
                  config_error_message(kEveryError[right]));
}

TEST_CASE("a default constructed configuration converts without complaint") {
    CHECK(rejection_reason(ServerConfig{}).empty());

    const ServerOptions options = to_options(ServerConfig{});
    CHECK(options.listeners.empty());
    CHECK(options.server_header == kDefaultServerHeader);
    CHECK(options.limits.max_header_count == kMaxParsedHeaders);
}

TEST_CASE("to_options refuses a unix socket listener that also asks for an ephemeral port") {
    ServerConfig config;
    ListenerConfig listener;
    listener.unix_socket_path = "/run/erikslund/http.sock";
    listener.port = 0;
    config.listeners.push_back(listener);

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("unix_socket_path") != std::string::npos);
    CHECK(reason.find("port") != std::string::npos);
    CHECK_THROWS_AS(static_cast<void>(to_options(config)), ServerError);
}

TEST_CASE("to_options accepts a unix socket listener that leaves the port alone") {
    ServerConfig config;
    ListenerConfig listener;
    listener.unix_socket_path = "/run/erikslund/http.sock";
    config.listeners.push_back(listener);

    CHECK(rejection_reason(config).empty());
}

TEST_CASE("to_options refuses a tls listener with no certificate material") {
    ServerConfig missing_chain;
    ListenerConfig chainless;
    chainless.tls.enabled = true;
    chainless.tls.private_key_file = "/etc/erikslund/tls/privkey.pem";
    missing_chain.listeners.push_back(chainless);

    const std::string chain_reason = rejection_reason(missing_chain);
    REQUIRE_FALSE(chain_reason.empty());
    CHECK(chain_reason.find("certificate_chain_file") != std::string::npos);

    ServerConfig missing_key;
    ListenerConfig keyless;
    keyless.tls.enabled = true;
    keyless.tls.certificate_chain_file = "/etc/erikslund/tls/fullchain.pem";
    missing_key.listeners.push_back(keyless);

    const std::string key_reason = rejection_reason(missing_key);
    REQUIRE_FALSE(key_reason.empty());
    CHECK(key_reason.find("private_key_file") != std::string::npos);

    ServerConfig complete;
    ListenerConfig configured;
    configured.tls.enabled = true;
    configured.tls.certificate_chain_file = "/etc/erikslund/tls/fullchain.pem";
    configured.tls.private_key_file = "/etc/erikslund/tls/privkey.pem";
    complete.listeners.push_back(configured);

    REQUIRE(rejection_reason(complete).empty());
    const ServerOptions options = to_options(complete);
    REQUIRE(options.listeners.size() == 1);
    CHECK(options.listeners[0].tls.certificate_chain_pem.empty());
    CHECK(options.listeners[0].tls.private_key_pem.empty());
}

TEST_CASE("to_options refuses mutual tls without a ca bundle to verify against") {
    ServerConfig config;
    ListenerConfig listener;
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = "/etc/erikslund/tls/fullchain.pem";
    listener.tls.private_key_file = "/etc/erikslund/tls/privkey.pem";
    listener.tls.require_client_certificate = true;
    config.listeners.push_back(listener);

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("client_ca_file") != std::string::npos);
}

TEST_CASE("to_options refuses a client crl file with no ca bundle whose certificates it revokes") {
    ServerConfig config;
    ListenerConfig listener;
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = "/etc/erikslund/tls/fullchain.pem";
    listener.tls.private_key_file = "/etc/erikslund/tls/privkey.pem";
    listener.tls.client_crl_file = "/etc/erikslund/tls/clients.crl";
    config.listeners.push_back(listener);

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("client_crl_file") != std::string::npos);
    CHECK(reason.find("client_ca_file") != std::string::npos);
}

TEST_CASE("to_options refuses a malformed cidr entry and names the entry") {
    ServerConfig config;
    config.allow_cidrs = {"10.0.0.0/8", "10.0.0.0/999", "::1/128"};

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("10.0.0.0/999") != std::string::npos);
    CHECK(reason.find("allow_cidrs") != std::string::npos);
}

TEST_CASE("to_options refuses a cidr entry that is not an address at all") {
    ServerConfig config;
    config.allow_cidrs = {"not-an-address/24"};
    CHECK_FALSE(rejection_reason(config).empty());

    ServerConfig two_slashes;
    two_slashes.allow_cidrs = {"10.0.0.0/8/8"};
    CHECK_FALSE(rejection_reason(two_slashes).empty());
}

TEST_CASE("to_options refuses a mapped cidr rule with a short prefix and suggests a dotted quad") {
    ServerConfig config;
    config.allow_cidrs = {"::ffff:10.0.0.1/32"};

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("::ffff:10.0.0.1/32") != std::string::npos);
    CHECK(reason.find("dotted-quad") != std::string::npos);
}

TEST_CASE("to_options refuses an ipv6 cidr rule whose range admits every ipv4 peer") {
    ServerConfig config;
    config.allow_cidrs = {"::/8"};

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("::/8") != std::string::npos);
    CHECK(reason.find("every IPv4 peer") != std::string::npos);
}

TEST_CASE("to_options refuses a mapped cidr rule at prefix ninety six and suggests a dotted quad") {
    ServerConfig config;
    config.allow_cidrs = {"::ffff:10.0.0.0/96"};

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("::ffff:10.0.0.0/96") != std::string::npos);
    CHECK(reason.find("every IPv4 peer") != std::string::npos);
    CHECK(reason.find("dotted-quad") != std::string::npos);

    ServerConfig whole_block;
    whole_block.allow_cidrs = {"::ffff:0:0/96"};
    CHECK(rejection_reason(whole_block).empty());
}

TEST_CASE("to_options refuses a timeout of zero because there is no disabled sentinel") {
    ServerConfig config;
    config.header_timeout_ms = 0;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("header_timeout_ms") != std::string::npos);
}

TEST_CASE("to_options refuses a per-source connection limit of zero") {
    ServerConfig config;
    config.max_connections_per_source = 0;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("max_connections_per_source") != std::string::npos);
}

TEST_CASE("to_options refuses an IPv4 source prefix outside what an IPv4 address can mean") {
    for (const unsigned prefix_bits : {0U, kMaxSourceIpv4PrefixBits + 1}) {
        ServerConfig config;
        config.source_ipv4_prefix_bits = prefix_bits;
        const std::string reason = rejection_reason(config);
        REQUIRE_FALSE(reason.empty());
        CHECK(reason.find("source_ipv4_prefix_bits") != std::string::npos);
    }
}

TEST_CASE("to_options refuses an IPv6 source prefix outside what an IPv6 address can mean") {
    for (const unsigned prefix_bits : {0U, kMaxSourceIpv6PrefixBits + 1}) {
        ServerConfig config;
        config.source_ipv6_prefix_bits = prefix_bits;
        const std::string reason = rejection_reason(config);
        REQUIRE_FALSE(reason.empty());
        CHECK(reason.find("source_ipv6_prefix_bits") != std::string::npos);
    }
}

TEST_CASE("to_options refuses a buffered byte budget of zero because there is no unlimited sentinel") {
    ServerConfig config;
    config.max_buffered_request_bytes = 0;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("max_buffered_request_bytes") != std::string::npos);
}

TEST_CASE("to_options refuses a body limit that no request could ever be granted the budget for") {
    ServerConfig config;
    config.max_buffered_request_bytes = shortest_head_for_body(kBodyAtTheBudgetBoundary).size() +
                                        kBodyAtTheBudgetBoundary - internal::kInitialBufferBytes;
    config.limits.max_body_bytes = kBodyAtTheBudgetBoundary;
    CHECK_MESSAGE(rejection_reason(config).empty(),
                  "the shortest head announcing this body leaves the budget just enough room");

    config.limits.max_body_bytes = kBodyAtTheBudgetBoundary + 1;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("max_body_bytes") != std::string::npos);
    CHECK(reason.find("max_buffered_request_bytes") != std::string::npos);
}

TEST_CASE("to_options refuses the largest body limit even under the largest budget") {
    ServerConfig config;
    config.max_buffered_request_bytes = std::numeric_limits<size_t>::max();
    config.limits.max_body_bytes = std::numeric_limits<size_t>::max();
    CHECK(rejection_reason(config).find("max_body_bytes") != std::string::npos);
}

TEST_CASE("to_options carries the source grouping and the buffered byte budget across") {
    ServerConfig config;
    config.source_ipv4_prefix_bits = 24;
    config.source_ipv6_prefix_bits = 56;
    config.max_buffered_request_bytes = 1'234'567;

    const ServerOptions options = to_options(config);
    CHECK(options.source_ipv4_prefix_bits == 24);
    CHECK(options.source_ipv6_prefix_bits == 56);
    CHECK(options.max_buffered_request_bytes == 1'234'567);
}

TEST_CASE("the shipped defaults give a silent connection less time than a slow one") {
    const ServerConfig config;
    CHECK(config.first_byte_timeout_ms < config.header_timeout_ms);
    CHECK(kDefaultFirstByteTimeout < kDefaultHeaderTimeout);
    CHECK(config.source_ipv4_prefix_bits == kDefaultSourceIpv4PrefixBits);
    CHECK(config.source_ipv6_prefix_bits == kDefaultSourceIpv6PrefixBits);
    CHECK(config.max_buffered_request_bytes == kDefaultMaxBufferedRequestBytes);
}

TEST_CASE("to_options refuses a header count above the parser's compile-time capacity") {
    ServerConfig config;
    config.limits.max_header_count = kMaxParsedHeaders + 1;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("max_header_count") != std::string::npos);
}

TEST_CASE("to_options refuses a target cap the request line can never reach") {
    ServerConfig config;
    config.limits.max_request_line_bytes = 1'024;
    config.limits.max_target_bytes = 2'048;
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("max_target_bytes") != std::string::npos);
}

TEST_CASE("to_options refuses two listeners that would silently share one endpoint") {
    ServerConfig config;
    ListenerConfig first;
    first.bind_address = "127.0.0.1";
    first.port = 8'080;
    ListenerConfig second = first;
    config.listeners.push_back(first);
    config.listeners.push_back(second);

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("127.0.0.1:8080") != std::string::npos);
}

TEST_CASE("to_options refuses a server header that would split every response") {
    ServerConfig config;
    config.server_header = "erikslund\r\nX-Injected: yes";
    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("server_header") != std::string::npos);
}

TEST_CASE("to_options carries every timeout across as milliseconds") {
    ServerConfig config;
    config.handshake_timeout_ms = 1'100;
    config.first_byte_timeout_ms = 1'050;
    config.header_timeout_ms = 1'200;
    config.body_timeout_ms = 1'300;
    config.write_timeout_ms = 1'400;
    config.keep_alive_idle_ms = 1'500;
    config.request_deadline_ms = 1'600;

    const ServerOptions options = to_options(config);
    CHECK(options.handshake_timeout == std::chrono::milliseconds{1'100});
    CHECK(options.first_byte_timeout == std::chrono::milliseconds{1'050});
    CHECK(options.header_timeout == std::chrono::milliseconds{1'200});
    CHECK(options.body_timeout == std::chrono::milliseconds{1'300});
    CHECK(options.write_timeout == std::chrono::milliseconds{1'400});
    CHECK(options.keep_alive_idle == std::chrono::milliseconds{1'500});
    CHECK(options.request_deadline == std::chrono::milliseconds{1'600});
}

TEST_CASE("to_options maps the minimum version string onto the tls enumerator") {
    ServerConfig thirteen;
    ListenerConfig modern;
    modern.tls.minimum_version = "1.3";
    thirteen.listeners.push_back(modern);
    const ServerOptions modern_options = to_options(thirteen);
    REQUIRE(modern_options.listeners.at(0).tls.minimum_version == TlsVersion::Tls13);

    ServerConfig nonsense;
    ListenerConfig mistyped;
    mistyped.tls.minimum_version = "1.4";
    nonsense.listeners.push_back(mistyped);
    const std::string reason = rejection_reason(nonsense);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("minimum_version") != std::string::npos);
}

TEST_CASE("to_options refuses tls 1.2 as a minimum version and names tls 1.3 as the only one") {
    for (const std::string_view older : {"1.2", "1.1", "1.0"}) {
        CAPTURE(older);
        ServerConfig config;
        ListenerConfig legacy;
        legacy.tls.minimum_version = std::string(older);
        config.listeners.push_back(legacy);

        const std::string reason = rejection_reason(config);
        CHECK_MESSAGE(reason.contains("minimum_version"), reason);
        CHECK_MESSAGE(reason.contains("TLS 1.3"),
                      "an operator who asked for an older floor has to learn the one that exists: ",
                      reason);
    }
}

TEST_CASE("load_config refuses a file that still asks for a tls 1.2 floor") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.write(
        "legacy.yml", "listeners:\n  - tls:\n      minimum_version: \"1.2\"\n"));
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::InvalidValue);
}

TEST_CASE("to_options refuses a group list naming a classical or ml-kem-512 group") {
    constexpr std::array<std::pair<std::string_view, std::string_view>, 10> kRefused{{
        {"X25519", "X25519"},
        {"P-384", "P-384"},
        {"secp521r1", "secp521r1"},
        {"MLKEM512", "MLKEM512"},
        {"X25519MLKEM768:X25519", "X25519"},
        {"SecP384r1MLKEM1024/P-256", "P-256"},
        {"?*x448:MLKEM1024", "x448"},
        {"DEFAULT", "DEFAULT"},
        {"MLKEM1024:-X25519", "-X25519"},
        {"ffdhe3072", "ffdhe3072"},
    }};

    for (const auto& [list, refused_group] : kRefused) {
        CAPTURE(list);
        ServerConfig config;
        ListenerConfig listener;
        listener.tls.group_list = std::string(list);
        config.listeners.push_back(listener);

        const std::string reason = rejection_reason(config);
        CHECK_MESSAGE(reason.contains("group_list"), reason);
        CHECK_MESSAGE(reason.contains(std::format("\"{}\"", refused_group)), reason);
    }
}

// '?' hides a name OpenSSL lacks, so allowing one would start a listener that refuses everyone.
TEST_CASE("to_options refuses x448mlkem1024, which no supported openssl negotiates") {
    constexpr std::array<std::pair<std::string_view, std::string_view>, 3> kRefused{{
        {"X448MLKEM1024", "X448MLKEM1024"},
        {"?X448MLKEM1024", "X448MLKEM1024"},
        {"MLKEM1024:?x448mlkem1024", "x448mlkem1024"},
    }};

    for (const auto& [list, refused_group] : kRefused) {
        CAPTURE(list);
        ServerConfig config;
        ListenerConfig listener;
        listener.tls.group_list = std::string(list);
        config.listeners.push_back(listener);

        const std::string reason = rejection_reason(config);
        CHECK_MESSAGE(reason.contains("group_list"), reason);
        CHECK_MESSAGE(reason.contains(std::format("\"{}\"", refused_group)), reason);
    }
}

TEST_CASE("to_options refuses a group list that names no group at all") {
    for (const std::string_view list : {" ", "::", "*", "?/"}) {
        CAPTURE(list);
        ServerConfig config;
        ListenerConfig listener;
        listener.tls.group_list = std::string(list);
        config.listeners.push_back(listener);

        const std::string reason = rejection_reason(config);
        CHECK_MESSAGE(reason.contains("group_list"), reason);
    }
}

TEST_CASE("to_options accepts a group list naming only ml-kem-768 and ml-kem-1024 groups") {
    for (const std::string_view list : {"SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768",
                                        "SecP384r1MLKEM1024:MLKEM1024/X25519MLKEM768",
                                        "*MLKEM1024", "?MLKEM768:SecP256r1MLKEM768",
                                        "mlkem768", "MLKEM1024 : MLKEM768"}) {
        CAPTURE(list);
        ServerConfig config;
        ListenerConfig listener;
        listener.tls.group_list = std::string(list);
        config.listeners.push_back(listener);

        CHECK(rejection_reason(config).empty());
    }
}

TEST_CASE("to_options refuses an alpn protocol this server cannot speak") {
    ServerConfig config;
    ListenerConfig listener;
    listener.tls.alpn_protocols = "h2,http/1.1";
    config.listeners.push_back(listener);

    const std::string reason = rejection_reason(config);
    REQUIRE_FALSE(reason.empty());
    CHECK(reason.find("h2") != std::string::npos);
}

TEST_CASE("a yaml config and the equivalent json config produce identical server options") {
    const TemporaryDirectory directory;
    const auto yaml_file = directory.write("http.yml", kEquivalentYaml);
    const auto json_file = directory.write("http.json", kEquivalentJson);

    const auto from_yaml = load_config(yaml_file);
    REQUIRE_MESSAGE(from_yaml.has_value(), "the yaml fixture must load");
    const auto from_json = load_config(json_file);
    REQUIRE_MESSAGE(from_json.has_value(), "the json fixture must load");

    check_options_match(to_options(*from_yaml), to_options(*from_json));

    const ServerOptions options = to_options(*from_yaml);
    REQUIRE(options.listeners.size() == 1);
    CHECK(options.listeners[0].bind_address == "127.0.0.1");
    CHECK(options.listeners[0].port == 8'080);
    CHECK(options.listeners[0].tls.minimum_version == TlsVersion::Tls13);
    CHECK(options.listeners[0].tls.group_list == "X25519MLKEM768");
    CHECK(options.listeners[0].tls.client_crl_file == "/etc/erikslund/tls/clients.crl");
    CHECK_FALSE(options.listeners[0].tls.session_tickets);
    CHECK(options.listeners[0].tls.early_data);
    CHECK(options.worker_threads == 3);
    CHECK(options.limits.max_header_count == 32);
    CHECK(options.max_connections == 64);
    CHECK(options.max_connections_per_source == 16);
    CHECK(options.request_deadline == std::chrono::milliseconds{3'500});
    CHECK(options.listen_backlog == 32);
    CHECK_FALSE(options.reuse_port);
    CHECK(options.allow_cidrs == std::vector<std::string>{"127.0.0.1/32", "::1/128"});
    CHECK(options.server_header == "erikslund-http-test");
}

TEST_CASE("a file that is not there is reported as not found") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.path() / "absent.yml");
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::NotFound);
}

TEST_CASE("a directory in place of a file is reported as unreadable rather than not found") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.path());
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::Unreadable);
}

TEST_CASE("the reader is chosen by extension and an unknown one is refused rather than sniffed") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.write("http.conf", kEquivalentYaml));
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::UnknownFormat);

    const auto shouting = load_config(directory.write("http.YAML", kEquivalentYaml));
    CHECK(shouting.has_value());
}

TEST_CASE("a yaml file that is not well-formed is reported as malformed yaml") {
    const TemporaryDirectory directory;
    const auto loaded =
        load_config(directory.write("broken.yml", "server_header: \"unterminated\nport: 1\n"));
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::MalformedYaml);
}

TEST_CASE("a json file that is not well-formed is reported as malformed json") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.write("broken.json", R"({"worker_threads": 2)"));
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::MalformedJson);
}

TEST_CASE("an unknown key is refused rather than silently ignored") {
    const TemporaryDirectory directory;

    const auto yaml = load_config(directory.write("typo.yml", "worker_thread: 2\n"));
    REQUIRE_MESSAGE(!yaml.has_value(), "a misspelled yaml key must not be accepted");
    CHECK(yaml.error() == ConfigError::MalformedYaml);

    const auto json = load_config(directory.write("typo.json", R"({"worker_thread": 2})"));
    REQUIRE_MESSAGE(!json.has_value(), "a misspelled json key must not be accepted");
    CHECK(json.error() == ConfigError::MalformedJson);

    const auto nested = load_config(
        directory.write("nested.yml", "listeners:\n  - bind_addres: \"::1\"\n"));
    CHECK_FALSE(nested.has_value());
}

TEST_CASE("a wrong typed value is refused rather than coerced") {
    const TemporaryDirectory directory;

    const auto yaml = load_config(directory.write("typed.yml", "worker_threads: three\n"));
    REQUIRE_MESSAGE(!yaml.has_value(), "a word where a count belongs must not be read as zero");
    CHECK(yaml.error() == ConfigError::MalformedYaml);

    const auto json = load_config(directory.write("typed.json", R"({"worker_threads": "three"})"));
    REQUIRE(!json.has_value());
    CHECK(json.error() == ConfigError::MalformedJson);

    const auto boolean =
        load_config(directory.write("typed-bool.json", R"({"reuse_port": "yes"})"));
    CHECK_FALSE(boolean.has_value());
}

TEST_CASE("a yaml file with anything past its first document is refused as malformed yaml") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kYamlWithContentPastItsDocument) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("tail.yml", text));
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error() == ConfigError::MalformedYaml);
    }
}

TEST_CASE("a yaml file may end with one document end marker, comments and blank lines") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kYamlWithAcceptableEndings) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("ending.yml", text));
        REQUIRE(loaded.has_value());
        CHECK(loaded->server_header == kExpectedServerHeader);
    }
}

TEST_CASE("a json file with anything past its first value is refused as malformed json") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kJsonWithContentPastItsValue) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("tail.json", text));
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error() == ConfigError::MalformedJson);
    }
}

TEST_CASE("a json file may end with whitespace") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kJsonWithAcceptableEndings) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("ending.json", text));
        REQUIRE(loaded.has_value());
        CHECK(loaded->server_header == kExpectedServerHeader);
    }
}

TEST_CASE("a yaml file repeating a key in one mapping is refused however the key is spelled") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kYamlWithRepeatedKey) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("repeat.yml", text));
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error() == ConfigError::MalformedYaml);
    }
}

TEST_CASE("a json file repeating a key in one object is refused however the key is spelled") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kJsonWithRepeatedKey) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("repeat.json", text));
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error() == ConfigError::MalformedJson);
    }
}

TEST_CASE("the same key in two different mappings is not a repeat") {
    const TemporaryDirectory directory;

    const auto yaml_listeners = load_config(directory.write(
        "listeners.yml", "listeners:\n"
                         "  - port: 8081\n    tls:\n      enabled: false\n"
                         "  - port: 8082\n    tls:\n      enabled: false\n"));
    REQUIRE(yaml_listeners.has_value());
    CHECK(yaml_listeners->listeners.size() == 2);

    const auto json_listeners = load_config(directory.write(
        "listeners.json", R"({"listeners": [{"port": 8081}, {"port": 8082}]})"));
    REQUIRE(json_listeners.has_value());
    CHECK(json_listeners->listeners.size() == 2);

    const auto single_pairs = load_config(
        directory.write("pairs.yml", "listeners: [port: 8081, port: 8082]\n"));
    REQUIRE(single_pairs.has_value());
    REQUIRE(single_pairs->listeners.size() == 2);
    CHECK(single_pairs->listeners[0].port == 8'081);
    CHECK(single_pairs->listeners[1].port == 8'082);
}

TEST_CASE("the check for repeated keys leaves each of these legal yaml shapes alone") {
    const TemporaryDirectory directory;
    for (const std::string_view text : kYamlShapesWithoutRepeatedKeys) {
        CAPTURE(text);
        const auto loaded = load_config(directory.write("shape.yml", text));
        CHECK_MESSAGE(loaded.has_value(), "no key repeats here, so nothing may refuse this file");
    }
}

TEST_CASE("a comment between any two tokens of a yaml flow mapping leaves its settings intact") {
    const TemporaryDirectory directory;
    for (size_t token = 0; token + 1 < kYamlFlowMappingTokens.size(); ++token) {
        const std::string text =
            yaml_limits_with_comment_after_token(kYamlFlowMappingTokens, token);
        CAPTURE(text);
        const auto loaded = load_config(directory.write("flow.yml", text));
        REQUIRE_MESSAGE(loaded.has_value(), "a comment is no reason to refuse a file");
        CHECK(loaded->limits.max_body_bytes == kFlowMappingBodyBytes);
        CHECK(loaded->limits.max_target_bytes == kFlowMappingTargetBytes);
    }
}

TEST_CASE("a yaml flow mapping repeating a key is refused with a comment between any two tokens") {
    const TemporaryDirectory directory;
    for (size_t token = 0; token + 1 < kYamlFlowMappingTokensWithRepeatedKey.size(); ++token) {
        const std::string text =
            yaml_limits_with_comment_after_token(kYamlFlowMappingTokensWithRepeatedKey, token);
        CAPTURE(text);
        const auto loaded = load_config(directory.write("flow.yml", text));
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error() == ConfigError::MalformedYaml);
    }
}

TEST_CASE("a key indented short of its mapping is read at the enclosing level rather than lost") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(
        directory.write("short.yml", "limits:\n  max_body_bytes: 1\n reuse_port: false\n"));
    REQUIRE(loaded.has_value());
    CHECK(loaded->limits.max_body_bytes == 1);
    CHECK_FALSE(loaded->reuse_port);
}

TEST_CASE("text that only looks like a repeated key is not a repeat") {
    const TemporaryDirectory directory;

    const auto commented = load_config(directory.write(
        "commented.yml", "# allow_cidrs:\n#   - 10.0.0.0/8\nallow_cidrs: []\n"));
    REQUIRE(commented.has_value());
    CHECK(commented->allow_cidrs.empty());

    const auto block_scalar = load_config(directory.write(
        "scalar.yml", "listeners:\n"
                      "  - tls:\n"
                      "      certificate_chain_file: |\n"
                      "        enabled: true\n"
                      "        enabled: false\n"));
    REQUIRE(block_scalar.has_value());
    REQUIRE(block_scalar->listeners.size() == 1);
    CHECK(block_scalar->listeners.front().tls.certificate_chain_file.contains("enabled: false"));
}

TEST_CASE("an allow list added above the active key of the example is refused instead of lost") {
    const std::filesystem::path example = example_config_path();
    REQUIRE_FALSE(example.empty());

    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.write(
        "edited.yml", "allow_cidrs:\n  - 10.0.0.0/8\n\n" + file_text(example)));
    REQUIRE_FALSE(loaded.has_value());
    CHECK(loaded.error() == ConfigError::MalformedYaml);
}

TEST_CASE("a value the server cannot honour is reported as an invalid value") {
    const TemporaryDirectory directory;

    const auto zero_timeout =
        load_config(directory.write("timeout.yml", "header_timeout_ms: 0\n"));
    REQUIRE_FALSE(zero_timeout.has_value());
    CHECK(zero_timeout.error() == ConfigError::InvalidValue);

    const auto bad_cidr =
        load_config(directory.write("cidr.yml", "allow_cidrs:\n  - \"10.0.0.0/999\"\n"));
    REQUIRE_FALSE(bad_cidr.has_value());
    CHECK(bad_cidr.error() == ConfigError::InvalidValue);

    const auto unix_with_ephemeral_port = load_config(directory.write(
        "unix.yml", "listeners:\n  - unix_socket_path: \"/run/http.sock\"\n    port: 0\n"));
    REQUIRE_FALSE(unix_with_ephemeral_port.has_value());
    CHECK(unix_with_ephemeral_port.error() == ConfigError::InvalidValue);

    const auto tls_without_certificate = load_config(directory.write(
        "tls.yml", "listeners:\n  - bind_address: \"::\"\n    tls:\n      enabled: true\n"));
    REQUIRE_FALSE(tls_without_certificate.has_value());
    CHECK(tls_without_certificate.error() == ConfigError::InvalidValue);
}

TEST_CASE("an omitted key keeps its default so commenting a line out is always safe") {
    const TemporaryDirectory directory;
    const auto loaded = load_config(directory.write("sparse.yml", "worker_threads: 2\n"));
    REQUIRE(loaded.has_value());

    CHECK(loaded->worker_threads == 2);
    CHECK(loaded->listeners.empty());
    CHECK(loaded->max_connections == kDefaultMaxConnections);
    CHECK(loaded->max_connections_per_source == kDefaultMaxConnectionsPerSource);
    CHECK(loaded->limits.max_header_count == kMaxParsedHeaders);
    CHECK(loaded->server_header == kDefaultServerHeader);
    CHECK(loaded->reuse_port);
}

TEST_CASE("dump_config writes a document the loader reads back unchanged") {
    const TemporaryDirectory directory;
    const auto original = load_config(directory.write("http.yml", kEquivalentYaml));
    REQUIRE(original.has_value());

    const auto as_yaml = dump_config(*original, "yaml");
    REQUIRE(as_yaml.has_value());
    const auto reloaded_yaml = load_config(directory.write("dumped.yml", *as_yaml));
    REQUIRE_MESSAGE(reloaded_yaml.has_value(),
                    "the dump must be loadable by the loader that produced it");
    check_options_match(to_options(*original), to_options(*reloaded_yaml));

    const auto as_json = dump_config(*original, "json");
    REQUIRE(as_json.has_value());
    const auto reloaded_json = load_config(directory.write("dumped.json", *as_json));
    REQUIRE(reloaded_json.has_value());
    check_options_match(to_options(*original), to_options(*reloaded_json));
}

TEST_CASE("dump_config writes json with one indented member per line for a person to read") {
    const auto dumped = dump_config(ServerConfig{}, "json");
    REQUIRE(dumped.has_value());
    CHECK_MESSAGE(dumped->starts_with("{\n"), *dumped);

    const size_t member = dumped->find("\"server_header\": ");
    REQUIRE_MESSAGE(member != std::string::npos, *dumped);
    const size_t line_break = dumped->rfind('\n', member);
    REQUIRE_MESSAGE(line_break != std::string::npos, *dumped);
    const std::string_view indentation =
        std::string_view(*dumped).substr(line_break + 1, member - line_break - 1);
    CHECK_FALSE(indentation.empty());
    CHECK_MESSAGE(indentation.find_first_not_of(' ') == std::string_view::npos, *dumped);
}

TEST_CASE("a plain yaml scalar that only resembles another type loads as the text it spells") {
    const TemporaryDirectory directory;
    for (const std::string_view scalar : kPlainScalarsThatResembleOtherYamlTypes) {
        CAPTURE(scalar);

        const auto top_level = load_config(directory.write(
            "top.yml", std::format("server_header: {}\nreuse_port: false\n", scalar)));
        REQUIRE_MESSAGE(top_level.has_value(), "a legal string value must not be refused");
        CHECK(top_level->server_header == scalar);
        CHECK_FALSE(top_level->reuse_port);

        const auto nested = load_config(directory.write(
            "nested.yml",
            std::format("listeners:\n  - port: 1\n    tls:\n      certificate_chain_file: {}\n",
                        scalar)));
        REQUIRE_MESSAGE(nested.has_value(), "a legal path value must not be refused");
        REQUIRE(nested->listeners.size() == 1);
        CHECK(nested->listeners.front().tls.certificate_chain_file == scalar);
    }
}

TEST_CASE("a scalar yaml forbids unquoted loads as the text it spells whether quoted or not") {
    const TemporaryDirectory directory;
    for (const std::string_view scalar : kScalarsYamlForbidsUnquoted) {
        CAPTURE(scalar);

        const auto bare =
            load_config(directory.write("bare.yml", std::format("server_header: {}\n", scalar)));
        REQUIRE_MESSAGE(bare.has_value(), "the reader takes this, so the check for repeats must");
        CHECK(bare->server_header == scalar);

        const auto quoted = load_config(
            directory.write("quoted.yml", std::format("server_header: \"{}\"\n", scalar)));
        REQUIRE(quoted.has_value());
        CHECK(quoted->server_header == scalar);
    }
}

TEST_CASE("dump_config output holding a scalar that resembles another type loads back") {
    const TemporaryDirectory directory;
    std::vector<std::string_view> scalars(kPlainScalarsThatResembleOtherYamlTypes.begin(),
                                          kPlainScalarsThatResembleOtherYamlTypes.end());
    scalars.insert(scalars.end(), kScalarsYamlForbidsUnquoted.begin(),
                   kScalarsYamlForbidsUnquoted.end());

    for (const std::string_view scalar : scalars) {
        CAPTURE(scalar);

        ServerConfig original;
        original.server_header = scalar;
        ListenerConfig listener;
        listener.tls.certificate_chain_file = scalar;
        original.listeners.push_back(listener);

        const auto dumped = dump_config(original, "yaml");
        REQUIRE(dumped.has_value());
        const auto reloaded = load_config(directory.write("dumped.yml", *dumped));
        REQUIRE_MESSAGE(reloaded.has_value(),
                        "the dump must be loadable by the loader that produced it");
        CHECK(reloaded->server_header == scalar);
        REQUIRE(reloaded->listeners.size() == 1);
        CHECK(reloaded->listeners.front().tls.certificate_chain_file == scalar);
    }
}

TEST_CASE("dump_config prints a configuration the loader would refuse") {
    ServerConfig unservable;
    unservable.header_timeout_ms = 0;
    const auto dumped = dump_config(unservable, "yaml");
    REQUIRE(dumped.has_value());
    CHECK(dumped->find("header_timeout_ms") != std::string::npos);
}

TEST_CASE("the committed example configuration parses") {
    const std::filesystem::path example = example_config_path();
    REQUIRE_MESSAGE(!example.empty(), "conf/http.example.yml was not found from any known root");

    const auto loaded = load_config(example);
    REQUIRE_MESSAGE(loaded.has_value(), "the committed example configuration must load");
    CHECK(rejection_reason(*loaded).empty());
}

TEST_CASE("the committed example configuration states the library defaults") {
    const std::filesystem::path example = example_config_path();
    REQUIRE_FALSE(example.empty());
    const auto loaded = load_config(example);
    REQUIRE(loaded.has_value());

    const ServerConfig defaults;
    const ListenerConfig default_listener;

    REQUIRE_MESSAGE(loaded->listeners.size() == 1,
                    "the example spells out exactly the one listener an absent list implies");
    CHECK(loaded->listeners[0].bind_address == default_listener.bind_address);
    CHECK(loaded->listeners[0].port == default_listener.port);
    CHECK(loaded->listeners[0].unix_socket_path == default_listener.unix_socket_path);
    CHECK(loaded->listeners[0].tls.enabled == default_listener.tls.enabled);
    CHECK(loaded->listeners[0].tls.certificate_chain_file ==
          default_listener.tls.certificate_chain_file);
    CHECK(loaded->listeners[0].tls.private_key_file == default_listener.tls.private_key_file);
    CHECK(loaded->listeners[0].tls.minimum_version == default_listener.tls.minimum_version);
    CHECK(loaded->listeners[0].tls.client_ca_file == default_listener.tls.client_ca_file);
    CHECK(loaded->listeners[0].tls.client_crl_file == default_listener.tls.client_crl_file);
    CHECK(loaded->listeners[0].tls.require_client_certificate ==
          default_listener.tls.require_client_certificate);
    CHECK(loaded->listeners[0].tls.alpn_protocols == default_listener.tls.alpn_protocols);
    CHECK(loaded->listeners[0].tls.group_list == default_listener.tls.group_list);
    CHECK(loaded->listeners[0].tls.session_tickets == default_listener.tls.session_tickets);
    CHECK(loaded->listeners[0].tls.early_data == default_listener.tls.early_data);
    CHECK(loaded->listeners[0].tls.kernel_tls == default_listener.tls.kernel_tls);
    CHECK(loaded->listeners[0].tls.strict_transport_security ==
          default_listener.tls.strict_transport_security);

    CHECK(loaded->worker_threads == defaults.worker_threads);
    CHECK(loaded->limits.max_request_line_bytes == defaults.limits.max_request_line_bytes);
    CHECK(loaded->limits.max_header_block_bytes == defaults.limits.max_header_block_bytes);
    CHECK(loaded->limits.max_header_count == defaults.limits.max_header_count);
    CHECK(loaded->limits.max_target_bytes == defaults.limits.max_target_bytes);
    CHECK(loaded->limits.max_body_bytes == defaults.limits.max_body_bytes);
    CHECK(loaded->max_connections == defaults.max_connections);
    CHECK(loaded->max_connections_per_source == defaults.max_connections_per_source);
    CHECK(loaded->source_ipv4_prefix_bits == defaults.source_ipv4_prefix_bits);
    CHECK(loaded->source_ipv6_prefix_bits == defaults.source_ipv6_prefix_bits);
    CHECK(loaded->max_buffered_request_bytes == defaults.max_buffered_request_bytes);
    CHECK(loaded->max_requests_per_connection == defaults.max_requests_per_connection);
    CHECK(loaded->handshake_timeout_ms == defaults.handshake_timeout_ms);
    CHECK(loaded->first_byte_timeout_ms == defaults.first_byte_timeout_ms);
    CHECK(loaded->header_timeout_ms == defaults.header_timeout_ms);
    CHECK(loaded->body_timeout_ms == defaults.body_timeout_ms);
    CHECK(loaded->write_timeout_ms == defaults.write_timeout_ms);
    CHECK(loaded->keep_alive_idle_ms == defaults.keep_alive_idle_ms);
    CHECK(loaded->request_deadline_ms == defaults.request_deadline_ms);
    CHECK(loaded->listen_backlog == defaults.listen_backlog);
    CHECK(loaded->reuse_port == defaults.reuse_port);
    CHECK(loaded->tcp_nodelay == defaults.tcp_nodelay);
    CHECK(loaded->warn_on_public_bind == defaults.warn_on_public_bind);
    CHECK(loaded->allow_cidrs == defaults.allow_cidrs);
    CHECK(loaded->server_header == defaults.server_header);
}

} // namespace erikslund::http
