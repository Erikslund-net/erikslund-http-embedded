#pragma once
// TLS listeners hold to CNSA 2.0, which NSA asks National Security Systems to adopt now: TLS 1.3,
// AES-256, SHA-384 and ML-KEM-1024, still allowing ML-KEM-768 and CNSA 1.0 keys in the transition.
// A client without ML-KEM, such as OpenSSL before 3.5 or Go before 1.24, cannot connect.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/text.hpp"

namespace erikslund::http {

// Only advertise protocols this server can parse.
inline constexpr const char* kDefaultAlpnProtocols = "http/1.1";

// ML-KEM-1024 first. The '/' puts X25519MLKEM768 in a later tuple, so OpenSSL picks it only for a
// client with no ML-KEM-1024, which today means browsers, Go and curl.
inline constexpr const char* kDefaultGroupList = "SecP384r1MLKEM1024:MLKEM1024/X25519MLKEM768";

// The only groups group_list may name, pure or hybrid: ML-KEM-1024, or ML-KEM-768, which falls
// short of CNSA 2.0 and stays for clients without ML-KEM-1024. Never a classical-only group,
// which a quantum computer breaks, and never ML-KEM-512.
// Every entry MUST be a TLS group OpenSSL 3.5 negotiates: with an unknown name behind '?', the
// listener would start and then refuse every handshake. X448MLKEM1024 has no TLS code point.
inline constexpr std::array<std::string_view, 5> kPostQuantumGroups{
    "SecP384r1MLKEM1024", "MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768",
};

// The one TLS 1.3 suite: AES-256 with SHA-384.
inline constexpr const char* kCipherSuites = "TLS_AES_256_GCM_SHA384";

// Handshake signatures the server makes and accepts from clients: ML-DSA-87, or ECDSA and RSA-PSS
// with SHA-384 or stronger.
inline constexpr const char* kSignatureAlgorithms =
    "mldsa87:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:"
    "rsa_pss_rsae_sha512:rsa_pss_pss_sha384:rsa_pss_pss_sha512";

// OpenSSL group-list syntax: ':' and '/' separate entries, '*' asks for a key share, '?' skips a
// name OpenSSL does not know.
inline constexpr std::string_view kGroupListSeparators = ":/";
inline constexpr std::string_view kGroupListPrefixes = "*?";
inline constexpr std::string_view kGroupListSpaces = " \t";

// The first entry of an OpenSSL group list outside kPostQuantumGroups, or nullopt when there is
// none. A list naming no group answers an empty entry, so it is refused as well.
[[nodiscard]] constexpr std::optional<std::string_view> first_group_outside_policy(
    std::string_view group_list) noexcept {
    const auto trimmed = [](std::string_view text) noexcept {
        const size_t first = text.find_first_not_of(kGroupListSpaces);
        if (first == std::string_view::npos)
            return std::string_view{};
        return text.substr(first, text.find_last_not_of(kGroupListSpaces) - first + 1);
    };

    bool names_a_group = false;
    while (true) {
        const size_t separator = group_list.find_first_of(kGroupListSeparators);
        std::string_view name = trimmed(group_list.substr(0, separator));
        const size_t first_letter = name.find_first_not_of(kGroupListPrefixes);
        name = first_letter == std::string_view::npos ? std::string_view{}
                                                      : trimmed(name.substr(first_letter));
        if (!name.empty()) {
            bool allowed = false;
            for (const std::string_view candidate : kPostQuantumGroups)
                allowed = allowed || equals_ignore_case(name, candidate);
            if (!allowed)
                return name;
            names_a_group = true;
        }
        if (separator == std::string_view::npos)
            break;
        group_list.remove_prefix(separator + 1);
    }
    if (!names_a_group)
        return std::string_view{};
    return std::nullopt;
}

static_assert(!first_group_outside_policy(kDefaultGroupList).has_value());
static_assert(first_group_outside_policy("X25519MLKEM768:X25519") == "X25519");

inline constexpr unsigned kDefaultHstsMaxAgeSeconds = 31'536'000;

// Bounds unauthenticated signature verification work during mTLS handshakes.
inline constexpr int kMaxClientCertificateChainDepth = 4;

// TLS 1.3 is the only version CNSA 2.0 allows. Code naming it keeps compiling; code asking for
enum class TlsVersion : uint8_t {
    Tls13,
};

struct TlsOptions {
    // Enabling TLS in a build without OpenSSL makes Server::start() fail.
    bool enabled = false;

    // PEM chain starts with the leaf certificate. Each certificate needs an ML-DSA-87, ECDSA P-384
    // or P-521, or 3072-bit or larger RSA key, signed with SHA-384 or stronger; a self-signed
    // root's own signature is exempt. start() and reload_tls() name the first that falls short.
    std::string certificate_chain_file{};
    std::string private_key_file{};

    // Non-empty PEM values take precedence over files.
    std::string certificate_chain_pem{};
    std::string private_key_pem{};

    TlsVersion minimum_version = TlsVersion::Tls13;

    // Non-empty enables client verification. Each open connection then ends after its current
    // response on a successful reload_tls(), or on client-chain or CRL expiry.
    // Its CAs, and every chain a client presents, meet the same key and signature rules as the
    // server chain: start() refuses a weaker CA, and the handshake refuses a weaker client chain.
    std::string client_ca_file{};

    // Requires client_ca_file and a current CRL for every CA in the chain. A reload ends every
    // open connection, revoked or not, because revocation is checked only at the handshake.
    std::string client_crl_file{};

    // When false, offered certificates are verified but may be absent.
    bool require_client_certificate = false;

    // Comma-separated; only http/1.1 is currently supported.
    std::string alpn_protocols = kDefaultAlpnProtocols;

    // Empty uses kDefaultGroupList. Any other list may name only kPostQuantumGroups, or start()
    // fails; there is no classical fallback.
    std::string group_list{};

    // Client-chain or CRL expiry forces a full handshake, including on renewed tickets.
    // Tickets govern new connections only; client_ca_file bounds the open ones.
    bool session_tickets = true;

    // Advertises early data but never serves 0-RTT. Ignored when client_ca_file is set.
    // Tickets become single-use, so a client sent a HelloRetryRequest, such as one listing
    // ML-KEM-1024 without a key share for it, spends its ticket and gets a full handshake.
    bool early_data = false;

    // Ignored when unsupported.
    bool kernel_tls = true;

    // Adds Strict-Transport-Security to this listener's responses.
    bool strict_transport_security = false;
    unsigned hsts_max_age_seconds = kDefaultHstsMaxAgeSeconds;
};

[[nodiscard]] constexpr bool tls_available() noexcept {
    return kTlsSupported;
}

inline constexpr char kRelativeNameSeparator = ',';
inline constexpr char kRelativeNameValueJoiner = '+';
inline constexpr char kRelativeNameAssignment = '=';

inline constexpr char kRelativeNameEscape = '\\';
inline constexpr size_t kRelativeNameHexDigits = 2;
inline constexpr int kRelativeNameHexRadix = 16;
inline constexpr int kRelativeNameHexLetterOffset = 10;
inline constexpr int kNotARelativeNameHexDigit = -1;

// Matches a complete decoded RFC 2253 attribute, never a substring. Attribute names are
// case-insensitive; values are byte-exact. Malformed identities fail closed.
[[nodiscard]] constexpr bool client_identity_has_attribute(std::string_view identity,
                                                           std::string_view attribute,
                                                           std::string_view value) noexcept {
    const auto hex_digit_value = [](char character) noexcept -> int {
        if (character >= '0' && character <= '9')
            return character - '0';
        if (character >= 'a' && character <= 'f')
            return character - 'a' + kRelativeNameHexLetterOffset;
        if (character >= 'A' && character <= 'F')
            return character - 'A' + kRelativeNameHexLetterOffset;
        return kNotARelativeNameHexDigit;
    };

    size_t index = 0;
    while (index < identity.size()) {
        const size_t type_begin = index;
        while (index < identity.size() && identity[index] != kRelativeNameAssignment &&
               identity[index] != kRelativeNameSeparator &&
               identity[index] != kRelativeNameValueJoiner)
            ++index;
        if (index == identity.size() || identity[index] != kRelativeNameAssignment)
            return false;
        const bool same_type =
            equals_ignore_case(identity.substr(type_begin, index - type_begin), attribute);
        ++index;

        bool same_value = same_type;
        size_t compared = 0;
        while (index < identity.size() && identity[index] != kRelativeNameSeparator &&
               identity[index] != kRelativeNameValueJoiner) {
            char decoded = identity[index];
            ++index;
            if (decoded == kRelativeNameEscape && index < identity.size()) {
                const int high = hex_digit_value(identity[index]);
                const int low = index + 1 < identity.size() ? hex_digit_value(identity[index + 1])
                                                            : kNotARelativeNameHexDigit;
                if (high != kNotARelativeNameHexDigit && low != kNotARelativeNameHexDigit) {
                    decoded = static_cast<char>(high * kRelativeNameHexRadix + low);
                    index += kRelativeNameHexDigits;
                } else {
                    decoded = identity[index];
                    ++index;
                }
            }
            if (!same_value)
                continue;
            if (compared == value.size() || value[compared] != decoded)
                same_value = false;
            else
                ++compared;
        }
        if (same_value && compared == value.size())
            return true;
        if (index < identity.size())
            ++index;
    }
    return false;
}

} // namespace erikslund::http
