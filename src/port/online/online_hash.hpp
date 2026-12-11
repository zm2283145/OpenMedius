#pragma once
// PORT-ONLY (not in the original; checkpoint 132on1, research/ONLINE.md §5.2): the password hashing of omega_server's
// account store. The original Medius servers are gone and their storage was never on the disc, so this is port-made:
// SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104) and PBKDF2-HMAC-SHA-256 (RFC 8018), self-contained so the server builds
// on Windows and Linux without a crypto library. Passwords are stored only as salted PBKDF2 digests, never as text.

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace omega::online {

using Sha256Digest = std::array<std::uint8_t, 32>;

Sha256Digest sha256(std::span<const std::uint8_t> data);
Sha256Digest sha256(std::string_view text);
Sha256Digest hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
std::vector<std::uint8_t> pbkdf2_sha256(std::string_view password, std::span<const std::uint8_t> salt,
                                        std::uint32_t iterations, std::size_t length);

std::string to_hex(std::span<const std::uint8_t> bytes);
// Throws std::runtime_error on an odd length or a non-hex digit.
std::vector<std::uint8_t> from_hex(std::string_view text);

// Constant-time comparison (the result does not depend on where the first difference is).
bool equal_digest(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b);

// n random bytes from std::random_device (salts, session keys).
std::vector<std::uint8_t> random_bytes(std::size_t n);

// RFC 4648 Base32 (uppercase A-Z, 2-7, no '=' padding) and RFC 6238 / 4226 TOTP-SHA1 (6 digits, 30 s step) for
// authenticator apps (Google Authenticator, Microsoft Authenticator, Authy, 1Password).
std::string to_base32(std::span<const std::uint8_t> bytes);
bool from_base32(std::string_view text, std::vector<std::uint8_t>* out);
std::string totp_code_at_step(std::span<const std::uint8_t> secret, std::uint64_t step);
std::string totp_code(std::span<const std::uint8_t> secret, std::uint64_t unix_seconds, std::uint64_t step_seconds = 30);
std::string totp_code(std::string_view base32_secret, std::uint64_t unix_seconds, std::uint64_t step_seconds = 30);
// Verifies a 6-digit code against steps [now/30 - 1, now/30, now/30 + 1], rejecting any step <= last_used_step.
// On success, writes the matched step to *matched_step and returns true.
bool verify_totp(std::string_view base32_secret, std::string_view code, std::uint64_t unix_seconds,
                 std::uint64_t last_used_step, std::uint64_t* matched_step = nullptr);

// Generates an ISO/IEC 18004 QR Code (Version 6-L, 41x41 modules with 4-module quiet zone in a 49x49 viewBox)
// as an SVG <path d="..."> string for scannable otpauth:// authenticator setup (up to 134 bytes).
std::string totp_qr_path(std::string_view text);

}  // namespace omega::online
