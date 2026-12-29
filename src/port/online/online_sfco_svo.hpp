#pragma once
// Native SVO web server (HTTP/1.0 + RFC 6101 SSL 3.0 RC4-MD5) and custom mission store for
// Syphon Filter: Combat Ops (US NPUG-80114 / 21064, EU NPEG-00004 / 21074).

#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_sfco_missions.hpp"
#include "online_tcp.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace omega::online {

// Minimal RFC 6101 SSL 3.0 server session supporting SSL_RSA_WITH_RC4_128_MD5 (0x0004) and
// SSL_RSA_EXPORT_WITH_RC4_40_MD5 (0x0003) for Sony's rt_ssl 3.02 client.
class SfcoSsl3Session {
public:
    struct Output {
        std::vector<std::uint8_t> to_client;
        std::vector<std::uint8_t> app_plain;
        bool handshake_done = false;
        bool closed = false;
        bool error = false;
        std::string log;
    };

    SfcoSsl3Session(std::vector<std::uint8_t> cert_der, rtcrypto::RsaKey rsa_key);

    Output feed(std::span<const std::uint8_t> wire);
    std::vector<std::uint8_t> send_app_and_close(std::span<const std::uint8_t> plain);
    bool handshake_complete() const { return handshake_done_; }

    // RFC 6101 SSL 3.0 client helpers for synthetic end-to-end verification.
    static std::vector<std::uint8_t> build_test_client_hello(const std::array<std::uint8_t, 32>& client_random,
                                                             std::uint16_t cipher_suite = 0x0004);
    static std::vector<std::uint8_t> build_test_ssl2_client_hello(std::span<const std::uint8_t> challenge,
                                                                  std::uint32_t cipher_spec = 0x000004);

private:
    struct Rc4Stream {
        std::array<std::uint8_t, 256> s{};
        std::uint8_t i = 0;
        std::uint8_t j = 0;
        void init(std::span<const std::uint8_t> key);
        void process(std::span<std::uint8_t> data);
    };

    void emit_server_hello_flight(Output& out);
    bool handle_handshake_message(std::uint8_t msg_type, std::span<const std::uint8_t> body,
                                  std::span<const std::uint8_t> raw_msg, Output& out);
    bool derive_keys(std::span<const std::uint8_t, 48> pre_master);
    rtcrypto::Md5Digest compute_record_mac(const std::array<std::uint8_t, 16>& mac_secret, std::uint64_t seq,
                                           std::uint8_t content_type, std::span<const std::uint8_t> content) const;
    std::array<std::uint8_t, 36> compute_finished(bool from_server) const;
    void append_encrypted_record(std::vector<std::uint8_t>& out, std::uint8_t content_type,
                                 std::span<const std::uint8_t> content);

    std::vector<std::uint8_t> cert_der_;
    rtcrypto::RsaKey rsa_key_{};
    std::vector<std::uint8_t> recv_buf_;
    std::vector<std::uint8_t> hs_buf_;
    std::vector<std::uint8_t> transcript_;
    std::array<std::uint8_t, 32> client_random_{};
    std::array<std::uint8_t, 32> server_random_{};
    std::array<std::uint8_t, 48> master_secret_{};
    std::array<std::uint8_t, 16> client_mac_secret_{};
    std::array<std::uint8_t, 16> server_mac_secret_{};
    std::uint16_t cipher_suite_ = 0;
    Rc4Stream recv_rc4_{};
    Rc4Stream send_rc4_{};
    std::uint64_t recv_seq_ = 0;
    std::uint64_t send_seq_ = 0;
    bool got_client_hello_ = false;
    bool got_client_kex_ = false;
    bool client_cipher_active_ = false;
    bool server_cipher_active_ = false;
    bool handshake_done_ = false;
    bool failed_ = false;
};

struct SfcoHttpRequest {
    std::string method{};
    std::string path{};
    std::string query{};
    std::string cookie{};
    std::vector<std::uint8_t> body{};
    std::string host{};
    std::int32_t svo_title_id = 0;
    std::uint16_t host_port = 0;
};

class SfcoHttpReader {
public:
    static constexpr std::size_t kMaxHeaderBytes = 8192;
    static constexpr std::size_t kMaxBodyBytes = 98304;  // Covers 81,960-byte ENCB custom missions.

    enum class State { Incomplete, Complete, Error };
    State feed(std::span<const std::uint8_t> bytes);
    const SfcoHttpRequest& request() const { return req_; }
    int error_status() const { return error_status_; }

private:
    bool parse_header(std::string_view header_text);

    State state_ = State::Incomplete;
    int error_status_ = 400;
    bool header_parsed_ = false;
    std::size_t content_length_ = 0;
    std::vector<std::uint8_t> buf_;
    SfcoHttpRequest req_;
};

struct SfcoHttpReply {
    int status = 200;
    std::string content_type = "text/xml";
    std::string set_cookie;
    std::vector<std::uint8_t> body;

    std::vector<std::uint8_t> serialize() const;
    static SfcoHttpReply text(int status, std::string content_type, std::string_view body_text,
                              std::string set_cookie = {});
};

class SfcoSvoServer {
public:
    using LogFn = std::function<void(const std::string& line)>;
    using DataGuardFn = std::function<void(const std::function<void()>&)>;

    SfcoSvoServer(std::string public_ip, std::uint32_t bind_ip, std::uint16_t http_port, std::uint16_t https_port,
                  std::optional<rtcrypto::SfcoCertKey> tls_identity, std::filesystem::path missions_file = {},
                  LogFn log = {});

    void attach(OmegaServer* server) { server_ = server; }
    void set_data_guard(DataGuardFn guard) { data_guard_ = std::move(guard); }
    void set_sfdm_http_port(std::uint16_t port) { sfdm_http_port_ = port; }
    void expect_proxy_line(bool on) { expect_proxy_line_ = on; }
    void set_advertised_ports(std::uint16_t http_port, std::uint16_t https_port, std::uint16_t sfdm_port = 0) {
        advertised_http_port_ = http_port;
        advertised_https_port_ = https_port;
        advertised_sfdm_port_ = sfdm_port;
    }
    bool start(std::string* error);
    void poll(int timeout_ms = 0);

    std::uint16_t http_port() const { return http_port_; }
    std::uint16_t sfdm_http_port() const { return sfdm_http_open_ ? sfdm_http_port_ : 0; }
    std::uint16_t https_port() const { return https_open_ ? https_port_ : 0; }
    bool https_enabled() const { return https_open_; }
    bool has_active_connections() const {
        return !http_conns_.empty() || !sfdm_http_conns_.empty() || !https_conns_.empty();
    }

    SfcoHttpReply handle_request(const SfcoHttpRequest& req, std::uint32_t peer_ip, bool over_tls,
                                 std::uint16_t local_port = 0);
    SfcoMissionStore& missions() { return server_ ? server_->sfco_missions() : local_missions_; }
    const SfcoMissionStore& missions() const { return server_ ? server_->sfco_missions_view() : local_missions_; }
    SfcoMissionStore& sfls_missions() { return server_ ? server_->sfls_missions() : local_sfls_missions_; }
    const SfcoMissionStore& sfls_missions() const {
        return server_ ? server_->sfls_missions_view() : local_sfls_missions_;
    }
    SfcoMissionStore& missions_for(std::string_view game_id) {
        return game_id == "sfls" ? sfls_missions() : missions();
    }
    const SfcoMissionStore& missions_for(std::string_view game_id) const {
        return game_id == "sfls" ? sfls_missions() : missions();
    }

private:
    using Clock = std::chrono::steady_clock;
    struct HttpConn {
        std::uint32_t peer_ip = 0;
        SfcoHttpReader reader;
        Clock::time_point started = Clock::now();
    };
    struct HttpsConn {
        std::uint32_t peer_ip = 0;
        SfcoSsl3Session ssl;
        SfcoHttpReader reader;
        Clock::time_point started = Clock::now();
    };

    void log(const std::string& line) const {
        if (log_) log_(line);
    }
    std::string effective_host(const SfcoHttpRequest& req) const;
    std::uint16_t effective_sfdm_port(const SfcoHttpRequest& req, std::uint16_t local_port) const;
    std::uint32_t cookie_account_id(std::string_view cookie_hdr, std::string* game_out = nullptr) const;
    std::string resolve_game_id(const SfcoHttpRequest& req, std::uint32_t peer_ip = 0,
                                std::uint32_t cookie_account = 0, std::string_view explicit_game_id = {},
                                std::string_view cookie_game_id = {}) const;
    std::string build_start_svml(std::string_view host, std::string_view game_id = "sfco") const;
    std::string build_sfdm_start_svml(std::string_view host, std::uint16_t port) const;
    std::string build_sfdm_home_svml(std::string_view host, std::uint16_t port, bool arenas_tab) const;
    std::string build_home_svml(std::string_view host, std::string_view game_id, bool missions_tab) const;
    std::string build_leaderboard_svml(std::string_view host, std::string_view game_id, std::uint16_t port = 0) const;
    std::string build_cells_svml(std::string_view host, std::string_view game_id, std::uint16_t port = 0) const;

    std::string public_ip_;
    std::uint32_t bind_ip_ = 0;
    std::uint16_t http_port_ = 0;
    std::uint16_t sfdm_http_port_ = 0;
    std::uint16_t https_port_ = 0;
    std::uint16_t advertised_http_port_ = 0;
    std::uint16_t advertised_https_port_ = 0;
    std::uint16_t advertised_sfdm_port_ = 0;
    bool expect_proxy_line_ = false;
    bool sfdm_http_open_ = false;
    bool https_open_ = false;
    std::optional<rtcrypto::SfcoCertKey> tls_identity_;
    OmegaServer* server_ = nullptr;
    SfcoMissionStore local_missions_;
    SfcoMissionStore local_sfls_missions_;
    LogFn log_;
    DataGuardFn data_guard_;
    TcpServer http_tcp_;
    TcpServer sfdm_http_tcp_;
    TcpServer https_tcp_;
    TcpServer::Events http_events_;
    TcpServer::Events sfdm_http_events_;
    TcpServer::Events https_events_;
    std::map<std::uint32_t, HttpConn> http_conns_;
    std::map<std::uint32_t, HttpConn> sfdm_http_conns_;
    std::map<std::uint32_t, HttpsConn> https_conns_;
    std::map<std::string, std::uint32_t> web_sessions_;
    std::map<std::string, std::string> web_session_game_;
    Clock::time_point last_mission_flush_ = Clock::now();
};

}  // namespace omega::online
