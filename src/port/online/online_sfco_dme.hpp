#pragma once
// Native C++ Combat Ops DME 3.2.0 / SCE-RT 3.02 (hello 1.13, level 1) TCP + Aux UDP match relay
// for Syphon Filter: Combat Ops (US 21064, EU 21074).

#include "online_hash.hpp"
#include "online_protocol.hpp"
#include "online_rt.hpp"
#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_tcp.hpp"
#include "sfco/sfco_module.hpp"
#include "sfls/sfls_module.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace omega::online {

class SfcoDmeServer {
public:
    using LogFn = std::function<void(const std::string& line)>;
    using PlayerDisconnectedFn =
        std::function<void(std::uint32_t world_id, const std::string& session_key, bool any_left)>;

    SfcoDmeServer(std::string public_ip, std::uint32_t bind_ip, std::uint16_t tcp_port, std::uint16_t udp_base_port,
                  std::vector<std::shared_ptr<const rtcrypto::RsaKey>> sfco_keys,
                  std::shared_ptr<const rtcrypto::RsaKey> fallback_key = {}, LogFn log = {})
        : public_ip_(std::move(public_ip)),
          bind_ip_(bind_ip),
          udp_bind_ip_(bind_ip),
          tcp_port_(tcp_port),
          udp_base_port_(udp_base_port),
          sfco_keys_(std::move(sfco_keys)),
          fallback_key_(std::move(fallback_key)),
          log_(std::move(log)) {}

    void expect_proxy_line(bool on) { expect_proxy_line_ = on; }
    void set_udp_bind_ip(std::uint32_t ip) { udp_bind_ip_ = ip; }

    bool start(std::string* error) {
        tcp_.expect_proxy_line(expect_proxy_line_);
        if (!tcp_.listen(bind_ip_, tcp_port_, error)) return false;
        tcp_port_ = tcp_.port();
        events_.connected = [this](std::uint32_t conn, std::uint32_t peer_ip) { on_tcp_connect(conn, peer_ip); };
        events_.raw = [this](std::uint32_t conn, std::span<const std::uint8_t> bytes) { on_tcp_raw(conn, bytes); };
        events_.disconnected = [this](std::uint32_t conn) { on_tcp_disconnect(conn); };
        return true;
    }

    std::uint16_t tcp_port() const { return tcp_port_; }
    bool has_active_clients() const { return !clients_.empty(); }
    void set_on_player_disconnected(PlayerDisconnectedFn fn) { on_player_disconnected_ = std::move(fn); }

    void poll(int timeout_ms = 0) {
        tcp_.poll(timeout_ms, events_);
        for (auto& [conn, c] : clients_) {
            (void)conn;
            if (!c.udp || !c.udp->is_open()) continue;
            while (auto dgram = c.udp->receive()) {
                on_udp_datagram(c, dgram->ip, dgram->port, dgram->bytes);
            }
        }
    }

private:
    struct Client {
        std::uint32_t conn = 0;
        std::uint32_t peer_ip = 0;
        std::uint32_t world_id = 0;
        std::int32_t app_id = 0;
        std::uint16_t dme_player_id = 0;
        bool hello = false;
        bool secure = false;
        bool connected = false;
        bool ready = false;
        std::shared_ptr<const rtcrypto::RsaKey> rsa_key;
        rtcrypto::Block client_rsa_pub{};
        rtcrypto::Block rc_key{};
        rtcrypto::Block seeded_rc_key{};
        bool has_seeded_rc_key = false;
        std::size_t skip_tx_bytes = 0;
        std::vector<std::uint8_t> tcp_buf;
        std::unique_ptr<UdpSocket> udp;
        std::uint16_t udp_port = 0;
        std::uint32_t udp_peer_ip = 0;
        std::uint16_t udp_peer_port = 0;
        std::string session_key;
    };

    static constexpr std::uint8_t kRtClientConnectTcp = 0x00;
    static constexpr std::uint8_t kRtClientDisconnect0 = 0x01;
    static constexpr std::uint8_t kRtClientAppBroadcast = 0x02;
    static constexpr std::uint8_t kRtClientAppSingle = 0x03;
    static constexpr std::uint8_t kRtClientAppList = 0x04;
    static constexpr std::uint8_t kRtClientEcho = 0x05;
    static constexpr std::uint8_t kRtServerEcho = 0x06;
    static constexpr std::uint8_t kRtServerConnectAcceptTcp = 0x07;
    static constexpr std::uint8_t kRtServerConnectNotify = 0x08;
    static constexpr std::uint8_t kRtServerDisconnectNotify = 0x09;
    static constexpr std::uint8_t kRtClientDisconnect = 0x0a;
    static constexpr std::uint8_t kRtClientSetRecvFlag = 0x0d;
    static constexpr std::uint8_t kRtClientSetAggTime = 0x0e;
    static constexpr std::uint8_t kRtClientFlushAll = 0x0f;
    static constexpr std::uint8_t kRtClientFlushSingle = 0x10;
    static constexpr std::uint8_t kRtClientCryptKeyPublic = 0x12;
    static constexpr std::uint8_t kRtServerCryptKeyPeer = 0x13;
    static constexpr std::uint8_t kRtClientConnectTcpAuxUdp = 0x15;
    static constexpr std::uint8_t kRtClientConnectAuxUdp = 0x16;
    static constexpr std::uint8_t kRtClientConnectReadyAuxUdp = 0x17;
    static constexpr std::uint8_t kRtServerInfoAuxUdp = 0x18;
    static constexpr std::uint8_t kRtServerConnectAcceptAuxUdp = 0x19;
    static constexpr std::uint8_t kRtServerConnectComplete = 0x1a;
    static constexpr std::uint8_t kRtClientCryptKeyPeer = 0x1b;
    static constexpr std::uint8_t kRtServerEchoQuery = 0x1f;
    static constexpr std::uint8_t kRtClientDisconnectWithReason = 0x20;
    static constexpr std::uint8_t kRtClientConnectReadyTcp = 0x21;
    static constexpr std::uint8_t kRtClientHello = 0x24;
    static constexpr std::uint8_t kRtServerHello = 0x25;
    static constexpr std::uint8_t kRtClientWallclockQuery = 0x2b;
    static constexpr std::uint8_t kRtServerWallclockQueryNotify = 0x2c;
    static constexpr std::uint8_t kRtClientTimebaseQuery = 0x2d;
    static constexpr std::uint8_t kRtServerTimebaseQueryNotify = 0x2e;
    static constexpr std::uint8_t kRtClientAppBroadcastQos = 0x32;
    static constexpr std::uint8_t kRtClientAppSingleQos = 0x33;
    static constexpr std::uint8_t kRtClientAppListQos = 0x34;
    static constexpr std::uint8_t kRtClientMaxMsglen = 0x35;
    static constexpr std::uint8_t kRtServerMaxMsglen = 0x36;
    static constexpr std::uint8_t kRtClientMultiApp = 0x3b;

    void log(const std::string& line) const {
        if (log_) log_(line);
    }

    static std::uint64_t now_ms() {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    static void put_u16_le(std::span<std::uint8_t> b, std::size_t off, std::uint16_t v) {
        b[off] = static_cast<std::uint8_t>(v & 0xff);
        b[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xff);
    }

    static std::uint16_t get_u16_le(std::span<const std::uint8_t> b, std::size_t off) {
        return static_cast<std::uint16_t>(b[off] | (static_cast<std::uint16_t>(b[off + 1]) << 8));
    }

    std::vector<std::uint8_t> seal_rt(const Client& c, std::uint8_t type,
                                      std::span<const std::uint8_t> payload) const {
        if (!c.secure || payload.empty()) return rt_message(type, payload);
        std::vector<std::uint8_t> enc(payload.begin(), payload.end());
        const std::uint32_t h = rtcrypto::rt_hash(enc, rtcrypto::kCtxClientSession);
        rtcrypto::rc_encrypt(c.rc_key, h, enc);
        std::vector<std::uint8_t> out(3 + 4 + enc.size());
        out[0] = static_cast<std::uint8_t>(type | rtmsg::kEncrypted);
        put_u16_le(out, 1, static_cast<std::uint16_t>(enc.size()));
        out[3] = static_cast<std::uint8_t>(h);
        out[4] = static_cast<std::uint8_t>(h >> 8);
        out[5] = static_cast<std::uint8_t>(h >> 16);
        out[6] = static_cast<std::uint8_t>(h >> 24);
        std::copy(enc.begin(), enc.end(), out.begin() + 7);
        return out;
    }

    // In SCE-RT 3.02 (0x52c3f8..0x52c414), encrypted types 0x03 (ClientAppSingle), 0x33 (ClientAppSingleQos), and
    // 0x1B (ClientCryptKeyPeer) keep the 2-byte sender player ID plain immediately after the 4-byte hash and encrypt
    // only the bytes that follow.
    std::vector<std::uint8_t> seal_with_sender_pid(const Client& target, std::uint8_t base_type,
                                                   std::uint16_t sender_pid,
                                                   std::span<const std::uint8_t> body_after_pid) const {
        const std::size_t total_len = 2 + body_after_pid.size();
        if (!target.secure) {
            std::vector<std::uint8_t> body(total_len);
            put_u16_le(body, 0, sender_pid);
            std::copy(body_after_pid.begin(), body_after_pid.end(), body.begin() + 2);
            return rt_message(base_type, body);
        }
        std::vector<std::uint8_t> enc(body_after_pid.begin(), body_after_pid.end());
        const std::uint32_t h = rtcrypto::rt_hash(enc, rtcrypto::kCtxClientSession);
        if (!enc.empty()) rtcrypto::rc_encrypt(target.rc_key, h, enc);
        std::vector<std::uint8_t> out(3 + 4 + total_len);
        out[0] = static_cast<std::uint8_t>(base_type | rtmsg::kEncrypted);
        put_u16_le(out, 1, static_cast<std::uint16_t>(total_len));
        out[3] = static_cast<std::uint8_t>(h);
        out[4] = static_cast<std::uint8_t>(h >> 8);
        out[5] = static_cast<std::uint8_t>(h >> 16);
        out[6] = static_cast<std::uint8_t>(h >> 24);
        put_u16_le(out, 7, sender_pid);
        std::copy(enc.begin(), enc.end(), out.begin() + 9);
        return out;
    }

    std::vector<std::uint8_t> seal_app_single(const Client& target, std::uint16_t sender_pid,
                                              std::span<const std::uint8_t> app_data) const {
        return seal_with_sender_pid(target, kRtClientAppSingle, sender_pid, app_data);
    }

    // SCE-RT 3.02 AppList bitmask header (0x52b2c0..0x52b2fc in LS_PVP.PRX):
    //   b0 & 0x80 == 0 -> [u8 mask_len][mask_bytes...]
    //   b0 & 0x80 != 0 -> [u8 (0x80 | mask_len)][u16 byte_offset][mask_bytes...]
    static std::size_t app_list_header_len(std::span<const std::uint8_t> s) {
        if (s.empty()) return 0;
        const std::uint8_t b0 = s[0];
        const std::size_t need =
            (b0 & 0x80u) != 0 ? (3u + static_cast<std::size_t>(b0 & 0x7fu)) : (1u + static_cast<std::size_t>(b0));
        return need <= s.size() ? need : 0;
    }

    static bool app_list_targets_player(std::span<const std::uint8_t> hdr, std::uint16_t pid) {
        if (hdr.empty()) return false;
        const std::uint8_t b0 = hdr[0];
        std::size_t offset_bytes = 0;
        std::span<const std::uint8_t> mask;
        if ((b0 & 0x80u) != 0) {
            const std::size_t mlen = static_cast<std::size_t>(b0 & 0x7fu);
            if (hdr.size() < 3 + mlen) return false;
            offset_bytes = get_u16_le(hdr, 1);
            mask = hdr.subspan(3, mlen);
        } else {
            const std::size_t mlen = static_cast<std::size_t>(b0);
            if (hdr.size() < 1 + mlen) return false;
            mask = hdr.subspan(1, mlen);
        }
        const std::size_t byte_idx = static_cast<std::size_t>(pid >> 3u);
        if (byte_idx < offset_bytes || (byte_idx - offset_bytes) >= mask.size()) return false;
        return ((mask[byte_idx - offset_bytes] >> (pid & 7u)) & 1u) != 0;
    }

    // Client -> server unencrypted prefix length immediately after u32 rt_hash (0x52b1a8..0x52b31c in LS_PVP.PRX).
    static std::size_t client_plain_prefix_len(std::uint8_t base, std::span<const std::uint8_t> after_hash) {
        switch (base) {
        case kRtClientAppBroadcastQos: return 1;
        case kRtClientAppSingle:
        case kRtClientCryptKeyPeer: return 2;
        case kRtClientAppSingleQos: return 3;
        case kRtClientAppList: return app_list_header_len(after_hash);
        case kRtClientAppListQos:
            if (after_hash.empty()) return 0;
            if (const std::size_t lhdr = app_list_header_len(after_hash.subspan(1)); lhdr != 0) return 1 + lhdr;
            return 0;
        default: return 0;
        }
    }

    void send_tcp_wire(Client& c, std::vector<std::uint8_t> wire) {
        if (c.skip_tx_bytes > 0) {
            if (wire.size() <= c.skip_tx_bytes) {
                c.skip_tx_bytes -= wire.size();
                return;
            }
            wire.erase(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(c.skip_tx_bytes));
            c.skip_tx_bytes = 0;
        }
        tcp_.send(c.conn, std::move(wire));
    }

    void send_tcp_ctrl(Client& c, std::uint8_t type, std::span<const std::uint8_t> payload) {
        send_tcp_wire(c, seal_rt(c, type, payload));
    }

    std::uint16_t world_player_count(std::uint32_t world_id) const {
        std::uint16_t n = 0;
        for (const auto& [id, c] : clients_) {
            (void)id;
            if (c.connected && c.world_id == world_id) ++n;
        }
        return std::max<std::uint16_t>(1, n);
    }

    std::uint16_t allocate_player_id(std::uint32_t world_id) const {
        for (std::uint16_t pid = 0; pid < 16; ++pid) {
            bool used = false;
            for (const auto& [id, c] : clients_) {
                (void)id;
                if (c.connected && c.world_id == world_id && c.dme_player_id == pid) {
                    used = true;
                    break;
                }
            }
            if (!used) return pid;
        }
        return 0;
    }

    bool bind_aux_udp(Client& c) {
        if (udp_base_port_ != 0) {
            for (std::uint16_t offset = 0; offset < 64; ++offset) {
                const auto candidate = static_cast<std::uint16_t>(udp_base_port_ + offset);
                bool in_use = false;
                for (const auto& [id, other] : clients_) {
                    if (id != c.conn && other.udp && other.udp->is_open() && other.udp_port == candidate) {
                        in_use = true;
                        break;
                    }
                }
                if (in_use) continue;
                auto sock = std::make_unique<UdpSocket>();
                std::string err;
                if (sock->open(udp_bind_ip_, candidate, &err)) {
                    c.udp_port = sock->port();
                    c.udp = std::move(sock);
                    return true;
                }
            }
        }
        auto sock = std::make_unique<UdpSocket>();
        std::string err;
        if (sock->open(udp_bind_ip_, 0, &err)) {
            c.udp_port = sock->port();
            c.udp = std::move(sock);
            return true;
        }
        return false;
    }

    void on_tcp_connect(std::uint32_t conn, std::uint32_t peer_ip) {
        Client c;
        c.conn = conn;
        c.peer_ip = peer_ip;
        clients_.emplace(conn, std::move(c));
    }

    void on_tcp_disconnect(std::uint32_t conn) {
        auto it = clients_.find(conn);
        if (it == clients_.end()) return;
        const Client removed = std::move(it->second);
        clients_.erase(it);
        if ((removed.ready || removed.connected) && removed.world_id != 0) {
            // RT 3.02 ServerDisconnectNotify (0x09, 22 bytes: u16 pid, u32 0, char[16] ip).
            std::vector<std::uint8_t> notify(22, 0);
            put_u16_le(notify, 0, removed.dme_player_id);
            put_str(notify, 6, 16, ipv4_text(removed.peer_ip));
            bool any_left = false;
            bool same_session_remaining = false;
            for (auto& [id, other] : clients_) {
                (void)id;
                if ((other.ready || other.connected) && other.world_id == removed.world_id) {
                    any_left = true;
                    if (!removed.session_key.empty() && other.session_key == removed.session_key) {
                        same_session_remaining = true;
                    }
                    if (removed.ready && other.ready) {
                        send_tcp_ctrl(other, kRtServerDisconnectNotify, notify);
                    }
                }
            }
            if (!any_left) world_start_ms_.erase(removed.world_id);
            log("sfco dme: player " + std::to_string(removed.dme_player_id) + " disconnected from world " +
                std::to_string(removed.world_id));
            if (on_player_disconnected_ && !same_session_remaining) {
                on_player_disconnected_(removed.world_id, removed.session_key, any_left);
            }
        }
    }

    bool decrypt_rt(Client& c, std::uint8_t type, std::span<const std::uint8_t> raw,
                    std::vector<std::uint8_t>& plain_out, bool allow_plain = false) {
        if ((type & rtmsg::kEncrypted) == 0 || raw.empty()) {
            const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
            if (c.secure && !allow_plain && (type & rtmsg::kEncrypted) == 0 && !raw.empty() &&
                base != kRtClientDisconnect0 && base != kRtClientDisconnect &&
                base != kRtClientDisconnectWithReason &&
                !(c.ready && (base == kRtClientAppBroadcast || base == kRtClientAppSingle ||
                              base == kRtClientAppList || base == 0x0b || base == kRtClientCryptKeyPeer ||
                              (base >= 0x27 && base <= kRtClientMultiApp))) &&
                !(c.connected && (base == kRtClientEcho || base == kRtServerEchoQuery ||
                                  (base >= kRtClientSetRecvFlag && base <= kRtClientFlushSingle) ||
                                  base == kRtClientWallclockQuery || base == kRtClientTimebaseQuery ||
                                  base == kRtClientMaxMsglen))) {
                return false;
            }
            plain_out.assign(raw.begin(), raw.end());
            return true;
        }
        if (raw.size() < 4) return false;
        const std::uint32_t h = raw[0] | (static_cast<std::uint32_t>(raw[1]) << 8) |
                                (static_cast<std::uint32_t>(raw[2]) << 16) |
                                (static_cast<std::uint32_t>(raw[3]) << 24);
        const std::uint8_t ctx = rtcrypto::hash_context(h);
        if (!rtcrypto::hash_present(h)) {
            plain_out.assign(raw.begin() + 4, raw.end());
            return true;
        }
        if (ctx == rtcrypto::kCtxRsa) {
            if (raw.size() != 4 + rtcrypto::kBlock) return false;
            auto try_key = [&](const std::shared_ptr<const rtcrypto::RsaKey>& key,
                               std::vector<std::uint8_t>& out_buf) -> bool {
                if (!key) return false;
                out_buf.assign(raw.begin() + 4, raw.end());
                rtcrypto::rsa_decrypt(*key, out_buf);
                if (rtcrypto::rt_hash(out_buf, ctx) != h && out_buf.size() == rtcrypto::kBlock) {
                    rtcrypto::Block b;
                    std::copy(out_buf.begin(), out_buf.end(), b.begin());
                    b = rtcrypto::add_mod_2_512(b, key->n);
                    std::copy(b.begin(), b.end(), out_buf.begin());
                }
                return rtcrypto::rt_hash(out_buf, ctx) == h;
            };
            if (c.rsa_key && try_key(c.rsa_key, plain_out)) return true;
            for (const auto& k : sfco_keys_) {
                if (!k || k == c.rsa_key) continue;
                if (try_key(k, plain_out)) {
                    c.rsa_key = k;
                    return true;
                }
            }
            if (fallback_key_ && fallback_key_ != c.rsa_key && try_key(fallback_key_, plain_out)) {
                c.rsa_key = fallback_key_;
                return true;
            }
            return false;
        }
        if ((ctx == rtcrypto::kCtxClientSession || ctx == 2 || ctx == 1) && c.secure) {
            const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
            const std::size_t preferred_skip = client_plain_prefix_len(base, raw.subspan(4));
            const std::array<std::size_t, 5> candidates = {preferred_skip, 0, 1, 2, 3};
            for (std::size_t i = 0; i < candidates.size(); ++i) {
                const std::size_t skip = candidates[i];
                bool seen = false;
                for (std::size_t j = 0; j < i; ++j) {
                    if (candidates[j] == skip) {
                        seen = true;
                        break;
                    }
                }
                if (seen || raw.size() < 4 + skip) continue;
                std::vector<std::uint8_t> candidate(raw.begin() + 4, raw.end());
                std::span<std::uint8_t> sub(candidate.data() + skip, candidate.size() - skip);
                rtcrypto::rc_decrypt(c.rc_key, h, sub);
                if (rtcrypto::rt_hash(sub, ctx) == h) {
                    plain_out = std::move(candidate);
                    return true;
                }
            }
        }
        return false;
    }

    void forward_rsa_peer_key(const Client& sender, std::uint8_t type, std::uint16_t len,
                              std::span<const std::uint8_t> raw, bool via_udp) {
        const std::size_t hdr_skip = ((type & rtmsg::kEncrypted) && len != 0) ? 4u : 0u;
        if (!sender.ready || sender.world_id == 0 || raw.size() < hdr_skip + 2) return;
        const std::uint16_t dst_pid = get_u16_le(raw, hdr_skip);
        std::vector<std::uint8_t> fwd;
        fwd.reserve(3 + raw.size());
        fwd.push_back(type);
        fwd.push_back(static_cast<std::uint8_t>(len & 0xffu));
        fwd.push_back(static_cast<std::uint8_t>((len >> 8) & 0xffu));
        fwd.insert(fwd.end(), raw.begin(), raw.end());
        put_u16_le(fwd, 3 + hdr_skip, sender.dme_player_id);
        for (const auto& [tid, target] : clients_) {
            if (tid != sender.conn && target.connected && target.world_id == sender.world_id &&
                (dst_pid == 0xFFFFu || dst_pid == target.dme_player_id)) {
                if (via_udp && target.udp && target.udp->is_open() && target.udp_peer_port != 0) {
                    target.udp->send_to(target.udp_peer_ip, target.udp_peer_port, fwd);
                } else {
                    tcp_.send(target.conn, fwd);
                }
            }
        }
    }

    void forward_session_peer_key(const Client& sender, std::span<const std::uint8_t> p, bool via_udp) {
        if (!sender.ready || sender.world_id == 0 || p.size() < 2) return;
        const std::uint16_t dst_pid = get_u16_le(p, 0);
        const std::span<const std::uint8_t> key_body = p.subspan(2);
        for (const auto& [tid, target] : clients_) {
            if (tid != sender.conn && target.connected && target.world_id == sender.world_id &&
                (dst_pid == 0xFFFFu || dst_pid == target.dme_player_id)) {
                auto wire = seal_with_sender_pid(target, kRtClientCryptKeyPeer, sender.dme_player_id, key_body);
                if (via_udp && target.udp && target.udp->is_open() && target.udp_peer_port != 0) {
                    target.udp->send_to(target.udp_peer_ip, target.udp_peer_port, wire);
                } else {
                    tcp_.send(target.conn, std::move(wire));
                }
            }
        }
    }

    static bool is_rsa_peer_key_frame(std::uint8_t type, std::uint16_t len, std::span<const std::uint8_t> raw) {
        if ((type & 0x7f) != kRtClientCryptKeyPeer || (type & rtmsg::kEncrypted) == 0 || len == 0 || raw.size() < 6)
            return false;
        const std::uint32_t h = raw[0] | (static_cast<std::uint32_t>(raw[1]) << 8) |
                                (static_cast<std::uint32_t>(raw[2]) << 16) |
                                (static_cast<std::uint32_t>(raw[3]) << 24);
        return rtcrypto::hash_context(h) == rtcrypto::kCtxRsa;
    }

    std::shared_ptr<const rtcrypto::RsaKey> select_hello_key(std::span<const std::uint8_t> cert_bytes) const {
            if (!cert_bytes.empty()) {
                if (const auto mod = rtcrypto::extract_der_rsa512_modulus(cert_bytes)) {
                    for (const auto& k : sfco_keys_) {
                        if (k && k->n == *mod) return k;
                    }
                    if (fallback_key_ && fallback_key_->n == *mod) return fallback_key_;
                }
            }
            if (!sfco_keys_.empty()) return sfco_keys_.front();
            return fallback_key_;
        }

    void on_tcp_raw(std::uint32_t conn, std::span<const std::uint8_t> bytes) {
        auto it = clients_.find(conn);
        if (it == clients_.end()) return;
        Client& c = it->second;
        c.tcp_buf.insert(c.tcp_buf.end(), bytes.begin(), bytes.end());
        if (c.tcp_buf.size() > 0x10003) {
            tcp_.close(conn);
            return;
        }
        if (expect_proxy_line_ && !c.hello && !c.connected && !c.has_seeded_rc_key && !c.tcp_buf.empty() &&
            c.tcp_buf[0] == 'O') {
            const std::string_view sv(reinterpret_cast<const char*>(c.tcp_buf.data()), c.tcp_buf.size());
            static constexpr std::string_view kPrefix = "OMEGA_RC1 ";
            if (sv.size() < kPrefix.size()) {
                if (kPrefix.substr(0, sv.size()) != sv) tcp_.close(conn);
                return;
            }
            if (!sv.starts_with(kPrefix)) {
                tcp_.close(conn);
                return;
            }
            const auto eol = sv.find("\r\n");
            if (eol == std::string_view::npos) {
                if (sv.size() > 200) tcp_.close(conn);
                return;
            }
            const std::string_view rest = sv.substr(kPrefix.size(), eol - kPrefix.size());
            const auto sp = rest.find(' ');
            if (sp == std::string_view::npos || sp != rtcrypto::kBlock * 2) {
                tcp_.close(conn);
                return;
            }
            try {
                const auto raw_rc = from_hex(std::string(rest.substr(0, sp)));
                if (raw_rc.size() != rtcrypto::kBlock) {
                    tcp_.close(conn);
                    return;
                }
                std::copy(raw_rc.begin(), raw_rc.end(), c.seeded_rc_key.begin());
                c.has_seeded_rc_key = true;
                c.skip_tx_bytes = static_cast<std::size_t>(std::stoull(std::string(rest.substr(sp + 1))));
            } catch (const std::exception&) {
                tcp_.close(conn);
                return;
            }
            c.tcp_buf.erase(c.tcp_buf.begin(), c.tcp_buf.begin() + static_cast<std::ptrdiff_t>(eol + 2));
        }
        while (c.tcp_buf.size() >= 3) {
            const std::uint8_t type = c.tcp_buf[0];
            const std::uint16_t len = get_u16_le(c.tcp_buf, 1);
            const std::size_t wire_len = len + (((type & rtmsg::kEncrypted) && len != 0) ? 4u : 0u);
            if (c.tcp_buf.size() < 3 + wire_len) break;
            std::vector<std::uint8_t> raw(c.tcp_buf.begin() + 3,
                                          c.tcp_buf.begin() + static_cast<std::ptrdiff_t>(3 + wire_len));
            c.tcp_buf.erase(c.tcp_buf.begin(), c.tcp_buf.begin() + static_cast<std::ptrdiff_t>(3 + wire_len));
            const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
            if (is_rsa_peer_key_frame(type, len, raw)) {
                forward_rsa_peer_key(c, type, len, raw, false);
                continue;
            }
            std::vector<std::uint8_t> plain;
            if (!decrypt_rt(c, type, raw, plain)) {
                // If an already-ready client sends an app packet encrypted under a peer/game key (ctx 2/4), relay the
                // opaque frame rather than dropping the DME TCP connection.
                if (c.ready && (type & rtmsg::kEncrypted) != 0 && raw.size() >= 4 &&
                    (base == kRtClientAppBroadcast || base == kRtClientAppSingle || base == kRtClientAppList ||
                     base == kRtClientAppBroadcastQos || base == kRtClientAppSingleQos || base == kRtClientAppListQos)) {
                    forward_opaque_encrypted_app(c, base, len, raw, false);
                    continue;
                }
                char diag[160];
                std::snprintf(diag, sizeof diag,
                              "sfco dme: decrypt/frame rejected on conn %u (type=0x%02x base=0x%02x secure=%d "
                              "connected=%d ready=%d len=%zu), closing",
                              c.conn, static_cast<unsigned>(type), static_cast<unsigned>(base),
                              c.secure ? 1 : 0, c.connected ? 1 : 0, c.ready ? 1 : 0, raw.size());
                log(diag);
                tcp_.close(conn);
                return;
            }
            handle_tcp_message(c, type, base, plain);
            if (!clients_.count(conn)) return;
        }
    }

    void handle_tcp_message(Client& c, std::uint8_t wire_type, std::uint8_t base, std::span<const std::uint8_t> p) {
        switch (base) {
        case kRtClientHello: {
            ExtReader hello(p);
            const auto ver_count = hello.u16();
            std::uint16_t negotiated_ver = 0;
            bool has_113 = false, has_211 = false;
            if (ver_count >= 1 && ver_count <= 8) {
                for (unsigned i = 0; i < ver_count && hello.ok(); ++i) {
                    const auto v = hello.u16();
                    if (v == 113) has_113 = true;
                    else if (v == 111 || v == 110 || v == 109) has_211 = true;
                }
            }
            if (has_113) negotiated_ver = 113;
            else if (has_211) negotiated_ver = 111;

            const auto count = hello.u16();
            bool level_one = false;
            std::vector<std::uint8_t> cert_bytes;
            if (negotiated_ver == 111 && count == 1 && hello.ok() && p.size() == 2u + ver_count * 2u + 4u) {
                if (hello.u16() == 0) level_one = true;
            } else if (count >= 1 && count <= 8) {
                for (unsigned i = 0; i < count && hello.ok(); ++i) {
                    if (hello.u16() == 1) level_one = true;
                }
                const auto cert_size = hello.u16();
                if (cert_size <= 4096) {
                    cert_bytes.reserve(cert_size);
                    for (unsigned i = 0; i < cert_size && hello.ok(); ++i) cert_bytes.push_back(hello.u8());
                } else {
                    level_one = false;
                }
                if (negotiated_ver == 113 || !hello.at_end()) {
                    const auto previous = hello.u32();
                    if (previous) {
                        for (int i = 0; i < 16; ++i) hello.u8();
                    }
                }
            }
            auto chosen = select_hello_key(cert_bytes);
            if (wire_type != base || c.hello || c.secure || c.connected || !chosen || negotiated_ver == 0 ||
                !level_one || !hello.ok() || !hello.at_end()) {
                tcp_.close(c.conn);
                return;
            }
            c.hello = true;
            c.rsa_key = std::move(chosen);
            send_tcp_wire(c, rt_message(kRtServerHello, ExtWriter().u16(negotiated_ver).u16(1).bytes()));
            return;
        }
        case kRtClientCryptKeyPublic: {
            if (!c.hello || c.secure || (wire_type & rtmsg::kEncrypted) == 0 || p.size() != rtcrypto::kBlock) {
                tcp_.close(c.conn);
                return;
            }
            std::copy_n(p.begin(), rtcrypto::kBlock, c.client_rsa_pub.begin());
            if ((c.client_rsa_pub[0] & 1) == 0) {
                tcp_.close(c.conn);
                return;
            }
            if (c.has_seeded_rc_key) {
                c.rc_key = c.seeded_rc_key;
            } else {
                const auto rnd = random_bytes(rtcrypto::kBlock);
                std::copy(rnd.begin(), rnd.end(), c.rc_key.begin());
            }
            while (!rtcrypto::less_than(c.rc_key, c.client_rsa_pub)) c.rc_key[rtcrypto::kBlock - 1] >>= 1;
            rtcrypto::Block block = c.rc_key;
            const std::uint32_t h = rtcrypto::rt_hash(block, rtcrypto::kCtxRsa);
            rtcrypto::rsa_encrypt17(c.client_rsa_pub, block);
            std::vector<std::uint8_t> out(3 + 4 + rtcrypto::kBlock);
            out[0] = static_cast<std::uint8_t>(kRtServerCryptKeyPeer | rtmsg::kEncrypted);
            put_u16_le(out, 1, static_cast<std::uint16_t>(rtcrypto::kBlock));
            out[3] = static_cast<std::uint8_t>(h);
            out[4] = static_cast<std::uint8_t>(h >> 8);
            out[5] = static_cast<std::uint8_t>(h >> 16);
            out[6] = static_cast<std::uint8_t>(h >> 24);
            std::copy(block.begin(), block.end(), out.begin() + 7);
            send_tcp_wire(c, std::move(out));
            c.secure = true;
            return;
        }
        case kRtClientConnectTcpAuxUdp:
        case kRtClientConnectTcp: {
            if (!c.hello || c.connected || (c.secure && (wire_type & rtmsg::kEncrypted) == 0) ||
                (!c.secure && (wire_type & rtmsg::kEncrypted) != 0) ||
                (p.size() != 72 && p.size() != 89 && p.size() != 106) || get_i32(p, 4) <= 0) {
                char diag[160];
                std::snprintf(diag, sizeof diag,
                              "sfco dme: invalid connect on conn %u (type=0x%02x secure=%d len=%zu)",
                              c.conn, static_cast<unsigned>(wire_type), c.secure ? 1 : 0, p.size());
                log(diag);
                tcp_.close(c.conn);
                return;
            }
            if (!c.secure && p.size() >= 8 + rtcrypto::kBlock) {
                std::copy_n(p.begin() + 8, rtcrypto::kBlock, c.client_rsa_pub.begin());
            }
            c.world_id = static_cast<std::uint32_t>(get_i32(p, 0));
            if (c.world_id == 0) c.world_id = 1;
            c.app_id = get_i32(p, 4);
            if (p.size() >= 89) c.session_key = get_str(p, 72, 17);
            c.dme_player_id = allocate_player_id(c.world_id);
            c.connected = true;
            if (!world_start_ms_.count(c.world_id)) world_start_ms_[c.world_id] = now_ms();
            if (base == kRtClientConnectTcpAuxUdp && !bind_aux_udp(c)) {
                log("sfco dme: failed to bind Aux UDP socket for world " + std::to_string(c.world_id));
                tcp_.close(c.conn);
                return;
            }
            const std::uint16_t pcount = world_player_count(c.world_id);
            // RT 3.02 ServerConnectAccept (0x07, 24 bytes: u16 pid, u32 0, u16 count, char[16] ip).
            std::vector<std::uint8_t> accept(24, 0);
            put_u16_le(accept, 0, c.dme_player_id);
            put_u16_le(accept, 6, pcount);
            put_str(accept, 8, 16, ipv4_text(c.peer_ip));
            send_tcp_ctrl(c, kRtServerConnectAcceptTcp, accept);

            if (base == kRtClientConnectTcpAuxUdp) {
                // RT 3.02 ServerInfoAuxUdp (0x18, 18 bytes: char[16] ip, u16 port).
                std::vector<std::uint8_t> aux_info(18, 0);
                put_str(aux_info, 0, 16, public_ip_);
                put_u16_le(aux_info, 16, c.udp_port);
                send_tcp_ctrl(c, kRtServerInfoAuxUdp, aux_info);
            }
            log("sfco dme: TCP connect world " + std::to_string(c.world_id) + " player " +
                std::to_string(c.dme_player_id) +
                (c.udp_port ? (" Aux UDP :" + std::to_string(c.udp_port)) : std::string{}));
            return;
        }
        case kRtClientConnectReadyAuxUdp:
        case kRtClientConnectReadyTcp: {
            if (!c.connected) {
                tcp_.close(c.conn);
                return;
            }
            c.ready = true;
            const std::uint16_t pcount = world_player_count(c.world_id);
            std::uint8_t complete[2];
            put_u16_le(complete, 0, pcount);
            send_tcp_ctrl(c, kRtServerConnectComplete, complete);

            // RT 3.02 ServerConnectNotify (0x08, 86 bytes: u16 pid, u32 0, char[16] ip, 64B rsa_pub).
            // Notify already-ready peers about `c`, and notify `c` (now in state 8 after 0x1a) about every
            // already-ready peer so swDME's peer countdown (1080(s1)) reaches 0 and initializes peer slots.
            std::vector<std::uint8_t> notify(86, 0);
            put_u16_le(notify, 0, c.dme_player_id);
            put_str(notify, 6, 16, ipv4_text(c.peer_ip));
            std::copy(c.client_rsa_pub.begin(), c.client_rsa_pub.end(), notify.begin() + 22);
            for (auto& [id, other] : clients_) {
                if (id != c.conn && other.ready && other.world_id == c.world_id) {
                    send_tcp_ctrl(other, kRtServerConnectNotify, notify);
                    std::vector<std::uint8_t> existing_notify(86, 0);
                    put_u16_le(existing_notify, 0, other.dme_player_id);
                    put_str(existing_notify, 6, 16, ipv4_text(other.peer_ip));
                    std::copy(other.client_rsa_pub.begin(), other.client_rsa_pub.end(), existing_notify.begin() + 22);
                    send_tcp_ctrl(c, kRtServerConnectNotify, existing_notify);
                }
            }
            log("sfco dme: player " + std::to_string(c.dme_player_id) + " ready in world " +
                std::to_string(c.world_id) + " (" + std::to_string(pcount) + " player(s))");
            return;
        }
        case kRtClientSetRecvFlag:
        case kRtClientSetAggTime:
        case kRtClientFlushAll:
        case kRtClientFlushSingle:
        case kRtServerEcho:
            return;
        case kRtClientEcho:
            send_tcp_ctrl(c, kRtClientEcho, p);
            return;
        case kRtServerEchoQuery:
            send_tcp_ctrl(c, kRtServerEchoQuery, p);
            return;
        case kRtClientWallclockQuery: {
            const std::uint8_t wall[8] = {};
            send_tcp_ctrl(c, kRtServerWallclockQueryNotify, wall);
            return;
        }
        case kRtClientTimebaseQuery: {
            std::uint8_t reply[8] = {};
            if (p.size() >= 4) std::copy_n(p.begin(), 4, reply);
            const std::uint64_t start = world_start_ms_.count(c.world_id) ? world_start_ms_[c.world_id] : now_ms();
            const auto elapsed = static_cast<std::uint32_t>(now_ms() - start);
            put_i32(reply, 4, static_cast<std::int32_t>(elapsed));
            send_tcp_ctrl(c, kRtServerTimebaseQueryNotify, reply);
            return;
        }
        case kRtClientMaxMsglen: {
            if (p.size() >= 2 && p.size() <= 4) {
                send_tcp_ctrl(c, kRtServerMaxMsglen, p.subspan(0, 2));
            }
            return;
        }
        case kRtClientCryptKeyPeer:
            forward_session_peer_key(c, p, false);
            return;
        case kRtClientAppBroadcast:
        case kRtClientAppBroadcastQos:
        case kRtClientAppSingle:
        case kRtClientAppSingleQos:
        case kRtClientAppList:
        case kRtClientAppListQos:
            forward_app(c, base, p, false);
            return;
        case kRtClientMultiApp: {
            std::size_t sub_off = 0;
            while (sub_off + 3 <= p.size()) {
                const std::uint8_t sub_type = p[sub_off];
                const std::uint16_t sub_len = get_u16_le(p, sub_off + 1);
                const std::size_t sub_wire =
                    sub_len + (((sub_type & rtmsg::kEncrypted) && sub_len != 0) ? 4u : 0u);
                if (sub_off + 3 + sub_wire > p.size() || (sub_type & 0x7f) == kRtClientMultiApp) break;
                const std::span<const std::uint8_t> sub_raw = p.subspan(sub_off + 3, sub_wire);
                sub_off += 3 + sub_wire;
                if (is_rsa_peer_key_frame(sub_type, sub_len, sub_raw)) {
                    forward_rsa_peer_key(c, sub_type, sub_len, sub_raw, false);
                    continue;
                }
                std::vector<std::uint8_t> sub_plain;
                if (decrypt_rt(c, sub_type, sub_raw, sub_plain, true)) {
                    handle_tcp_message(c, sub_type, static_cast<std::uint8_t>(sub_type & 0x7f), sub_plain);
                    if (!clients_.count(c.conn)) return;
                } else if (c.ready && (sub_type & rtmsg::kEncrypted) != 0 && sub_raw.size() >= 4) {
                    const std::uint8_t sub_base = static_cast<std::uint8_t>(sub_type & 0x7f);
                    if (sub_base == kRtClientAppBroadcast || sub_base == kRtClientAppSingle ||
                        sub_base == kRtClientAppList || sub_base == kRtClientAppBroadcastQos ||
                        sub_base == kRtClientAppSingleQos || sub_base == kRtClientAppListQos) {
                        forward_opaque_encrypted_app(c, sub_base, sub_len, sub_raw, false);
                    }
                }
            }
            return;
        }
        case kRtClientDisconnect0:
        case kRtClientDisconnect:
        case kRtClientDisconnectWithReason:
            tcp_.close(c.conn);
            return;
        default:
            return;
        }
    }

    static constexpr std::uint16_t uint16t_helper(std::size_t v) { return static_cast<std::uint16_t>(v); }

    void dispatch_udp_frame(Client& c, std::uint32_t ip, std::uint16_t port, std::uint8_t type, std::uint16_t len,
                            std::span<const std::uint8_t> raw, bool allow_multi) {
        const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
        if (is_rsa_peer_key_frame(type, len, raw)) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            forward_rsa_peer_key(c, type, len, raw, true);
            return;
        }
        std::vector<std::uint8_t> plain;
        if (!decrypt_rt(c, type, raw, plain, true)) {
            if (c.ready && (type & rtmsg::kEncrypted) != 0 && raw.size() >= 4 &&
                (base == kRtClientAppBroadcast || base == kRtClientAppSingle || base == kRtClientAppList ||
                 base == kRtClientAppBroadcastQos || base == kRtClientAppSingleQos || base == kRtClientAppListQos)) {
                c.udp_peer_ip = ip;
                c.udp_peer_port = port;
                forward_opaque_encrypted_app(c, base, len, raw, true);
            }
            return;
        }
        if (base == kRtClientConnectAuxUdp) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            const std::uint16_t pcount = world_player_count(c.world_id);
            // RT 3.02 ServerConnectAcceptAuxUdp (0x19, 26 bytes: u16 pid, u32 0, u16 count, char[16] ip, u16 port).
            std::vector<std::uint8_t> accept(26, 0);
            put_u16_le(accept, 0, c.dme_player_id);
            put_u16_le(accept, 6, pcount);
            put_str(accept, 8, 16, ipv4_text(ip));
            put_u16_le(accept, 24, port);
            c.udp->send_to(ip, port, seal_rt(c, kRtServerConnectAcceptAuxUdp, accept));
            log("sfco dme: Aux UDP connected for world " + std::to_string(c.world_id) + " player " +
                std::to_string(c.dme_player_id) + " from " + ipv4_text(ip) + ":" + std::to_string(port));
        } else if (base == kRtClientEcho || base == kRtServerEchoQuery) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            c.udp->send_to(ip, port, seal_rt(c, base, plain));
        } else if (base == kRtClientCryptKeyPeer) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            forward_session_peer_key(c, plain, true);
        } else if (base == kRtClientAppBroadcast || base == kRtClientAppBroadcastQos ||
                   base == kRtClientAppSingle || base == kRtClientAppSingleQos ||
                   base == kRtClientAppList || base == kRtClientAppListQos) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            forward_app(c, base, plain, true);
        } else if (allow_multi && base == kRtClientMultiApp) {
            c.udp_peer_ip = ip;
            c.udp_peer_port = port;
            std::size_t sub_off = 0;
            while (sub_off + 3 <= plain.size()) {
                const std::uint8_t sub_type = plain[sub_off];
                const std::uint16_t sub_len = get_u16_le(plain, sub_off + 1);
                const std::size_t sub_wire =
                    sub_len + (((sub_type & rtmsg::kEncrypted) && sub_len != 0) ? 4u : 0u);
                if (sub_off + 3 + sub_wire > plain.size() || (sub_type & 0x7f) == kRtClientMultiApp) break;
                const std::span<const std::uint8_t> sub_raw(plain.data() + sub_off + 3, sub_wire);
                sub_off += 3 + sub_wire;
                dispatch_udp_frame(c, ip, port, sub_type, sub_len, sub_raw, false);
            }
        }
    }

    void on_udp_datagram(Client& c, std::uint32_t ip, std::uint16_t port, std::span<const std::uint8_t> bytes) {
        std::size_t off = 0;
        while (off + 3 <= bytes.size()) {
            const std::uint8_t type = bytes[off];
            const std::uint16_t len = get_u16_le(bytes, off + 1);
            const std::size_t wire_len = len + (((type & rtmsg::kEncrypted) && len != 0) ? 4u : 0u);
            if (off + 3 + wire_len > bytes.size()) break;
            std::span<const std::uint8_t> raw = bytes.subspan(off + 3, wire_len);
            off += 3 + wire_len;
            dispatch_udp_frame(c, ip, port, type, len, raw, true);
        }
    }

    void forward_app(const Client& sender, std::uint8_t base, std::span<const std::uint8_t> p, bool via_udp) {
        if (sender.world_id == 0) return;
        const bool is_single = (base == kRtClientAppSingle || base == kRtClientAppSingleQos);
        const bool is_list = (base == kRtClientAppList || base == kRtClientAppListQos);
        std::span<const std::uint8_t> app_data = p;
        std::uint16_t single_target = 0xFFFFu;
        std::span<const std::uint8_t> list_hdr;

        if (base == kRtClientAppBroadcastQos) {
            if (p.size() < 1) return;
            app_data = p.subspan(1);
        } else if (base == kRtClientAppSingle) {
            if (p.size() < 2) return;
            single_target = get_u16_le(p, 0);
            app_data = p.subspan(2);
        } else if (base == kRtClientAppSingleQos) {
            // SCE-RT 3.02 (0x52b520..0x52b5fc & 0x52e410..0x52e4b8): [u8 qos][u16 target_pid][app_data].
            if (p.size() < 3) return;
            single_target = get_u16_le(p, 1);
            app_data = p.subspan(3);
        } else if (base == kRtClientAppList) {
            const std::size_t hlen = app_list_header_len(p);
            if (hlen == 0) return;
            list_hdr = p.subspan(0, hlen);
            app_data = p.subspan(hlen);
        } else if (base == kRtClientAppListQos) {
            if (p.size() < 2) return;
            const std::size_t hlen = app_list_header_len(p.subspan(1));
            if (hlen == 0) return;
            list_hdr = p.subspan(1, hlen);
            app_data = p.subspan(1 + hlen);
        }

        for (const auto& [id, target] : clients_) {
            if (id == sender.conn || !target.connected || target.world_id != sender.world_id) continue;
            if (is_single && single_target != 0xFFFFu && single_target != target.dme_player_id) continue;
            if (is_list && !app_list_targets_player(list_hdr, target.dme_player_id)) continue;
            auto wire = seal_app_single(target, sender.dme_player_id, app_data);
            if (via_udp && target.udp && target.udp->is_open() && target.udp_peer_port != 0) {
                target.udp->send_to(target.udp_peer_ip, target.udp_peer_port, wire);
            } else {
                tcp_.send(target.conn, std::move(wire));
            }
        }
    }

    void forward_opaque_encrypted_app(const Client& sender, std::uint8_t base, std::uint16_t orig_len,
                                      std::span<const std::uint8_t> raw, bool via_udp) {
        if (sender.world_id == 0 || raw.size() < 4) return;
        const bool is_single = (base == kRtClientAppSingle || base == kRtClientAppSingleQos);
        const bool is_list = (base == kRtClientAppList || base == kRtClientAppListQos);
        const std::span<const std::uint8_t> after_hash = raw.subspan(4);
        const std::size_t skip = client_plain_prefix_len(base, after_hash);
        if (after_hash.size() < skip) return;
        std::uint16_t single_target = 0xFFFFu;
        std::span<const std::uint8_t> list_hdr;
        if (base == kRtClientAppSingle && skip >= 2) {
            single_target = get_u16_le(after_hash, 0);
        } else if (base == kRtClientAppSingleQos && skip >= 3) {
            single_target = get_u16_le(after_hash, 1);
        } else if (base == kRtClientAppList && skip != 0) {
            list_hdr = after_hash.subspan(0, skip);
        } else if (base == kRtClientAppListQos && skip >= 2) {
            list_hdr = after_hash.subspan(1, skip - 1);
        }
        const std::span<const std::uint8_t> cipher_app = after_hash.subspan(skip);
        const std::uint16_t out_len = static_cast<std::uint16_t>(2 + cipher_app.size());
        (void)orig_len;
        std::vector<std::uint8_t> wire(3 + 4 + out_len);
        wire[0] = static_cast<std::uint8_t>(kRtClientAppSingle | rtmsg::kEncrypted);
        put_u16_le(wire, 1, out_len);
        std::copy_n(raw.begin(), 4, wire.begin() + 3);
        put_u16_le(wire, 7, sender.dme_player_id);
        std::copy(cipher_app.begin(), cipher_app.end(), wire.begin() + 9);
        for (const auto& [id, target] : clients_) {
            if (id == sender.conn || !target.connected || target.world_id != sender.world_id) continue;
            if (is_single && single_target != 0xFFFFu && single_target != target.dme_player_id) continue;
            if (is_list && !app_list_targets_player(list_hdr, target.dme_player_id)) continue;
            if (via_udp && target.udp && target.udp->is_open() && target.udp_peer_port != 0) {
                target.udp->send_to(target.udp_peer_ip, target.udp_peer_port, wire);
            } else {
                tcp_.send(target.conn, wire);
            }
        }
    }

    std::string public_ip_;
    std::uint32_t bind_ip_ = 0;
    std::uint32_t udp_bind_ip_ = 0;
    std::uint16_t tcp_port_ = 10074;
    std::uint16_t udp_base_port_ = 50100;
    bool expect_proxy_line_ = false;
    std::vector<std::shared_ptr<const rtcrypto::RsaKey>> sfco_keys_;
    std::shared_ptr<const rtcrypto::RsaKey> fallback_key_;
    LogFn log_;
    PlayerDisconnectedFn on_player_disconnected_;
    TcpServer tcp_;
    TcpServer::Events events_;
    std::map<std::uint32_t, Client> clients_;
    std::map<std::uint32_t, std::uint64_t> world_start_ms_;
};

}  // namespace omega::online
