#pragma once
// Native C++ UYA DME (Distributed Memory Engine) TCP + Aux UDP relay server for Ratchet & Clank: Up Your Arsenal
// (NTSC-U/C 10684, PAL 10683). Implements the Medius 1.50 / SCE-RT 1.08 ClientServerTCPAuxUDP protocol natively
// inside omega_server without requiring an external Horizon container.

#include "online_hash.hpp"
#include "online_protocol.hpp"
#include "online_rt.hpp"
#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_tcp.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace omega::online {

class UyaDmeServer {
public:
    using LogFn = std::function<void(const std::string& line)>;

    UyaDmeServer(std::string public_ip, std::uint32_t bind_ip, std::uint16_t tcp_port, std::uint16_t udp_base_port,
                 std::shared_ptr<const rtcrypto::RsaKey> server_key, LogFn log = {})
        : public_ip_(std::move(public_ip)), bind_ip_(bind_ip), udp_bind_ip_(bind_ip), tcp_port_(tcp_port),
          udp_base_port_(udp_base_port), server_key_(std::move(server_key)), log_(std::move(log)) {}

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

    void poll(int timeout_ms = 0) {
        tcp_.poll(timeout_ms, events_);
        for (auto& [conn, c] : clients_) {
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
        std::uint16_t world_id = 0;
        std::int32_t app_id = 0;
        std::uint16_t dme_player_id = 0;
        bool secure = false;
        bool connected = false;
        bool ready = false;
        rtcrypto::Block rc_key{};
        std::vector<std::uint8_t> tcp_buf;
        std::unique_ptr<UdpSocket> udp;
        std::uint16_t udp_port = 0;
        std::uint32_t udp_peer_ip = 0;
        std::uint16_t udp_peer_port = 0;
        std::string session_key;
    };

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
    static constexpr std::uint8_t kRtClientCryptKeyPublic = 0x12;
    static constexpr std::uint8_t kRtServerCryptKeyPeer = 0x13;
    static constexpr std::uint8_t kRtServerCryptKeyGame = 0x14;
    static constexpr std::uint8_t kRtClientConnectTcpAuxUdp = 0x15;
    static constexpr std::uint8_t kRtClientConnectAuxUdp = 0x16;
    static constexpr std::uint8_t kRtClientConnectReadyAuxUdp = 0x17;
    static constexpr std::uint8_t kRtServerInfoAuxUdp = 0x18;
    static constexpr std::uint8_t kRtServerConnectAcceptAuxUdp = 0x19;
    static constexpr std::uint8_t kRtServerConnectComplete = 0x1a;
    static constexpr std::uint8_t kRtClientDisconnectWithReason = 0x2b;
    static constexpr std::uint8_t kRtClientTimebaseQuery = 0x2d;
    static constexpr std::uint8_t kRtServerTimebaseQueryNotify = 0x2e;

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
        if (!c.secure) return rt_message(type, payload);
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

    void send_tcp_ctrl(const Client& c, std::uint8_t type, std::span<const std::uint8_t> payload) {
        tcp_.send(c.conn, seal_rt(c, type, payload));
    }

    void send_tcp_plain(const Client& c, std::uint8_t type, std::span<const std::uint8_t> payload) {
        tcp_.send(c.conn, rt_message(type, payload));
    }

    std::uint16_t world_player_count(std::uint16_t world_id) const {
        std::uint16_t n = 0;
        for (const auto& [_, c] : clients_) {
            if (c.connected && c.world_id == world_id) ++n;
        }
        return std::max<std::uint16_t>(1, n);
    }

    std::uint16_t allocate_player_id(std::uint16_t world_id) const {
        for (std::uint16_t pid = 0; pid < 8; ++pid) {
            bool used = false;
            for (const auto& [_, c] : clients_) {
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
        for (std::uint16_t offset = 0; offset < 64; ++offset) {
            const std::uint16_t candidate = static_cast<std::uint16_t>(udp_base_port_ + offset);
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
        if (removed.ready && removed.world_id != 0) {
            std::vector<std::uint8_t> notify(18, 0);
            put_u16_le(notify, 0, removed.dme_player_id);
            put_str(notify, 2, 16, ipv4_text(removed.peer_ip));
            bool any_left = false;
            for (const auto& [_, other] : clients_) {
                if (other.ready && other.world_id == removed.world_id) {
                    any_left = true;
                    send_tcp_ctrl(other, kRtServerDisconnectNotify, notify);
                }
            }
            if (!any_left) world_start_ms_.erase(removed.world_id);
            log("dme: player " + std::to_string(removed.dme_player_id) + " disconnected from world " +
                std::to_string(removed.world_id));
        }
    }

    bool decrypt_rt(Client& c, std::uint8_t type, std::span<const std::uint8_t> raw,
                    std::vector<std::uint8_t>& plain_out) {
        if ((type & rtmsg::kEncrypted) == 0 || raw.empty()) {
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
            if (!server_key_ || raw.size() < 4 + rtcrypto::kBlock) return false;
            plain_out.assign(raw.begin() + 4, raw.end());
            rtcrypto::rsa_decrypt(*server_key_, plain_out);
            if (rtcrypto::rt_hash(plain_out, ctx) != h && plain_out.size() == rtcrypto::kBlock) {
                rtcrypto::Block b;
                std::copy(plain_out.begin(), plain_out.end(), b.begin());
                b = rtcrypto::add_mod_2_512(b, server_key_->n);
                std::copy(b.begin(), b.end(), plain_out.begin());
            }
            return rtcrypto::rt_hash(plain_out, ctx) == h;
        }
        if ((ctx == rtcrypto::kCtxClientSession || ctx == 2) && c.secure) {
            // Try skip = 0 first (standard Horizon ScertDecoder), then skip = 2 for targeted app frames.
            for (std::size_t skip : {std::size_t(0), std::size_t(2)}) {
                if (raw.size() < 4 + skip) continue;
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

    void on_tcp_raw(std::uint32_t conn, std::span<const std::uint8_t> bytes) {
        auto it = clients_.find(conn);
        if (it == clients_.end()) return;
        Client& c = it->second;
        c.tcp_buf.insert(c.tcp_buf.end(), bytes.begin(), bytes.end());
        while (c.tcp_buf.size() >= 3) {
            const std::uint8_t type = c.tcp_buf[0];
            const std::uint16_t len = get_u16_le(c.tcp_buf, 1);
            const std::size_t wire_len = len + (((type & rtmsg::kEncrypted) && len != 0) ? 4u : 0u);
            if (c.tcp_buf.size() < 3 + wire_len) break;
            std::vector<std::uint8_t> raw(c.tcp_buf.begin() + 3, c.tcp_buf.begin() + 3 + wire_len);
            c.tcp_buf.erase(c.tcp_buf.begin(), c.tcp_buf.begin() + 3 + wire_len);
            std::vector<std::uint8_t> plain;
            if (!decrypt_rt(c, type, raw, plain)) continue;
            handle_tcp_message(c, static_cast<std::uint8_t>(type & 0x7f), plain);
            if (!clients_.count(conn)) return;
        }
    }

    void handle_tcp_message(Client& c, std::uint8_t base, std::span<const std::uint8_t> p) {
        switch (base) {
        case kRtClientCryptKeyPublic: {
            if (p.size() < rtcrypto::kBlock) {
                tcp_.close(c.conn);
                return;
            }
            const auto rnd = random_bytes(rtcrypto::kBlock);
            std::copy(rnd.begin(), rnd.end(), c.rc_key.begin());
            c.rc_key[rtcrypto::kBlock - 1] &= 0x3f;
            rtcrypto::Block client_mod;
            std::copy_n(p.begin(), rtcrypto::kBlock, client_mod.begin());
            rtcrypto::Block block = c.rc_key;
            if (!rtcrypto::less_than(block, client_mod)) c.rc_key[rtcrypto::kBlock - 1] = 0, block = c.rc_key;
            const std::uint32_t h = rtcrypto::rt_hash(block, rtcrypto::kCtxRsa);
            rtcrypto::rsa_encrypt17(client_mod, block);
            std::vector<std::uint8_t> out(3 + 4 + rtcrypto::kBlock);
            out[0] = static_cast<std::uint8_t>(kRtServerCryptKeyPeer | rtmsg::kEncrypted);
            put_u16_le(out, 1, static_cast<std::uint16_t>(rtcrypto::kBlock));
            out[3] = static_cast<std::uint8_t>(h);
            out[4] = static_cast<std::uint8_t>(h >> 8);
            out[5] = static_cast<std::uint8_t>(h >> 16);
            out[6] = static_cast<std::uint8_t>(h >> 24);
            std::copy(block.begin(), block.end(), out.begin() + 7);
            tcp_.send(c.conn, std::move(out));
            c.secure = true;
            return;
        }
        case kRtClientConnectTcpAuxUdp: {
            if (p.size() < 9) {
                tcp_.close(c.conn);
                return;
            }
            c.world_id = get_u16_le(p, 3);
            if (c.world_id == 0) c.world_id = 1;
            c.app_id = get_i32(p, 5);
            if (p.size() >= 0x49 + 17) c.session_key = get_str(p, 0x49, 17);
            c.dme_player_id = allocate_player_id(c.world_id);
            c.connected = true;
            if (!world_start_ms_.count(c.world_id)) world_start_ms_[c.world_id] = now_ms();
            if (!bind_aux_udp(c)) {
                log("dme: failed to bind Aux UDP socket for world " + std::to_string(c.world_id));
                tcp_.close(c.conn);
                return;
            }
            const std::uint16_t pcount = world_player_count(c.world_id);
            if (c.secure) send_tcp_ctrl(c, kRtServerCryptKeyGame, c.rc_key);
            std::vector<std::uint8_t> accept(23, 0);
            accept[0] = 1;
            accept[1] = 8;
            accept[2] = 0x10;
            put_u16_le(accept, 3, c.dme_player_id);
            put_u16_le(accept, 5, pcount);
            put_str(accept, 7, 16, ipv4_text(c.peer_ip));
            send_tcp_ctrl(c, kRtServerConnectAcceptTcp, accept);

            std::vector<std::uint8_t> aux_info(18, 0);
            put_str(aux_info, 0, 16, public_ip_);
            put_u16_le(aux_info, 16, c.udp_port);
            send_tcp_ctrl(c, kRtServerInfoAuxUdp, aux_info);
            log("dme: TCP connect world " + std::to_string(c.world_id) + " player " +
                std::to_string(c.dme_player_id) + " assigned Aux UDP :" + std::to_string(c.udp_port));
            return;
        }
        case kRtClientConnectReadyAuxUdp: {
            c.ready = true;
            const std::uint16_t pcount = world_player_count(c.world_id);
            std::uint8_t complete[2];
            put_u16_le(complete, 0, pcount);
            send_tcp_ctrl(c, kRtServerConnectComplete, complete);

            std::vector<std::uint8_t> notify(82, 0);
            put_u16_le(notify, 0, c.dme_player_id);
            put_str(notify, 2, 16, ipv4_text(c.peer_ip));
            for (const auto& [id, other] : clients_) {
                if (id != c.conn && other.ready && other.world_id == c.world_id) {
                    send_tcp_ctrl(other, kRtServerConnectNotify, notify);
                }
            }
            log("dme: player " + std::to_string(c.dme_player_id) + " ready in world " + std::to_string(c.world_id) +
                " (" + std::to_string(pcount) + " player(s))");
            return;
        }
        case kRtClientSetRecvFlag:
        case kRtClientSetAggTime:
        case kRtClientFlushAll:
        case kRtServerEcho:
            return;
        case kRtClientEcho:
            send_tcp_ctrl(c, kRtClientEcho, p);
            return;
        case kRtClientTimebaseQuery: {
            if (p.size() < 4) return;
            const std::uint64_t start = world_start_ms_.count(c.world_id) ? world_start_ms_[c.world_id] : now_ms();
            const auto elapsed = static_cast<std::uint32_t>(now_ms() - start);
            std::uint8_t reply[8];
            std::copy_n(p.begin(), 4, reply);
            put_i32(reply, 4, static_cast<std::int32_t>(elapsed));
            send_tcp_ctrl(c, kRtServerTimebaseQueryNotify, reply);
            return;
        }
        case kRtClientAppBroadcast:
        case kRtClientAppSingle:
        case kRtClientAppList:
            forward_app(c, base, p, false);
            return;
        case kRtClientDisconnect:
        case kRtClientDisconnectWithReason:
            tcp_.close(c.conn);
            return;
        default:
            return;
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
            std::vector<std::uint8_t> plain;
            if (!decrypt_rt(c, type, raw, plain)) continue;
            const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
            if (base == kRtClientConnectAuxUdp) {
                c.udp_peer_ip = ip;
                c.udp_peer_port = port;
                const std::uint16_t pcount = world_player_count(c.world_id);
                std::vector<std::uint8_t> accept(25, 0);
                accept[0] = 1;
                accept[1] = 8;
                accept[2] = 0x10;
                put_u16_le(accept, 3, c.dme_player_id);
                put_u16_le(accept, 5, pcount);
                put_str(accept, 7, 16, ipv4_text(ip));
                put_u16_le(accept, 23, port);
                const auto msg = rt_message(kRtServerConnectAcceptAuxUdp, accept);
                c.udp->send_to(ip, port, msg);
                log("dme: Aux UDP connected for world " + std::to_string(c.world_id) + " player " +
                    std::to_string(c.dme_player_id) + " from " + ipv4_text(ip) + ":" + std::to_string(port));
            } else if (base == kRtClientEcho) {
                c.udp_peer_ip = ip;
                c.udp_peer_port = port;
                const auto msg = rt_message(kRtClientEcho, plain);
                c.udp->send_to(ip, port, msg);
            } else if (base == kRtClientAppBroadcast || base == kRtClientAppSingle || base == kRtClientAppList) {
                c.udp_peer_ip = ip;
                c.udp_peer_port = port;
                forward_app(c, base, plain, true);
            }
        }
    }

    void forward_app(const Client& sender, std::uint8_t base, std::span<const std::uint8_t> p, bool via_udp) {
        if (sender.world_id == 0) return;
        std::span<const std::uint8_t> app_data = p;
        std::int16_t single_target = -1;
        std::uint16_t list_mask = 0xFFFFu;
        if (base == kRtClientAppSingle) {
            if (p.size() < 2) return;
            single_target = static_cast<std::int16_t>(get_u16_le(p, 0));
            app_data = p.subspan(2);
        } else if (base == kRtClientAppList) {
            if (p.size() < 2) return;
            list_mask = get_u16_le(p, 0);
            app_data = p.subspan(2);
        }
        std::vector<std::uint8_t> body(2 + app_data.size());
        put_u16_le(body, 0, sender.dme_player_id);
        std::copy(app_data.begin(), app_data.end(), body.begin() + 2);
        const auto wire = rt_message(kRtClientAppSingle, body);

        for (const auto& [id, target] : clients_) {
            if (id == sender.conn || !target.connected || target.world_id != sender.world_id) continue;
            if (base == kRtClientAppSingle && single_target != -1 &&
                static_cast<std::uint16_t>(single_target) != target.dme_player_id)
                continue;
            if (base == kRtClientAppList && ((list_mask >> target.dme_player_id) & 1u) == 0)
                continue;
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
    std::uint16_t tcp_port_ = 10073;
    std::uint16_t udp_base_port_ = 50000;
    bool expect_proxy_line_ = false;
    std::shared_ptr<const rtcrypto::RsaKey> server_key_;
    LogFn log_;
    TcpServer tcp_;
    TcpServer::Events events_;
    std::map<std::uint32_t, Client> clients_;
    std::map<std::uint16_t, std::uint64_t> world_start_ms_;
};

}  // namespace omega::online
