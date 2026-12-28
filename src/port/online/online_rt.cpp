// Checkpoint 133on1: see online_rt.hpp (research/ONLINE.md §8.4).
#include "online_rt.hpp"

#include "online_hash.hpp"
#include "rcuya/rcuya_module.hpp"
#include "sfos/sfos_module.hpp"
#include "sfco/sfco_module.hpp"
#include "sfls/sfls_module.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace omega::online {

std::string hex_preview(std::span<const std::uint8_t> bytes, std::size_t limit) {
    std::string out;
    char b[4];
    for (std::size_t i = 0; i < bytes.size() && i < limit; ++i) {
        std::snprintf(b, sizeof b, "%02x", bytes[i]);
        if (i) out.push_back(' ');
        out += b;
    }
    if (bytes.size() > limit) out += " ...";
    return out;
}

std::optional<std::array<std::uint8_t, 6>> nat_service_answer(std::span<const std::uint8_t> datagram, std::uint32_t ip,
                                                               std::uint16_t port) {
    // func_0030EA40 / process_nat_resolution_timeslice 0x0030d610: a 4-byte probe, byte 2 0xe4.
    if (datagram.size() != 4 || datagram[2] != 0xe4) return std::nullopt;
    return std::array<std::uint8_t, 6>{static_cast<std::uint8_t>(ip >> 24), static_cast<std::uint8_t>(ip >> 16),
                                       static_cast<std::uint8_t>(ip >> 8),  static_cast<std::uint8_t>(ip),
                                       static_cast<std::uint8_t>(port >> 8), static_cast<std::uint8_t>(port)};
}

std::vector<std::uint8_t> rt_message(std::uint8_t type, std::span<const std::uint8_t> payload) {
    const std::size_t n = std::min<std::size_t>(payload.size(), 0xffff);
    std::vector<std::uint8_t> out;
    out.reserve(3 + n);
    out.push_back(type);
    out.push_back(static_cast<std::uint8_t>(n & 0xff));
    out.push_back(static_cast<std::uint8_t>(n >> 8));
    out.insert(out.end(), payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(n));
    return out;
}

RtSession::Output RtSession::feed(std::span<const std::uint8_t> bytes) {
    Output out;
    if (bad_) return out;
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
    std::size_t at = 0;
    while (buffer_.size() - at >= 3) {
        const std::uint8_t type = buffer_[at];
        std::size_t len = static_cast<std::size_t>(buffer_[at + 1]) | static_cast<std::size_t>(buffer_[at + 2]) << 8;
        // 134on5: an encrypted message's length names its data only; the u32 hash before it is extra
        // (rt_msg_client_process_recv_buf 0x002ff308: n += 4 when the length is non-zero and bit 7 is set).
        if ((type & rtmsg::kEncrypted) && len) len += 4;
        if (buffer_.size() - at - 3 < len) break;
        message(type, std::span<const std::uint8_t>(buffer_.data() + at + 3, len), out);
        if (out.uya) {
            out.uya->wire.assign(buffer_.begin() + static_cast<std::ptrdiff_t>(at), buffer_.end());
            buffer_.clear();
            bad_ = true;
            return out;
        }
        at += 3 + len;
        if (out.close) {
            bad_ = true;
            break;
        }
    }
    buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(at));
    if (buffer_.size() > 0x10003) {  // a length field can name at most 0xffff bytes
        out.log.push_back("rt: stream out of step, closing");
        out.close = true;
        bad_ = true;
    }
    return out;
}

void RtSession::set_security(std::shared_ptr<const rtcrypto::RsaKey> server_key, bool encrypt_replies, KeySource keys) {
    server_key_ = std::move(server_key);
    encrypt_replies_ = encrypt_replies;
    keys_ = std::move(keys);
}

void RtSession::set_sfco_keys(std::vector<std::shared_ptr<const rtcrypto::RsaKey>> keys) {
    sfco_keys_ = std::move(keys);
}

void RtSession::reply(std::vector<std::uint8_t>& to, std::uint8_t type, std::span<const std::uint8_t> payload) const {
    const auto m = seal(rt_message(type, payload));
    to.insert(to.end(), m.begin(), m.end());
}

std::vector<std::uint8_t> RtSession::seal(std::span<const std::uint8_t> rt_bytes) const {
    if (!secure_ || !encrypt_replies_) return {rt_bytes.begin(), rt_bytes.end()};
    std::vector<std::uint8_t> out;
    out.reserve(rt_bytes.size() + 16);
    std::size_t at = 0;
    while (rt_bytes.size() - at >= 3) {
        const std::uint8_t type = rt_bytes[at];
        const std::size_t len = static_cast<std::size_t>(rt_bytes[at + 1]) | static_cast<std::size_t>(rt_bytes[at + 2]) << 8;
        // Bulk ELF streaming via rt::MemoryPoke (len >= 512) uses unencrypted 0x1E frames so the PS2 client
        // (rt_msg_client_process_message 0x002FF4D8) skips per-frame KM_Decrypt and copies directly to RAM.
        if (rt_bytes.size() - at - 3 < len || (type & rtmsg::kEncrypted) || !len ||
            (type == rtmsg::ServerMemoryPoke && len >= 512)) {  // not ours to encrypt: copy
            const std::size_t n = std::min(rt_bytes.size() - at, 3 + len);
            out.insert(out.end(), rt_bytes.begin() + static_cast<std::ptrdiff_t>(at),
                       rt_bytes.begin() + static_cast<std::ptrdiff_t>(at + n));
            at += n;
            continue;
        }
        // KM_Encrypt 0x002f9780's context-3 branch: the hash of the plaintext, then RCEncrypt salted with it.
        std::vector<std::uint8_t> data(rt_bytes.begin() + static_cast<std::ptrdiff_t>(at + 3),
                                       rt_bytes.begin() + static_cast<std::ptrdiff_t>(at + 3 + len));
        const std::uint32_t h = rtcrypto::rt_hash(data, rtcrypto::kCtxClientSession);
        rtcrypto::rc_encrypt(rc_key_, h, data);
        out.push_back(static_cast<std::uint8_t>(type | rtmsg::kEncrypted));
        out.push_back(rt_bytes[at + 1]);
        out.push_back(rt_bytes[at + 2]);
        for (int k = 0; k < 4; ++k) out.push_back(static_cast<std::uint8_t>(h >> (8 * k)));
        out.insert(out.end(), data.begin(), data.end());
        at += 3 + len;
    }
    return out;
}

void RtSession::crypt_key_public(std::span<const std::uint8_t> client_key, Output& out) {
    if (client_key.size() != rtcrypto::kBlock) {
        out.log.push_back("rt: the client's public key is " + std::to_string(client_key.size()) + " bytes, not 64; closing");
        out.close = true;
        return;
    }
    rtcrypto::Block cn;
    std::copy(client_key.begin(), client_key.end(), cn.begin());
    if (!(cn[0] & 1)) {
        out.log.push_back("rt: the client's public key is no RSA modulus (even); closing");
        out.close = true;
        return;
    }
    rtcrypto::Block k{};
    if (keys_) k = keys_();
    else {
        const auto r = random_bytes(rtcrypto::kBlock);
        std::copy(r.begin(), r.end(), k.begin());
    }
    while (!rtcrypto::less_than(k, cn)) k[rtcrypto::kBlock - 1] >>= 1;  // below the client's modulus (no adjust)
    // 0x00300248: type 0x13 carries the 64-byte key, here RSA-encrypted to the client's key (KM_Decrypt's
    // context 7 decrypts it with the client's private key and checks the hash of the plaintext).
    const std::uint32_t h = rtcrypto::rt_hash(k, rtcrypto::kCtxRsa);
    std::vector<std::uint8_t> payload;
    for (int i = 0; i < 4; ++i) payload.push_back(static_cast<std::uint8_t>(h >> (8 * i)));
    std::vector<std::uint8_t> cipher(k.begin(), k.end());
    rtcrypto::rsa_encrypt17(cn, cipher);
    payload.insert(payload.end(), cipher.begin(), cipher.end());
    out.to_client.push_back(rtmsg::ServerCryptKeyPeer | rtmsg::kEncrypted);
    out.to_client.push_back(static_cast<std::uint8_t>(rtcrypto::kBlock));
    out.to_client.push_back(0);
    out.to_client.insert(out.to_client.end(), payload.begin(), payload.end());
    rc_key_ = k;
    secure_ = true;
    out.log.push_back("rt: the client's RSA public key received; sent its RC key (type 0x93, RSA to the client's key); "
                      "the session is encrypted from here (context 3)");
}

void RtSession::probe_message(std::uint8_t type, std::span<const std::uint8_t> p, bool session_encrypted,
                              Output& out) {
    if (type == rtmsg::ClientDisconnect) {
        out.close = true;
        return;
    }
    if (!session_encrypted) {
        out.log.push_back("transport probe: refusing traffic without the negotiated session cipher");
        out.close = true;
        return;
    }
    const std::uint8_t done[] = {1, 0};
    if (type == rtmsg::ClientConnectTcp && !connected_ && p.size() >= 9 + rtcrypto::kBlock) {
        const auto app_id = get_i32(p, 5);
        if (app_id == games::kRcuyaNtscAppId || app_id == games::kRcuyaPalAppId) {
            std::vector<std::uint8_t> accept = {1, 8, 0x10, 0, 0, 1, 0};
            const auto ip = transport_probe_->peer_ip;
            char address[16];
            std::snprintf(address, sizeof address, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255,
                          (ip >> 8) & 255, ip & 255);
            accept.insert(accept.end(), address, address + std::strlen(address));
            accept.resize(23, 0);
            reply(out.to_client, rtmsg::ServerCryptKeyGame, rc_key_);
            reply(out.to_client, rtmsg::ServerConnectAccept, accept);
            reply(out.to_client, rtmsg::ServerConnectComplete, done);
            connected_ = true;
            out.connected = true;
            out.app_id = app_id;
            out.log.push_back("transport probe: UYA route for application ID " + std::to_string(app_id));
            return;
        }
        if (transport_probe_->include_sfos && std::ranges::find(games::kSfosAppIds, app_id) != games::kSfosAppIds.end()) {
            connect_sfos(p, out);
            return;
        }
    } else if (connected_ && type == rtmsg::ClientConnectReadyTcp) {
        reply(out.to_client, rtmsg::ServerConnectComplete, done);
        return;
    } else if (connected_ && type == rtmsg::ClientEcho) {
        reply(out.to_client, rtmsg::ServerEcho, p);
        return;
    } else if (connected_ && (type == rtmsg::ClientAppToServer || type == rtmsg::ClientAppList ||
                              type == rtmsg::ClientAppSingle)) {
        const std::size_t offset = type == rtmsg::ClientAppToServer ? 0 : 2;
        if (p.size() >= offset + 2)
            out.log.push_back("transport probe: first application message, class " + std::to_string(p[offset]) +
                              ", ID " + std::to_string(p[offset + 1]) + "; stopped before login");
        else
            out.log.push_back("transport probe: incomplete application message; closing");
        out.close = true;
        return;
    } else if (connected_ && type != rtmsg::ClientConnectTcp) {
        out.log.push_back("transport probe: ignoring RT message " + std::to_string(type));
        return;
    }
    out.log.push_back("transport probe: expected a supported encrypted transport connect");
    out.close = true;
}

void RtSession::connect_sfos(std::span<const std::uint8_t> p, Output& out) {
    // 0x002fea88: version, u16 target, u32 software ID, then the signature and connection data.
    out.app_id = get_i32(p, 5);
    app_id_ = out.app_id;
    if (p.size() >= 0x49 + 17) {
        auto read_cstr = [](std::span<const std::uint8_t> s) {
            std::size_t n = 0;
            while (n < s.size() && s[n] != 0) ++n;
            return std::string(reinterpret_cast<const char*>(s.data()), n);
        };
        out.connect_session_key = read_cstr(p.subspan(0x49, 17));
        if (out.connect_session_key.empty() && p.size() >= 0x5a + 17) {
            out.connect_session_key = read_cstr(p.subspan(0x5a, 17));
        }
    }
    char b[96];
    std::snprintf(b, sizeof b, "%u.%u.%u, target %u, software id %u", p[0], p[1], p[2],
                  static_cast<unsigned>(p[3] | p[4] << 8), static_cast<unsigned>(out.app_id));
    client_info_ = std::string("RT client ") + b;
    out.log.push_back("rt: connect (TCP), " + client_info_);
    const bool is_uya = (out.app_id == games::kRcuyaNtscAppId || out.app_id == games::kRcuyaPalAppId);
    if (is_uya && secure_) {
        reply(out.to_client, rtmsg::ServerCryptKeyGame, rc_key_);
    }
    std::vector<std::uint8_t> accept = {1, 8, static_cast<std::uint8_t>(is_uya ? 0x10 : 0x84),
                                        static_cast<std::uint8_t>(index_ & 0xff),
                                        static_cast<std::uint8_t>(index_ >> 8), 1, 0};
    if (is_uya && peer_ip_ != 0) {
        char address[16];
        std::snprintf(address, sizeof address, "%u.%u.%u.%u", peer_ip_ >> 24, (peer_ip_ >> 16) & 255,
                      (peer_ip_ >> 8) & 255, peer_ip_ & 255);
        accept.insert(accept.end(), address, address + std::strlen(address));
    }
    accept.resize(23, 0);
    reply(out.to_client, rtmsg::ServerConnectAccept, accept);
    const std::uint8_t done[2] = {1, 0};
    reply(out.to_client, rtmsg::ServerConnectComplete, done);
    connected_ = true;
    out.connected = true;
}

void RtSession::message(std::uint8_t type, std::span<const std::uint8_t> p, Output& out) {
    std::uint8_t base = type & 0x7f;
    char head[96];
    std::snprintf(head, sizeof head, "rt: type 0x%02x, %zu byte(s)", type, p.size());
    std::vector<std::uint8_t> plain;
    std::optional<std::uint8_t> encryption_context;
    if ((type & rtmsg::kEncrypted) && !p.empty()) {
        // 134on5: [u32 hash][data]; for the targeted kinds (2, 3, 0x1b) a plain u16 target precedes the
        // encrypted part, as the client's receive side has it (0x002ff4d8).
        if (p.size() < 4) {
            out.log.push_back(std::string(head) + ": encrypted message shorter than its hash; dropped");
            return;
        }
        const std::uint32_t h = p[0] | static_cast<std::uint32_t>(p[1]) << 8 | static_cast<std::uint32_t>(p[2]) << 16 |
                                static_cast<std::uint32_t>(p[3]) << 24;
        const std::size_t skip = (base == rtmsg::ClientAppList || base == rtmsg::ClientAppSingle || base == 0x1b) ? 2 : 0;
        if (p.size() < 4 + skip) {
            out.log.push_back(std::string(head) + ": encrypted message without its target; dropped");
            return;
        }
        plain.assign(p.begin() + 4, p.end());
        std::span<std::uint8_t> data(plain.data() + skip, plain.size() - skip);
        const std::uint8_t ctx = rtcrypto::hash_context(h);
        if (!rtcrypto::hash_present(h)) {
            // no hash bits: the client sent it plain (KM_Decrypt's case 0)
        } else if (ctx == rtcrypto::kCtxRsa) {
            auto try_rsa_key = [&](const std::shared_ptr<const rtcrypto::RsaKey>& key,
                                   std::span<std::uint8_t> buf) -> bool {
                if (!key || buf.size() != rtcrypto::kBlock) return false;
                rtcrypto::rsa_decrypt(*key, buf);
                if (rtcrypto::rt_hash(buf, ctx) != h) {  // KM_RSAAdjust
                    rtcrypto::Block b;
                    std::copy(buf.begin(), buf.end(), b.begin());
                    b = rtcrypto::add_mod_2_512(b, key->n);
                    std::copy(b.begin(), b.end(), buf.begin());
                }
                return rtcrypto::rt_hash(buf, ctx) == h;
            };
            const auto preferred = (sfco_hello_ && sfco_active_key_) ? sfco_active_key_ : server_key_;
            if (!preferred && (!sfco_hello_ || sfco_keys_.empty())) {
                out.log.push_back(std::string(head) + ": encrypted to the disc's Medius public key, and omega_server "
                                                      "has no original_rt_key (ONLINE_DEPLOY.md; or apply the "
                                                      "DISABLE_SECURITY patch, ONLINE.md 8.3); closing");
                out.close = true;
                return;
            }
            bool matched = false;
            if (preferred) {
                std::vector<std::uint8_t> cand(data.begin(), data.end());
                if (try_rsa_key(preferred, cand)) {
                    std::copy(cand.begin(), cand.end(), data.begin());
                    matched = true;
                }
            }
            if (!matched && sfco_hello_) {
                for (const auto& k : sfco_keys_) {
                    if (!k || k == preferred) continue;
                    std::vector<std::uint8_t> cand(data.begin(), data.end());
                    if (try_rsa_key(k, cand)) {
                        std::copy(cand.begin(), cand.end(), data.begin());
                        sfco_active_key_ = k;
                        matched = true;
                        break;
                    }
                }
                if (!matched && server_key_ && server_key_ != preferred) {
                    std::vector<std::uint8_t> cand(data.begin(), data.end());
                    if (try_rsa_key(server_key_, cand)) {
                        std::copy(cand.begin(), cand.end(), data.begin());
                        sfco_active_key_ = server_key_;
                        matched = true;
                    }
                }
            }
            if (!matched) {
                out.log.push_back(std::string(head) + ": RSA (context 7) hash differs: the key is not the disc's; "
                                                      "closing");
                out.close = true;
                return;
            }
        } else if ((ctx == rtcrypto::kCtxClientSession ||
                    (sfco_hello_ && (ctx == rtcrypto::kCtxServerSession || ctx == 2))) &&
                   secure_) {
            bool rc_ok = false;
            if (sfco_hello_) {
                const std::size_t pref = (base == rtmsg::ClientAppSingle || base == 0x33 || base == 0x1b) ? 2 : 0;
                for (std::size_t sk : {pref, pref == 0 ? std::size_t(2) : std::size_t(0)}) {
                    if (p.size() < 4 + sk) continue;
                    std::vector<std::uint8_t> cand(p.begin() + 4, p.end());
                    std::span<std::uint8_t> sub(cand.data() + sk, cand.size() - sk);
                    rtcrypto::rc_decrypt(rc_key_, h, sub);
                    if (rtcrypto::rt_hash(sub, ctx) == h) {
                        plain = std::move(cand);
                        rc_ok = true;
                        break;
                    }
                }
            } else {
                rtcrypto::rc_decrypt(rc_key_, h, data);
                rc_ok = (rtcrypto::rt_hash(data, ctx) == h);
            }
            if (!rc_ok) {
                out.log.push_back(std::string(head) + ": RC (context 3) hash differs; dropped");
                return;
            }
        } else {
            char b[96];
            std::snprintf(b, sizeof b, ": encrypted with context %u, which this session holds no key for; dropped", ctx);
            out.log.push_back(std::string(head) + b);
            return;
        }
        if (rtcrypto::hash_present(h)) encryption_context = ctx;
        p = plain;
        std::snprintf(head, sizeof head, "rt: type 0x%02x (decrypted, context %u), %zu byte(s)", base, ctx, p.size());
    }
    if (transport_probe_) {
        if (base != rtmsg::ClientCryptKeyPublic) {
            probe_message(base, p, encryption_context == rtcrypto::kCtxClientSession, out);
            return;
        }
        if (secure_ || encryption_context != rtcrypto::kCtxRsa) {
            out.log.push_back("transport probe: expected one RSA-encrypted key exchange");
            out.close = true;
            return;
        }
    }
    if (base == rtmsg::ClientHello) {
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
        bool unencrypted_rt211_hello = false;
        std::vector<std::uint8_t> cert_bytes;
        // SCE-RT 2.11 (Dark Mirror MAS, HasServerKey==0) sends [ver_count=3][111,110,109][flag_count=1][0x0000]
        // (12 bytes total) with no cert_size or previous session fields.
        if (negotiated_ver == 111 && count == 1 && hello.ok() && p.size() == 2u + ver_count * 2u + 4u) {
            if (hello.u16() == 0) {
                level_one = true;
                unencrypted_rt211_hello = true;
            }
        } else if (count >= 1 && count <= 8) {
            for (unsigned i = 0; i < count && hello.ok(); ++i) {
                if (hello.u16() == 1) level_one = true;
            }
            const auto certificate_size = hello.u16();
            if (certificate_size <= 4096) {
                cert_bytes.reserve(certificate_size);
                for (unsigned i = 0; i < certificate_size && hello.ok(); ++i) cert_bytes.push_back(hello.u8());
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
        std::shared_ptr<const rtcrypto::RsaKey> chosen_key;
        if (!cert_bytes.empty()) {
            if (const auto mod = rtcrypto::extract_der_rsa512_modulus(cert_bytes)) {
                for (const auto& k : sfco_keys_) {
                    if (k && k->n == *mod) {
                        chosen_key = k;
                        break;
                    }
                }
                if (!chosen_key && server_key_ && server_key_->n == *mod) chosen_key = server_key_;
            }
            if (!chosen_key && !sfco_keys_.empty()) chosen_key = sfco_keys_.front();
            else if (!chosen_key && sfco_keys_.empty()) chosen_key = server_key_;
        } else {
            if (!sfco_keys_.empty()) chosen_key = sfco_keys_.front();
            else chosen_key = server_key_;
        }
        const bool key_ok = chosen_key != nullptr || unencrypted_rt211_hello;
        if (type != base || sfco_hello_ || secure_ || connected_ || uya_only_ || !key_ok || !encrypt_replies_ ||
            negotiated_ver == 0 || !level_one || !hello.ok() || !hello.at_end()) {
            char diag[160];
            std::snprintf(diag, sizeof diag,
                          "rt: invalid or unsupported hello (type=0x%02x cnt=%u ver=%u lvl1=%d key=%d len=%zu), closing",
                          static_cast<unsigned>(type), static_cast<unsigned>(ver_count),
                          static_cast<unsigned>(negotiated_ver), level_one ? 1 : 0, chosen_key ? 1 : 0, p.size());
            out.log.push_back(diag);
            out.close = true;
            return;
        }
        sfco_hello_ = true;
        sfco_version_ = negotiated_ver;
        sfco_active_key_ = std::move(chosen_key);
        reply(out.to_client, rtmsg::ServerHello, ExtWriter().u16(negotiated_ver).u16(1).bytes());
        return;
    }
    if (sfco_hello_ && base != rtmsg::ClientDisconnect && base != 0x20) {
        const auto is_sfco_connect = [](std::uint8_t b) {
            return b == rtmsg::ClientConnectTcp || b == rtmsg::ClientConnectUdp;
        };
        const auto is_sfco_ready = [&](std::uint8_t b) {
            return (b == rtmsg::ClientConnectReadyTcp && p.size() >= 1) || b == 0x17;
        };
        const auto is_sfco_post_ready = [](std::uint8_t b) {
            return b == rtmsg::ClientAppToServer || b == rtmsg::ClientAppList || b == rtmsg::ClientAppSingle ||
                   b == 0x04 || b == rtmsg::ClientEcho || (b >= 0x0d && b <= 0x10) ||
                   b == rtmsg::ServerCheatQuery || b == 0x1f || (b >= 0x27 && b <= 0x3b);
        };
        bool valid = false;
        if (!secure_) {
            // On MLS/DME (ConnectInfo carries the 64-byte server RSA modulus), HasServerKey==1 so the client sends
            // RSA-encrypted 0x92 (ClientCryptKeyPublic). On MUIS/MAS (connected by hostname or UniverseResponse IP:port
            // with no server RSA modulus), HasServerKey==0 (EBOOT.elf 0x53c734) so the client skips 0x12 and runs
            // unencrypted after ServerHello.
            if (!connected_ && base == rtmsg::ClientCryptKeyPublic && encryption_context == rtcrypto::kCtxRsa) {
                valid = true;
            } else if (!encryption_context && (type & rtmsg::kEncrypted) == 0) {
                if (!connected_) valid = is_sfco_connect(base);
                else if (!sfco_ready_) valid = is_sfco_ready(base);
                else valid = is_sfco_post_ready(base);
            }
        } else {
            // In PSP Medius 3.02 (0x523740), requests without a SessionKey (e.g. ChannelList_ExtraInfo 4:0x1F,
            // GetGames_ExtraInfo 4:0x37, GetBuddyList_ExtraInfo 1:0xD6) are registered with encrypt=0, so the client
            // sends them as plain 0x0B ((type & kEncrypted) == 0) even after the session cipher is negotiated.
            const bool session_enc =
                (encryption_context == rtcrypto::kCtxClientSession ||
                 encryption_context == rtcrypto::kCtxServerSession || encryption_context == 2);
            const bool plain_frame = !encryption_context && (type & rtmsg::kEncrypted) == 0;
            if (!connected_) {
                valid = session_enc && is_sfco_connect(base);
            } else if (!sfco_ready_) {
                valid = (session_enc || p.empty()) && is_sfco_ready(base);
            } else {
                valid = (session_enc || p.empty() || plain_frame) && is_sfco_post_ready(base);
            }
        }
        if (!valid) {
            char diag[192];
            std::snprintf(diag, sizeof diag,
                          "rt: unexpected Combat Ops handshake or message (type=0x%02x base=0x%02x ctx=%d secure=%d "
                          "connected=%d ready=%d len=%zu), closing",
                          static_cast<unsigned>(type), static_cast<unsigned>(base),
                          encryption_context ? static_cast<int>(*encryption_context) : -1,
                          secure_ ? 1 : 0, connected_ ? 1 : 0, sfco_ready_ ? 1 : 0, p.size());
            out.log.push_back(diag);
            out.close = true;
            return;
        }
    }
    switch (base) {
    case rtmsg::ClientConnectTcp:
    case rtmsg::ClientConnectUdp: {
        if (sfco_hello_) {
            if ((p.size() != 72 && p.size() != 89 && p.size() != 106) || !games::is_psp_syphon(get_i32(p, 4))) {
                char diag[128];
                std::snprintf(diag, sizeof diag, "rt: invalid Combat Ops connect (len=%zu app=%d), closing",
                              p.size(), p.size() >= 8 ? static_cast<int>(get_i32(p, 4)) : 0);
                out.log.push_back(diag);
                out.close = true;
                return;
            }
            out.app_id = app_id_ = get_i32(p, 4);
            if (p.size() >= 89) out.connect_session_key = get_str(p, 72, 17);
            client_info_ = std::string(sfco_version_ == 111 ? "RT 1.11, software id " : "RT 1.13, software id ") +
                           std::to_string(app_id_);
            std::vector<std::uint8_t> accept = ExtWriter().u16(index_).u32(0).u16(1).bytes();
            accept.resize(24);
            char address[16];
            std::snprintf(address, sizeof address, "%u.%u.%u.%u", peer_ip_ >> 24, (peer_ip_ >> 16) & 255,
                          (peer_ip_ >> 8) & 255, peer_ip_ & 255);
            put_str(accept, 8, 16, address);
            reply(out.to_client, rtmsg::ServerConnectAccept, accept);
            out.connected = connected_ = true;
            return;
        }
        if (base == rtmsg::ClientConnectUdp) {
            out.log.push_back(std::string(head) + ": connect (UDP kind) on the TCP stream; ignored");
            return;
        }
        if (connected_ || p.size() < 9 + rtcrypto::kBlock) {
            out.log.push_back(std::string(head) + (connected_ ? ": duplicate TCP connect, closing"
                                                             : ": incomplete TCP connect, closing"));
            out.close = true;
            return;
        }
        const auto app_id = get_i32(p, 5);
        if (games::is_psp_syphon(app_id)) {
            out.log.push_back("rt: Combat Ops requires a secure hello, closing");
            out.close = true;
            return;
        }
        if (uya_handoff_ && (app_id == games::kRcuyaNtscAppId || app_id == games::kRcuyaPalAppId)) {
            if (!rsa_key_exchange_ || encryption_context != rtcrypto::kCtxClientSession) {
                out.log.push_back("rt: UYA handoff requires the negotiated session cipher");
                out.close = true;
                return;
            }
            out.app_id = app_id;
            out.uya.emplace(UyaHandoff{rc_key_, {}});
            return;
        }
        if (uya_only_) {
            out.close = true;
            return;
        }
        connect_sfos(p, out);
        return;
    }
    case rtmsg::ClientCryptKeyPublic:
        if (!active_rsa_key()) {
            out.log.push_back(std::string(head) + ": the client's RSA public key (it holds an encryption key: the "
                                                  "DISABLE_SECURITY patch is not applied) and omega_server has no "
                                                  "original_rt_key (ONLINE.md 8.7); closing");
            out.close = true;
            return;
        }
        rsa_key_exchange_ = encryption_context == rtcrypto::kCtxRsa;
        out.log.push_back(std::string(head) + ": the client's RSA public key");
        crypt_key_public(p, out);
        return;
    case 0x17:
    case rtmsg::ClientConnectReadyTcp: {
        if (sfco_hello_) sfco_ready_ = true;
        const std::uint8_t done[2] = {1, 0};
        reply(out.to_client, rtmsg::ServerConnectComplete, done);
        out.log.push_back(std::string(head) + ": connect ready (TCP), answered with ServerConnectComplete");
        return;
    }
    case rtmsg::ClientEcho: {
        // 134on4: the keep-alive (0x002fddf0 queues type 5, byte 0xa5, every 15 s in state 8); the client's type-5
        // handler 0x002ff760 takes one off its count of unanswered echoes, and any received byte restarts its 35 s
        // receive timer (0x002fdae8). The answer is type 5 with the same payload.
        reply(out.to_client, rtmsg::ServerEcho, p);
        out.log.push_back(std::string(head) + (sfco_hello_ ? ": echo answered" : ": echo " + hex_preview(p) + ", answered (type 5)"));
        return;
    }
    case 0x1f: {
        reply(out.to_client, 0x1f, p);
        if (sfco_hello_) out.log.push_back(std::string(head) + ": server echo answered");
        return;
    }
    case rtmsg::ClientDisconnect:
    case 0x20:
        out.log.push_back(std::string(head) + ": the client disconnects");
        out.close = true;
        return;
    case 0x0d:
    case 0x0e:
    case 0x0f:
    case 0x10:
    case 0x27:
    case 0x29:
    case 0x2f:
        if (!sfco_hello_) out.log.push_back(std::string(head) + ": not handled, " + hex_preview(p));
        return;
    case 0x2b: {
        if (sfco_hello_) {
            const std::uint8_t wall[8] = {};
            reply(out.to_client, 0x2c, wall);
            return;
        }
        out.log.push_back(std::string(head) + ": not handled, " + hex_preview(p));
        return;
    }
    case 0x2d: {
        if (sfco_hello_) {
            std::uint8_t tb[8] = {};
            if (p.size() >= 4) std::copy_n(p.begin(), 4, tb);
            reply(out.to_client, 0x2e, tb);
            return;
        }
        out.log.push_back(std::string(head) + ": not handled, " + hex_preview(p));
        return;
    }
    case 0x35: {
        if (sfco_hello_ && (p.size() >= 2 && p.size() <= 4) &&
            p[0] != rtmsg::kMediusChannel && p[0] != rtmsg::kMediusClass4Channel && p[0] != rtmsg::kMgclChannel) {
            reply(out.to_client, 0x36, p.subspan(0, 2));
            return;
        }
        if (!sfco_hello_) {
            out.log.push_back(std::string(head) + ": not handled, " + hex_preview(p));
            return;
        }
        [[fallthrough]];
    }
    case rtmsg::ClientAppToServer:
    case rtmsg::ClientAppSingle:
    case rtmsg::ClientAppList:
    case 0x04:
    case 0x32:
    case 0x33:
    case 0x34:
    case 0x36: {
        std::span<const std::uint8_t> body = p;
        const bool has_target_prefix =
            sfco_hello_ ? (base == rtmsg::ClientAppSingle || base == 0x04 || base == 0x33 || base == 0x34)
                        : (base != rtmsg::ClientAppToServer);
        if (has_target_prefix) {
            if (body.size() < 2) return;
            body = body.subspan(2);
        }
        if (body.size() < 2) {
            out.log.push_back(std::string(head) + ": app message without its channel / type");
            return;
        }
        if (!connected_) {
            out.log.push_back(std::string(head) + ": app message before the connect, ignored");
            return;
        }
        Frame f;
        if (body[0] == rtmsg::kMediusChannel) {
            f.type = body[1];
        } else if (body[0] == rtmsg::kMediusClass4Channel && body[1] < mid::kClass4Count) {
            f.type = static_cast<std::uint16_t>(mid::kClass4Base + body[1]);  // 134on4: class-4 entry -> its id
        } else if (body[0] == rtmsg::kMediusClass4Channel &&
                   (sfco_hello_ || ((app_id_ == games::kRcuyaNtscAppId || app_id_ == games::kRcuyaPalAppId) && body[1] <= 38))) {
            f.type = static_cast<std::uint16_t>(mid::kClass4ExtBase + body[1]);
        } else if (body[0] == rtmsg::kMgclChannel && body[1] < mid::kMgclCount) {
            f.type = static_cast<std::uint16_t>(mid::kMgclBase + body[1]);  // 134on4 batch 3: MGCL (class 3)
        } else {
            out.log.push_back(std::string(head) + ": app channel " + std::to_string(body[0]) + " type " +
                              std::to_string(body[1]) + " (no Medius registration)" +
                              (sfco_hello_ ? "" : ", " + hex_preview(body.subspan(2))));
            return;
        }
        f.body.assign(body.begin() + 2, body.end());
        out.medius.push_back(std::move(f));
        return;
    }
    case rtmsg::ServerCheatQuery: {
        if (!connected_) {
            out.log.push_back(std::string(head) + ": cheat query before the connect, ignored");
            return;
        }
        Frame f;
        f.type = rt::CheatQuery;
        f.body.assign(p.begin(), p.end());
        out.medius.push_back(std::move(f));
        return;
    }
    case 0x3b: {
        if (!sfco_hello_) {
            out.log.push_back(std::string(head) + ": not handled, " + hex_preview(p));
            return;
        }
        std::size_t sub_off = 0;
        while (sub_off + 3 <= p.size()) {
            const std::uint8_t sub_type = p[sub_off];
            std::size_t sub_len =
                static_cast<std::size_t>(p[sub_off + 1]) | (static_cast<std::size_t>(p[sub_off + 2]) << 8);
            if ((sub_type & rtmsg::kEncrypted) && sub_len != 0) sub_len += 4;
            if (sub_off + 3 + sub_len > p.size() || (sub_type & 0x7f) == 0x3b) break;
            message(sub_type, p.subspan(sub_off + 3, sub_len), out);
            if (out.close) break;
            sub_off += 3 + sub_len;
        }
        return;
    }
    default:
        out.log.push_back(std::string(head) + (sfco_hello_ ? ": ignored" : ": not handled, " + hex_preview(p)));
        return;
    }
}

std::vector<std::uint8_t> RtSession::from_server_frame(const Frame& f, std::string* note) {
    if (f.type == rt::SystemMessage) return rt_message(rtmsg::ServerSystemMessage, f.body);
    if (f.type == rt::CheatQuery) return rt_message(rtmsg::ServerCheatQuery, f.body);
    if (f.type == rt::MemoryPoke) return rt_message(rtmsg::ServerMemoryPoke, f.body);
    if (f.type >= 0xF000) return {};
    std::uint8_t channel = rtmsg::kMediusChannel;
    std::uint16_t sub = f.type;
    if (f.type >= mid::kClass4Base && f.type < mid::kClass4Base + mid::kClass4Count) {
        channel = rtmsg::kMediusClass4Channel;  // 134on4: the class-4 registrations (contacts 259 / 262, ...)
        sub = static_cast<std::uint16_t>(f.type - mid::kClass4Base);
    } else if (f.type >= mid::kClass4ExtBase && f.type < mid::kClass4ExtBase + 0x100) {
        channel = rtmsg::kMediusClass4Channel;
        sub = static_cast<std::uint16_t>(f.type - mid::kClass4ExtBase);
    } else if (f.type >= mid::kMgclBase && f.type < mid::kMgclBase + mid::kMgclCount) {
        channel = rtmsg::kMgclChannel;  // 134on4 batch 3: the MGCL answers and the host's JoinGame request
        sub = static_cast<std::uint16_t>(f.type - mid::kMgclBase);
    } else if (f.type >= mid::kClass4Base) {
        if (note) *note = "Medius id " + std::to_string(f.type) + " is no registration of RegisterPackets; not sent";
        return {};
    }
    std::vector<std::uint8_t> payload;
    payload.reserve(2 + f.body.size());
    payload.push_back(channel);
    payload.push_back(static_cast<std::uint8_t>(sub));
    payload.insert(payload.end(), f.body.begin(), f.body.end());
    if (note && payload.size() >= 0x1ff)
        *note = "Medius id " + std::to_string(f.type) + " is " + std::to_string(payload.size()) +
                " bytes: sent whole (the server side of the client's 0x1ea-byte split is not decoded) [U]";
    return rt_message(rtmsg::ServerApp, payload);
}

}  // namespace omega::online
