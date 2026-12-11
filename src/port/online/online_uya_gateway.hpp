#pragma once

#include "online_hash.hpp"
#include "online_rt.hpp"
#include "online_tcp.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <string_view>
#include <vector>

namespace omega::online {

// Horizon's authenticated loopback transport. After the handoff the original
// SCERT stream is relayed unchanged, including any bytes coalesced with connect.
class UyaGateway {
public:
    UyaGateway(std::uint16_t backend_port, const Sha256Digest& secret) : port_(backend_port), secret_(secret) {}

    bool attach(std::uint32_t conn, std::uint32_t ip, RtSession::UyaHandoff&& handoff, std::uint64_t now) {
        if (peers_.size() >= 128 || handoff.wire.size() > kLimit - kHeaderSize) return false;
        auto [it, added] = peers_.try_emplace(conn);
        if (!added) return false;
        auto& p = it->second;
        if (!p.backend.start_loopback(port_)) {
            peers_.erase(it);
            return false;
        }
        p.ip = ip;
        p.key = handoff.session_key;
        p.pending = std::move(handoff.wire);
        p.last_input = p.started = now;
        return true;
    }

    bool contains(std::uint32_t conn) const { return peers_.contains(conn); }
    bool detach(std::uint32_t conn) { return peers_.erase(conn) != 0; }

    bool queue(std::uint32_t conn, std::span<const std::uint8_t> bytes, std::uint64_t now) {
        auto& p = peers_.at(conn);
        p.last_input = now;
        if (p.header_queued) return p.backend.queue(bytes, kLimit);
        if (bytes.size() > kLimit - kHeaderSize - p.pending.size()) return false;
        p.pending.insert(p.pending.end(), bytes.begin(), bytes.end());
        return true;
    }

    template <typename Log>
    void poll(TcpServer& frontend, std::uint64_t now, Log&& log) {
        for (auto it = peers_.begin(); it != peers_.end();) {
            const auto conn = it->first;
            auto& p = it->second;
            if (p.closing) {
                if (now - p.last_input >= 5000) frontend.abort(conn);
                ++it;
                continue;
            }
            if ((!p.established && now - p.started >= 5000) || now - p.last_input >= 120000) {
                log("UYA gateway: closing a timed-out connection");
                frontend.abort(conn);
                it = peers_.erase(it);
                continue;
            }
            std::vector<std::uint8_t> bytes;
            const bool alive = p.backend.poll(bytes);
            if (!p.header_queued) {
                if (alive && accept_challenge(p, bytes)) {
                    ++it;
                    continue;
                }
                log("UYA gateway: backend handoff failed");
            } else if (frontend.queue_raw(conn, bytes, kLimit)) {
                p.established |= !bytes.empty();
                if (!alive) {
                    if (!p.established) log("UYA gateway: backend closed before SCERT connect completed");
                    if (p.established) {
                        frontend.close(conn);
                        p.closing = true;
                        p.last_input = now;
                        ++it;
                        continue;
                    }
                } else {
                    ++it;
                    continue;
                }
            } else {
                log("UYA gateway: frontend closed or exceeded its send queue limit");
            }
            frontend.abort(conn);
            it = peers_.erase(it);
        }
    }

private:
    static constexpr std::size_t kLimit = 256 * 1024;
    static constexpr std::size_t kHeaderSize = 116;
    struct Peer {
        TcpRawClient backend;
        std::uint32_t ip = 0;
        rtcrypto::Block key{};
        std::array<std::uint8_t, 16> challenge{};
        std::size_t challenge_size = 0;
        std::vector<std::uint8_t> pending;
        std::uint64_t started = 0, last_input = 0;
        bool header_queued = false, established = false, closing = false;
    };

    bool accept_challenge(Peer& p, std::span<const std::uint8_t> bytes) {
        if (bytes.size() > p.challenge.size() - p.challenge_size) return false;
        std::copy(bytes.begin(), bytes.end(), p.challenge.begin() + p.challenge_size);
        p.challenge_size += bytes.size();
        if (p.challenge_size != p.challenge.size()) return true;

        std::array<std::uint8_t, kHeaderSize> header{};
        for (std::size_t i = 0; i < 4; ++i) header[i] = static_cast<std::uint8_t>(p.ip >> (24 - 8 * i));
        const auto nonce = random_bytes(16);
        std::copy(nonce.begin(), nonce.end(), header.begin() + 4);
        constexpr std::string_view key_domain = "OpenMedius-UYA-Key-v1";
        std::vector<std::uint8_t> key_seed(key_domain.begin(), key_domain.end());
        key_seed.insert(key_seed.end(), p.challenge.begin(), p.challenge.end());
        key_seed.insert(key_seed.end(), nonce.begin(), nonce.end());
        key_seed.push_back(0);
        for (std::size_t block = 0; block < 2; ++block) {
            key_seed.back() = static_cast<std::uint8_t>(block);
            const auto mask = hmac_sha256(secret_, key_seed);
            for (std::size_t i = 0; i < mask.size(); ++i)
                header[20 + block * mask.size() + i] = p.key[block * mask.size() + i] ^ mask[i];
        }
        constexpr std::string_view domain = "OpenMedius-UYA-Handoff-v1";
        std::vector<std::uint8_t> signed_bytes(domain.begin(), domain.end());
        signed_bytes.insert(signed_bytes.end(), p.challenge.begin(), p.challenge.end());
        signed_bytes.insert(signed_bytes.end(), header.begin(), header.begin() + 84);
        const auto mac = hmac_sha256(secret_, signed_bytes);
        std::copy(mac.begin(), mac.end(), header.begin() + 84);
        p.header_queued = p.backend.queue(header, kLimit) && p.backend.queue(p.pending, kLimit);
        p.pending.clear();
        p.key.fill(0);
        return p.header_queued;
    }

    std::uint16_t port_;
    const Sha256Digest& secret_;
    std::map<std::uint32_t, Peer> peers_;
};

}  // namespace omega::online
