#pragma once
// Process-isolated per-module supervisor and transparent protocol routers for OpenMedius (`omega_server`).
//
// Architecture:
//   - Front-door supervisor (`worker_isolation=1` or `--supervisor`) holds shared external ingress listeners
//     (DNS :53/udp, NAT :10075/udp, Port :10080, SCE-RT MAS :10075, PSP MLS :10071, UYA DME :10073, PSP DME :10074,
//     PSP SVO :10070/:10072, Outbreak entry :8085/:10127/:9090, Web Admin :10081, Player Portal :10082) and spawns one
//     isolated OS child process (`--module-worker <game_id>`) per active module.
//   - Each worker binds loopback TCP listeners (`127.0.0.1:0`, HAProxy `PROXY TCP4` v1 enabled to preserve real client
//     IPv4) plus its own non-overlapping external UDP ports (SFOS relay/P2P, UYA DME Aux UDP, PSP DME Aux UDP slice,
//     Outbreak JP cnLBS/GS TCP).
//   - Per-module binary override: `<exe_dir>/modules/<game_id>/<exe_name>` is checked on every start/restart before
//     falling back to `<self_exe>`, allowing zero-downtime single-game binary deploys without affecting other games.

#include "online_files.hpp"
#include "online_hash.hpp"
#include "online_protocol.hpp"
#include "online_rt.hpp"
#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_sfco_dme.hpp"
#include "online_sfco_svo.hpp"
#include "online_tcp.hpp"

#ifdef OPENMEDIUS_UMBRELLANET
#include "umbrellanet/app01_gate.hpp"
#include "umbrellanet/crypto.hpp"
#include "umbrellanet/openmedius_adapter.hpp"
#include "umbrellanet/snap_service.hpp"
#include "umbrellanet/world_state.hpp"
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace omega::online::modular {

inline std::uint32_t current_process_id() {
#ifdef _WIN32
    return static_cast<std::uint32_t>(GetCurrentProcessId());
#else
    return static_cast<std::uint32_t>(::getpid());
#endif
}

inline std::filesystem::path resolve_self_executable(const char* argv0) {
#ifdef _WIN32
    wchar_t buf[4096]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 0 && n < std::size(buf)) return std::filesystem::path(buf);
#elif defined(__linux__)
    char buf[4096]{};
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return std::filesystem::path(buf);
    }
#endif
    std::error_code ec;
    if (argv0 && *argv0) {
        const auto p = std::filesystem::weakly_canonical(std::filesystem::path(argv0), ec);
        if (!ec && !p.empty()) return p;
        return std::filesystem::path(argv0);
    }
    return std::filesystem::path("omega_server");
}

inline std::filesystem::path resolve_module_binary(const std::filesystem::path& self_exe, std::string_view game_id) {
    if (self_exe.empty() || game_id.empty()) return self_exe;
    std::error_code ec;
    const auto dir = self_exe.parent_path();
    const auto fname = self_exe.filename();
    const auto candidate = dir / "modules" / std::string(game_id) / fname;
    if (std::filesystem::is_regular_file(candidate, ec) && !ec) return candidate;
#ifdef _WIN32
    const auto alt = dir / "modules" / std::string(game_id) / "omega_server.exe";
#else
    const auto alt = dir / "modules" / std::string(game_id) / "omega_server";
#endif
    if (std::filesystem::is_regular_file(alt, ec) && !ec) return alt;
    return self_exe;
}

inline bool is_placeholder_unimplemented_module(std::string_view id) {
    return id == "socom2" || id == "killzone" || id == "tmho";
}

inline bool is_outbreak_module(std::string_view id) {
    return id == "reobf1" || id == "reobf2";
}

struct WorkerSlotAssignment {
    std::uint32_t slot_index = 0;
    std::uint32_t world_id_base = 1;
    std::uint32_t world_id_max = 3999;
    std::uint32_t channel_id_base = 1;
    std::uint16_t psp_dme_udp_offset = 0;
};

// Assigns deterministic, non-overlapping 16-bit-safe world_id (< 32768), channel_id, and DME UDP port slices.
inline WorkerSlotAssignment slot_for_module(std::string_view game_id, std::uint32_t dynamic_idx = 0) {
    if (game_id == "sfos") return {0, 1, 3999, 1, 0};
    if (game_id == "rcuya") return {1, 4001, 7999, 101, 0};
    if (game_id == "sfco") return {2, 8001, 11999, 201, 0};
    if (game_id == "sfls") return {3, 12001, 15999, 301, 32};
    if (game_id == "sfdm") return {4, 16001, 19999, 401, 64};
    if (game_id == "reobf1") return {5, 20001, 20999, 501, 0};
    if (game_id == "reobf2") return {6, 21001, 21999, 601, 0};
    const std::uint32_t clamped = dynamic_idx % 5u;
    const std::uint32_t wbase = 22001u + clamped * 2000u;
    return {7u + clamped, wbase, wbase + 1998u, 701u + clamped * 100u,
            static_cast<std::uint16_t>(96u + clamped * 32u)};
}

struct AdvertisedPorts {
    std::uint16_t port = 0;
    std::uint16_t original_port = 0;
    std::uint16_t sfco_port = 0;
    std::uint16_t sfco_dme_port = 0;
    std::uint16_t uya_dme_port = 0;
    std::uint16_t svo_http_port = 0;
    std::uint16_t svo_https_port = 0;
    std::uint16_t sfdm_http_port = 0;
    std::uint16_t nat_port = 0;

    std::string encode() const {
        std::ostringstream o;
        o << port << ',' << original_port << ',' << sfco_port << ',' << sfco_dme_port << ','
          << uya_dme_port << ',' << svo_http_port << ',' << svo_https_port << ',' << sfdm_http_port << ','
          << nat_port;
        return o.str();
    }

    static std::optional<AdvertisedPorts> decode(std::string_view text) {
        std::vector<std::uint16_t> vals;
        std::size_t pos = 0;
        while (pos < text.size()) {
            const std::size_t comma = text.find(',', pos);
            const std::string_view part =
                text.substr(pos, comma == std::string_view::npos ? std::string_view::npos : comma - pos);
            std::uint32_t v = 0;
            auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), v);
            if (ec != std::errc{} || ptr != part.data() + part.size() || v > 65535) return std::nullopt;
            vals.push_back(static_cast<std::uint16_t>(v));
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
        if (vals.size() != 8 && vals.size() != 9) return std::nullopt;
        return AdvertisedPorts{vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7],
                               vals.size() >= 9 ? vals[8] : static_cast<std::uint16_t>(0)};
    }
};

struct WorkerReadyInfo {
    std::string module_id;
    std::uint32_t pid = 0;
    std::uint64_t started_at = 0;
    std::uint16_t ctrl_port = 0;
    std::uint16_t port = 0;
    std::uint16_t rt_port = 0;
    std::uint16_t svo_port = 0;
    std::uint16_t dme_port = 0;
    std::uint16_t uya_dme_port = 0;
    std::uint16_t ob_http_port = 0;
    std::uint16_t ob_snap_port = 0;
    std::string binary_path;

    static std::filesystem::path file_path(const std::filesystem::path& data_dir, std::string_view game_id) {
        return data_dir / (".omega_worker_" + std::string(game_id) + ".ready");
    }

    std::string format() const {
        std::ostringstream o;
        o << "module_id=" << module_id << "\n"
          << "pid=" << pid << "\n"
          << "started_at=" << started_at << "\n"
          << "ctrl_port=" << ctrl_port << "\n"
          << "port=" << port << "\n"
          << "rt_port=" << rt_port << "\n"
          << "svo_port=" << svo_port << "\n"
          << "dme_port=" << dme_port << "\n"
          << "uya_dme_port=" << uya_dme_port << "\n"
          << "ob_http_port=" << ob_http_port << "\n"
          << "ob_snap_port=" << ob_snap_port << "\n"
          << "binary_path=" << binary_path << "\n";
        return o.str();
    }

    static std::optional<WorkerReadyInfo> load(const std::filesystem::path& p) {
        std::ifstream in(p, std::ios::binary);
        if (!in) return std::nullopt;
        WorkerReadyInfo r;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string k = line.substr(0, eq);
            const std::string v = line.substr(eq + 1);
            if (k == "module_id") r.module_id = v;
            else if (k == "pid") r.pid = static_cast<std::uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "started_at") r.started_at = std::strtoull(v.c_str(), nullptr, 10);
            else if (k == "ctrl_port") r.ctrl_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "port") r.port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "rt_port") r.rt_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "svo_port") r.svo_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "dme_port") r.dme_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "uya_dme_port") r.uya_dme_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "ob_http_port") r.ob_http_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "ob_snap_port") r.ob_snap_port = static_cast<std::uint16_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "binary_path") r.binary_path = v;
        }
        if (r.module_id.empty() || r.ctrl_port == 0 || r.pid == 0) return std::nullopt;
        return r;
    }
};

// Minimal loopback HTTP control client/server between supervisor and `--module-worker` processes.
inline std::optional<std::vector<std::uint8_t>> worker_control_call(std::uint16_t port, std::string_view secret,
                                                                    std::string_view method, std::string_view path,
                                                                    std::string_view body = {}, int timeout_ms = 600) {
    if (port == 0 || secret.empty()) return std::nullopt;
    std::ostringstream req;
    req << method << ' ' << path << " HTTP/1.0\r\n"
        << "Host: 127.0.0.1:" << port << "\r\n"
        << "X-Worker-Secret: " << secret << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    const auto raw = tcp_exchange(0x7f000001u, port, req.str(), timeout_ms);
    if (!raw) return std::nullopt;
    const auto hdr_end = raw->find("\r\n\r\n");
    if (hdr_end == std::string::npos) return std::nullopt;
    const std::string_view status_line(raw->data(), raw->find("\r\n"));
    if (status_line.find(" 200 ") == std::string_view::npos) return std::nullopt;
    return std::vector<std::uint8_t>(raw->begin() + static_cast<std::ptrdiff_t>(hdr_end + 4), raw->end());
}

class WorkerControlServer {
public:
    using SnapshotFn = std::function<std::vector<std::uint8_t>()>;
    using CommandFn = std::function<std::string(std::string_view)>;
    using ReloadFn = std::function<void()>;
    using ShutdownFn = std::function<void()>;

    bool start(std::string secret, SnapshotFn on_snapshot, CommandFn on_command, ReloadFn on_reload,
               ShutdownFn on_shutdown, std::string* error) {
        secret_ = std::move(secret);
        on_snapshot_ = std::move(on_snapshot);
        on_command_ = std::move(on_command);
        on_reload_ = std::move(on_reload);
        on_shutdown_ = std::move(on_shutdown);
        if (!tcp_.listen(0x7f000001u, 0, error)) return false;
        events_.connected = [this](std::uint32_t id, std::uint32_t ip) {
            if ((ip >> 24) != 127 || conns_.size() >= 32) return tcp_.abort(id);
            conns_.emplace(id, ConnState{});
        };
        events_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) { on_raw(id, bytes); };
        events_.disconnected = [this](std::uint32_t id) { conns_.erase(id); };
        return true;
    }

    std::uint16_t port() const { return tcp_.port(); }
    void poll() { tcp_.poll(0, events_); }

private:
    struct ConnState {
        std::string buf;
    };

    void send_reply(std::uint32_t id, int code, const char* status, const char* ctype,
                    std::span<const std::uint8_t> body) {
        std::ostringstream hdr;
        hdr << "HTTP/1.0 " << code << ' ' << status << "\r\n"
            << "Content-Type: " << ctype << "\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n";
        const std::string hs = hdr.str();
        std::vector<std::uint8_t> out(hs.begin(), hs.end());
        out.insert(out.end(), body.begin(), body.end());
        tcp_.send(id, std::move(out));
        tcp_.close(id);
    }

    void on_raw(std::uint32_t id, std::span<const std::uint8_t> bytes) {
        auto it = conns_.find(id);
        if (it == conns_.end()) return;
        it->second.buf.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (it->second.buf.size() > 131072) {
            conns_.erase(it);
            return tcp_.abort(id);
        }
        const auto hdr_end = it->second.buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;
        const std::string_view hdr(it->second.buf.data(), hdr_end);
        std::size_t content_len = 0;
        std::string got_secret;
        std::size_t line_pos = hdr.find("\r\n");
        const std::string_view req_line = hdr.substr(0, line_pos);
        while (line_pos != std::string_view::npos) {
            const std::size_t next = hdr.find("\r\n", line_pos + 2);
            const std::string_view hl =
                hdr.substr(line_pos + 2, next == std::string_view::npos ? std::string_view::npos : next - (line_pos + 2));
            const auto colon = hl.find(':');
            if (colon != std::string_view::npos) {
                std::string k(hl.substr(0, colon));
                for (char& ch : k) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                std::string_view v = hl.substr(colon + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                if (k == "content-length") content_len = static_cast<std::size_t>(std::strtoull(std::string(v).c_str(), nullptr, 10));
                else if (k == "x-worker-secret") got_secret = std::string(v);
            }
            line_pos = next;
        }
        if (content_len > 65536) {
            conns_.erase(it);
            return tcp_.abort(id);
        }
        if (it->second.buf.size() < hdr_end + 4 + content_len) return;
        const std::string body = it->second.buf.substr(hdr_end + 4, content_len);
        const std::string req_copy(req_line);
        conns_.erase(it);

        if (secret_.empty() || got_secret != secret_) {
            return send_reply(id, 403, "Forbidden", "text/plain", {});
        }
        const auto sp1 = req_copy.find(' ');
        const auto sp2 = sp1 == std::string::npos ? std::string::npos : req_copy.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            return send_reply(id, 400, "Bad Request", "text/plain", {});
        }
        const std::string_view method(req_copy.data(), sp1);
        const std::string_view path(req_copy.data() + sp1 + 1, sp2 - sp1 - 1);
        if (method == "GET" && path == "/worker/snapshot" && on_snapshot_) {
            const auto snap = on_snapshot_();
            return send_reply(id, 200, "OK", "application/octet-stream", snap);
        }
        if (method == "POST" && path == "/worker/command" && on_command_) {
            const std::string out = on_command_(body);
            return send_reply(id, 200, "OK", "text/plain; charset=utf-8",
                              {reinterpret_cast<const std::uint8_t*>(out.data()), out.size()});
        }
        if (method == "POST" && path == "/worker/reload_policy" && on_reload_) {
            on_reload_();
            const char ok[] = "ok";
            return send_reply(id, 200, "OK", "text/plain", {reinterpret_cast<const std::uint8_t*>(ok), 2});
        }
        if (method == "POST" && path == "/worker/shutdown" && on_shutdown_) {
            on_shutdown_();
            const char ok[] = "stopping";
            return send_reply(id, 200, "OK", "text/plain", {reinterpret_cast<const std::uint8_t*>(ok), 8});
        }
        send_reply(id, 404, "Not Found", "text/plain", {});
    }

    std::string secret_;
    SnapshotFn on_snapshot_;
    CommandFn on_command_;
    ReloadFn on_reload_;
    ShutdownFn on_shutdown_;
    TcpServer tcp_;
    TcpServer::Events events_;
    std::map<std::uint32_t, ConnState> conns_;
};

// Cross-platform OS child process wrapper for isolated module workers.
class ChildWorkerProcess {
public:
    ChildWorkerProcess() = default;
    ~ChildWorkerProcess() { terminate_now(); }
    ChildWorkerProcess(const ChildWorkerProcess&) = delete;
    ChildWorkerProcess& operator=(const ChildWorkerProcess&) = delete;

    bool spawn(const std::filesystem::path& exe, const std::vector<std::string>& args,
               const std::filesystem::path& working_dir, std::string_view worker_secret, std::string* error) {
        terminate_now();
#ifdef _WIN32
        auto quote_w = [](const std::wstring& s) -> std::wstring {
            if (!s.empty() && s.find_first_of(L" \t\"") == std::wstring::npos) return s;
            std::wstring q = L"\"";
            std::size_t backslashes = 0;
            for (wchar_t ch : s) {
                if (ch == L'\\') {
                    ++backslashes;
                } else if (ch == L'"') {
                    q.append(backslashes * 2 + 1, L'\\');
                    q.push_back(L'"');
                    backslashes = 0;
                } else {
                    q.append(backslashes, L'\\');
                    backslashes = 0;
                    q.push_back(ch);
                }
            }
            q.append(backslashes * 2, L'\\');
            q.push_back(L'"');
            return q;
        };
        auto to_wide = [](std::string_view sv) -> std::wstring {
            if (sv.empty()) return {};
            const int len = MultiByteToWideChar(CP_UTF8, 0, sv.data(), static_cast<int>(sv.size()), nullptr, 0);
            std::wstring out(static_cast<std::size_t>(std::max(0, len)), L'\0');
            if (len > 0) MultiByteToWideChar(CP_UTF8, 0, sv.data(), static_cast<int>(sv.size()), out.data(), len);
            return out;
        };

        std::wstring cmdline = quote_w(exe.wstring());
        for (const auto& a : args) {
            cmdline.push_back(L' ');
            cmdline += quote_w(to_wide(a));
        }

        std::vector<wchar_t> env_block;
        if (LPWCH raw_env = GetEnvironmentStringsW()) {
            const wchar_t* cur = raw_env;
            while (*cur) {
                const std::wstring entry(cur);
                cur += entry.size() + 1;
                if (_wcsnicmp(entry.c_str(), L"OMEGA_WORKER_SECRET=", 20) == 0) continue;
                env_block.insert(env_block.end(), entry.begin(), entry.end());
                env_block.push_back(L'\0');
            }
            FreeEnvironmentStringsW(raw_env);
        }
        const std::wstring sec_entry = L"OMEGA_WORKER_SECRET=" + to_wide(worker_secret);
        env_block.insert(env_block.end(), sec_entry.begin(), sec_entry.end());
        env_block.push_back(L'\0');
        env_block.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        const std::wstring wdir = working_dir.empty() ? std::wstring{} : working_dir.wstring();
        const BOOL ok = CreateProcessW(exe.wstring().c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                                       CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, env_block.data(),
                                       wdir.empty() ? nullptr : wdir.c_str(), &si, &pi);
        if (!ok) {
            if (error) *error = "CreateProcessW failed (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        CloseHandle(pi.hThread);
        handle_ = pi.hProcess;
        pid_ = static_cast<std::uint32_t>(pi.dwProcessId);
        return true;
#else
        const pid_t child = ::fork();
        if (child < 0) {
            if (error) *error = "fork() failed";
            return false;
        }
        if (child == 0) {
            if (!working_dir.empty()) {
                if (::chdir(working_dir.c_str()) != 0) _exit(127);
            }
            ::setenv("OMEGA_WORKER_SECRET", std::string(worker_secret).c_str(), 1);
            const std::string exe_s = exe.string();
            std::vector<std::string> argv_store;
            argv_store.reserve(args.size() + 1);
            argv_store.push_back(exe_s);
            for (const auto& a : args) argv_store.push_back(a);
            std::vector<char*> c_argv;
            c_argv.reserve(argv_store.size() + 1);
            for (auto& s : argv_store) c_argv.push_back(s.data());
            c_argv.push_back(nullptr);
            ::execv(exe_s.c_str(), c_argv.data());
            _exit(127);
        }
        pid_ = static_cast<std::uint32_t>(child);
        running_ = true;
        return true;
#endif
    }

    bool alive() {
#ifdef _WIN32
        if (!handle_) return false;
        const DWORD wait = WaitForSingleObject(handle_, 0);
        if (wait == WAIT_TIMEOUT) return true;
        CloseHandle(handle_);
        handle_ = nullptr;
        pid_ = 0;
        return false;
#else
        if (!running_ || pid_ == 0) return false;
        int status = 0;
        const pid_t r = ::waitpid(static_cast<pid_t>(pid_), &status, WNOHANG);
        if (r == 0) return true;
        running_ = false;
        pid_ = 0;
        return false;
#endif
    }

    void stop_graceful(std::uint16_t ctrl_port, std::string_view secret, int timeout_ms = 2500) {
        if (!alive()) return;
        if (ctrl_port != 0 && !secret.empty()) {
            (void)worker_control_call(ctrl_port, secret, "POST", "/worker/shutdown", {}, 300);
        }
#ifndef _WIN32
        if (pid_ != 0) (void)::kill(static_cast<pid_t>(pid_), SIGTERM);
#endif
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (alive() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        terminate_now();
    }

    void terminate_now() {
#ifdef _WIN32
        if (handle_) {
            if (WaitForSingleObject(handle_, 0) == WAIT_TIMEOUT) {
                (void)TerminateProcess(handle_, 1);
                (void)WaitForSingleObject(handle_, 1000);
            }
            CloseHandle(handle_);
            handle_ = nullptr;
        }
        pid_ = 0;
#else
        if (running_ && pid_ != 0) {
            int status = 0;
            if (::waitpid(static_cast<pid_t>(pid_), &status, WNOHANG) == 0) {
                (void)::kill(static_cast<pid_t>(pid_), SIGKILL);
                (void)::waitpid(static_cast<pid_t>(pid_), &status, 0);
            }
        }
        running_ = false;
        pid_ = 0;
#endif
    }

    std::uint32_t pid() const { return pid_; }

private:
#ifdef _WIN32
    HANDLE handle_ = nullptr;
#else
    bool running_ = false;
#endif
    std::uint32_t pid_ = 0;
};

inline std::string format_proxy_v1_line(std::uint32_t peer_ip, std::uint16_t dst_port) {
    return "PROXY TCP4 " + ipv4_text(peer_ip) + " 127.0.0.1 50000 " + std::to_string(dst_port) + "\r\n";
}

// Port TCP ingress router (`:10080`): routes `omega_server admin` CLI sessions (`cap::Admin` without `cap::Relay`)
// to the local supervisor `OmegaServer` while splicing game Port sessions (`PROXY TCP4 ...`) to the `sfos` worker.
class PortOrAdminFrontRouter {
public:
    using TargetPortFn = std::function<std::uint16_t()>;
    using LocalFrameFn = std::function<void(std::uint32_t conn, std::uint32_t peer_ip, bool first, const Frame& f)>;
    using LocalDisconnectFn = std::function<void(std::uint32_t conn)>;

    bool start(std::uint32_t bind_ip, std::uint16_t port, bool behind_tls, TargetPortFn target_fn,
               LocalFrameFn local_frame, LocalDisconnectFn local_disc, std::string* error) {
        target_fn_ = std::move(target_fn);
        local_frame_ = std::move(local_frame);
        local_disc_ = std::move(local_disc);
        tcp_.expect_proxy_line(behind_tls);
        if (!tcp_.listen(behind_tls ? 0x7f000001u : bind_ip, port, error)) return false;
        dst_port_ = tcp_.port();
        events_.connected = [this](std::uint32_t id, std::uint32_t peer_ip) {
            if (peers_.size() >= 512) return tcp_.close(id);
            auto p = std::make_unique<Peer>();
            p->peer_ip = peer_ip;
            peers_.emplace(id, std::move(p));
        };
        events_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) { on_raw(id, bytes); };
        events_.disconnected = [this](std::uint32_t id) {
            const auto it = peers_.find(id);
            if (it == peers_.end()) return;
            const bool was_local = (it->second->mode == Mode::LocalAdmin);
            peers_.erase(it);
            if (was_local && local_disc_) local_disc_(id);
        };
        return true;
    }

    void set_local_handlers(LocalFrameFn local_frame, LocalDisconnectFn local_disc) {
        local_frame_ = std::move(local_frame);
        local_disc_ = std::move(local_disc);
    }
    std::uint16_t port() const { return dst_port_; }
    std::uint64_t last_wait_us() const { return tcp_.last_wait_us(); }
    std::size_t connection_count() const { return tcp_.connection_count(); }
    void send_local(std::uint32_t conn, std::vector<std::uint8_t> bytes) { tcp_.send(conn, std::move(bytes)); }
    void close_local(std::uint32_t conn) { tcp_.close(conn); }

    void poll(int timeout_ms) {
        tcp_.poll(timeout_ms, events_);
        std::vector<std::uint8_t> rx;
        for (auto it = peers_.begin(); it != peers_.end();) {
            if (it->second->mode != Mode::Spliced) {
                ++it;
                continue;
            }
            rx.clear();
            const bool alive = it->second->backend.poll(rx);
            if (!rx.empty() && !tcp_.queue_raw(it->first, rx, kQueueLimit)) {
                const std::uint32_t cid = it->first;
                it = peers_.erase(it);
                tcp_.abort(cid);
                continue;
            }
            if (!alive) {
                const std::uint32_t cid = it->first;
                it = peers_.erase(it);
                tcp_.close(cid);
                continue;
            }
            ++it;
        }
    }

private:
    static constexpr std::size_t kQueueLimit = 512 * 1024;
    enum class Mode { Undecided, LocalAdmin, Spliced };
    struct Peer {
        std::uint32_t peer_ip = 0;
        Mode mode = Mode::Undecided;
        FrameReader reader;
        std::vector<std::uint8_t> raw_buf;
        TcpRawClient backend;
    };

    void on_raw(std::uint32_t id, std::span<const std::uint8_t> bytes) {
        auto it = peers_.find(id);
        if (it == peers_.end()) return;
        Peer& p = *it->second;
        if (p.mode == Mode::Spliced) {
            if (!p.backend.queue(bytes, kQueueLimit)) {
                peers_.erase(it);
                tcp_.abort(id);
            }
            return;
        }
        if (p.mode == Mode::LocalAdmin) {
            p.reader.feed(bytes);
            while (auto f = p.reader.next()) {
                if (local_frame_) local_frame_(id, p.peer_ip, false, *f);
                if (!peers_.contains(id)) return;
            }
            if (p.reader.bad()) {
                peers_.erase(it);
                tcp_.close(id);
            }
            return;
        }

        p.raw_buf.insert(p.raw_buf.end(), bytes.begin(), bytes.end());
        if (p.raw_buf.size() > 65536) {
            peers_.erase(it);
            return tcp_.close(id);
        }
        p.reader.feed(bytes);
        if (p.reader.bad()) {
            peers_.erase(it);
            return tcp_.close(id);
        }
        auto first = p.reader.next();
        if (!first) return;
        bool is_admin_cli = false;
        if (first->type == ext::Hello) {
            if (const auto h = decode_hello(first->body)) {
                is_admin_cli = ((h->caps & cap::Admin) != 0 && (h->caps & cap::Relay) == 0);
            }
        }
        if (is_admin_cli) {
            p.mode = Mode::LocalAdmin;
            p.raw_buf.clear();
            if (local_frame_) local_frame_(id, p.peer_ip, true, *first);
            while (peers_.contains(id)) {
                auto nxt = p.reader.next();
                if (!nxt) break;
                if (local_frame_) local_frame_(id, p.peer_ip, false, *nxt);
            }
            return;
        }
        const std::uint16_t backend_port = target_fn_ ? target_fn_() : 0;
        if (backend_port == 0 || !p.backend.start_loopback(backend_port)) {
            peers_.erase(it);
            return tcp_.close(id);
        }
        const std::string hdr = format_proxy_v1_line(p.peer_ip, dst_port_);
        if (!p.backend.queue({reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()}, kQueueLimit) ||
            !p.backend.queue(p.raw_buf, kQueueLimit)) {
            peers_.erase(it);
            return tcp_.abort(id);
        }
        p.raw_buf.clear();
        p.mode = Mode::Spliced;
    }

    TcpServer tcp_;
    TcpServer::Events events_;
    std::uint16_t dst_port_ = 0;
    TargetPortFn target_fn_;
    LocalFrameFn local_frame_;
    LocalDisconnectFn local_disc_;
    std::map<std::uint32_t, std::unique_ptr<Peer>> peers_;
};

// Direct raw TCP splice router (e.g. `:10073` -> `rcuya` UYA DME listener).
class DirectTcpSpliceRouter {
public:
    using TargetPortFn = std::function<std::uint16_t()>;

    bool start(std::uint32_t bind_ip, std::uint16_t port, TargetPortFn target_fn, std::string* error) {
        target_fn_ = std::move(target_fn);
        if (!tcp_.listen(bind_ip, port, error)) return false;
        dst_port_ = tcp_.port();
        events_.connected = [this](std::uint32_t id, std::uint32_t peer_ip) {
            const std::uint16_t backend_port = target_fn_ ? target_fn_() : 0;
            if (backend_port == 0 || sessions_.size() >= 512) return tcp_.close(id);
            auto sess = std::make_unique<Session>();
            if (!sess->backend.start_loopback(backend_port)) return tcp_.close(id);
            const std::string hdr = format_proxy_v1_line(peer_ip, dst_port_);
            if (!sess->backend.queue({reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()}, kQueueLimit)) {
                return tcp_.close(id);
            }
            sessions_.emplace(id, std::move(sess));
        };
        events_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) {
            const auto it = sessions_.find(id);
            if (it == sessions_.end()) return;
            if (!it->second->backend.queue(bytes, kQueueLimit)) {
                sessions_.erase(it);
                tcp_.abort(id);
            }
        };
        events_.disconnected = [this](std::uint32_t id) { sessions_.erase(id); };
        return true;
    }

    std::uint16_t port() const { return dst_port_; }
    bool has_active_sessions() const { return !sessions_.empty(); }

    void poll(int timeout_ms = 0) {
        tcp_.poll(timeout_ms, events_);
        std::vector<std::uint8_t> rx;
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            rx.clear();
            const bool alive = it->second->backend.poll(rx);
            if (!rx.empty() && !tcp_.queue_raw(it->first, rx, kQueueLimit)) {
                const std::uint32_t cid = it->first;
                it = sessions_.erase(it);
                tcp_.abort(cid);
                continue;
            }
            if (!alive) {
                const std::uint32_t cid = it->first;
                it = sessions_.erase(it);
                tcp_.close(cid);
                continue;
            }
            ++it;
        }
    }

private:
    static constexpr std::size_t kQueueLimit = 512 * 1024;
    struct Session {
        TcpRawClient backend;
    };
    TcpServer tcp_;
    TcpServer::Events events_;
    std::uint16_t dst_port_ = 0;
    TargetPortFn target_fn_;
    std::map<std::uint32_t, std::unique_ptr<Session>> sessions_;
};

// SCE-RT TCP ingress router (`:10075` MAS, `:10071` PSP MLS, `:10074` PSP DME):
// Inspects the initial handshake up to `ClientConnect` (`0x00`/`0x80` or `0x15`/`0x95`) to extract `app_id`,
// resolves `app_id -> worker loopback port`, replays buffered handshake bytes with `OMEGA_RC1 <rc_key> <skip_tx>`,
// and splices raw TCP bidirectionally from that point onward.
class RtInspectSpliceRouter {
public:
    using ResolveAppPortFn = std::function<std::uint16_t(std::int32_t app_id)>;

    bool start(std::uint32_t bind_ip, std::uint16_t port, bool is_dme,
               std::shared_ptr<const rtcrypto::RsaKey> rt_key,
               std::vector<std::shared_ptr<const rtcrypto::RsaKey>> sfco_keys,
               ResolveAppPortFn resolve_fn, std::string* error) {
        is_dme_ = is_dme;
        rt_key_ = std::move(rt_key);
        sfco_keys_ = std::move(sfco_keys);
        resolve_fn_ = std::move(resolve_fn);
        if (!tcp_.listen(bind_ip, port, error)) return false;
        dst_port_ = tcp_.port();
        events_.connected = [this](std::uint32_t id, std::uint32_t peer_ip) {
            if (sessions_.size() >= 512) return tcp_.close(id);
            auto s = std::make_unique<Session>();
            s->peer_ip = peer_ip;
            s->started = Clock::now();
            sessions_.emplace(id, std::move(s));
        };
        events_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) { on_raw(id, bytes); };
        events_.disconnected = [this](std::uint32_t id) { sessions_.erase(id); };
        return true;
    }

    std::uint16_t port() const { return dst_port_; }
    bool has_active_sessions() const { return !sessions_.empty(); }

    void poll(int timeout_ms = 0) {
        tcp_.poll(timeout_ms, events_);
        const auto now = Clock::now();
        std::vector<std::uint8_t> rx;
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            Session& s = *it->second;
            if (!s.spliced) {
                if (now - s.started > std::chrono::seconds(15)) {
                    const std::uint32_t cid = it->first;
                    it = sessions_.erase(it);
                    tcp_.close(cid);
                    continue;
                }
                ++it;
                continue;
            }
            rx.clear();
            const bool alive = s.backend.poll(rx);
            if (!rx.empty() && !tcp_.queue_raw(it->first, rx, kQueueLimit)) {
                const std::uint32_t cid = it->first;
                it = sessions_.erase(it);
                tcp_.abort(cid);
                continue;
            }
            if (!alive) {
                const std::uint32_t cid = it->first;
                it = sessions_.erase(it);
                tcp_.close(cid);
                continue;
            }
            ++it;
        }
    }

private:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kQueueLimit = 512 * 1024;

    struct Session {
        std::uint32_t peer_ip = 0;
        Clock::time_point started;
        bool spliced = false;
        bool hello = false;
        bool secure = false;
        bool has_rc = false;
        std::shared_ptr<const rtcrypto::RsaKey> active_rsa;
        rtcrypto::Block rc_key{};
        std::size_t sent_handshake_bytes = 0;
        std::vector<std::uint8_t> raw_log;
        std::vector<std::uint8_t> parse_buf;
        TcpRawClient backend;
    };

    static std::uint16_t u16_le(std::span<const std::uint8_t> b, std::size_t o) {
        return static_cast<std::uint16_t>(b[o] | (static_cast<std::uint16_t>(b[o + 1]) << 8));
    }

    std::shared_ptr<const rtcrypto::RsaKey> pick_cert_key(std::span<const std::uint8_t> cert_bytes) const {
        if (!cert_bytes.empty()) {
            if (const auto mod = rtcrypto::extract_der_rsa512_modulus(cert_bytes)) {
                for (const auto& k : sfco_keys_) {
                    if (k && k->n == *mod) return k;
                }
                if (rt_key_ && rt_key_->n == *mod) return rt_key_;
            }
        }
        if (!sfco_keys_.empty()) return sfco_keys_.front();
        return rt_key_;
    }

    bool decrypt_frame(Session& s, std::uint8_t type, std::span<const std::uint8_t> raw,
                       std::vector<std::uint8_t>& plain) const {
        if ((type & rtmsg::kEncrypted) == 0 || raw.empty()) {
            plain.assign(raw.begin(), raw.end());
            return true;
        }
        if (raw.size() < 4) return false;
        const std::uint32_t h = raw[0] | (static_cast<std::uint32_t>(raw[1]) << 8) |
                                (static_cast<std::uint32_t>(raw[2]) << 16) |
                                (static_cast<std::uint32_t>(raw[3]) << 24);
        const std::uint8_t ctx = rtcrypto::hash_context(h);
        if (!rtcrypto::hash_present(h)) {
            plain.assign(raw.begin() + 4, raw.end());
            return true;
        }
        if (ctx == rtcrypto::kCtxRsa) {
            if (raw.size() != 4 + rtcrypto::kBlock) return false;
            auto try_rsa = [&](const std::shared_ptr<const rtcrypto::RsaKey>& key) -> bool {
                if (!key) return false;
                plain.assign(raw.begin() + 4, raw.end());
                rtcrypto::rsa_decrypt(*key, plain);
                if (rtcrypto::rt_hash(plain, ctx) != h) {
                    rtcrypto::Block b{};
                    std::copy(plain.begin(), plain.end(), b.begin());
                    b = rtcrypto::add_mod_2_512(b, key->n);
                    std::copy(b.begin(), b.end(), plain.begin());
                }
                return rtcrypto::rt_hash(plain, ctx) == h;
            };
            const auto pref = s.hello ? s.active_rsa : rt_key_;
            if (pref && try_rsa(pref)) {
                s.active_rsa = pref;
                return true;
            }
            for (const auto& k : sfco_keys_) {
                if (k && k != pref && try_rsa(k)) {
                    s.active_rsa = k;
                    return true;
                }
            }
            if (rt_key_ && rt_key_ != pref && try_rsa(rt_key_)) {
                s.active_rsa = rt_key_;
                return true;
            }
            return false;
        }
        if ((ctx == rtcrypto::kCtxClientSession || ctx == rtcrypto::kCtxServerSession || ctx == 2 || ctx == 1) &&
            s.secure) {
            plain.assign(raw.begin() + 4, raw.end());
            rtcrypto::rc_decrypt(s.rc_key, h, plain);
            return rtcrypto::rt_hash(plain, ctx) == h;
        }
        return false;
    }

    void on_raw(std::uint32_t id, std::span<const std::uint8_t> bytes) {
        auto it = sessions_.find(id);
        if (it == sessions_.end()) return;
        Session& s = *it->second;
        if (s.spliced) {
            if (!s.backend.queue(bytes, kQueueLimit)) {
                sessions_.erase(it);
                tcp_.abort(id);
            }
            return;
        }
        s.raw_log.insert(s.raw_log.end(), bytes.begin(), bytes.end());
        s.parse_buf.insert(s.parse_buf.end(), bytes.begin(), bytes.end());
        if (s.raw_log.size() > 16384) {
            sessions_.erase(it);
            return tcp_.close(id);
        }

        while (s.parse_buf.size() >= 3) {
            const std::uint8_t type = s.parse_buf[0];
            const std::uint16_t len = u16_le(s.parse_buf, 1);
            const std::size_t wire_len = len + (((type & rtmsg::kEncrypted) && len != 0) ? 4u : 0u);
            if (len > 8192) {
                sessions_.erase(it);
                return tcp_.close(id);
            }
            if (s.parse_buf.size() < 3 + wire_len) return;
            std::vector<std::uint8_t> raw(s.parse_buf.begin() + 3,
                                          s.parse_buf.begin() + static_cast<std::ptrdiff_t>(3 + wire_len));
            s.parse_buf.erase(s.parse_buf.begin(), s.parse_buf.begin() + static_cast<std::ptrdiff_t>(3 + wire_len));

            std::vector<std::uint8_t> plain;
            if (!decrypt_frame(s, type, raw, plain)) {
                sessions_.erase(it);
                return tcp_.close(id);
            }
            const std::uint8_t base = static_cast<std::uint8_t>(type & 0x7f);
            if (base == rtmsg::ClientHello) {
                ExtReader hello(plain);
                const auto ver_count = hello.u16();
                std::uint16_t neg_ver = 0;
                bool has_113 = false, has_211 = false;
                if (ver_count >= 1 && ver_count <= 8) {
                    for (unsigned i = 0; i < ver_count && hello.ok(); ++i) {
                        const auto v = hello.u16();
                        if (v == 113) has_113 = true;
                        else if (v == 111 || v == 110 || v == 109) has_211 = true;
                    }
                }
                if (has_113) neg_ver = 113;
                else if (has_211) neg_ver = 111;

                const auto count = hello.u16();
                bool level_one = false;
                bool unenc_211 = false;
                std::vector<std::uint8_t> cert_bytes;
                if (neg_ver == 111 && count == 1 && hello.ok() && plain.size() == 2u + ver_count * 2u + 4u) {
                    if (hello.u16() == 0) {
                        level_one = true;
                        unenc_211 = true;
                    }
                } else if (count >= 1 && count <= 8) {
                    for (unsigned i = 0; i < count && hello.ok(); ++i) {
                        if (hello.u16() == 1) level_one = true;
                    }
                    const auto csz = hello.u16();
                    if (csz <= 4096) {
                        for (unsigned i = 0; i < csz && hello.ok(); ++i) cert_bytes.push_back(hello.u8());
                    } else {
                        level_one = false;
                    }
                    if (neg_ver == 113 || !hello.at_end()) {
                        const auto prev = hello.u32();
                        if (prev) {
                            for (int i = 0; i < 16; ++i) (void)hello.u8();
                        }
                    }
                }
                auto chosen = pick_cert_key(cert_bytes);
                if (type != base || s.hello || s.secure || (!chosen && !unenc_211) || neg_ver == 0 || !level_one ||
                    !hello.ok() || !hello.at_end()) {
                    sessions_.erase(it);
                    return tcp_.close(id);
                }
                s.hello = true;
                s.active_rsa = std::move(chosen);
                auto reply = rt_message(rtmsg::ServerHello, ExtWriter().u16(neg_ver).u16(1).bytes());
                s.sent_handshake_bytes += reply.size();
                tcp_.send(id, std::move(reply));
                continue;
            }
            if (base == rtmsg::ClientCryptKeyPublic) {
                if (s.secure || (type & rtmsg::kEncrypted) == 0 || plain.size() < rtcrypto::kBlock) {
                    sessions_.erase(it);
                    return tcp_.close(id);
                }
                rtcrypto::Block client_pub{};
                std::copy_n(plain.begin(), rtcrypto::kBlock, client_pub.begin());
                if ((client_pub[0] & 1) == 0) {
                    sessions_.erase(it);
                    return tcp_.close(id);
                }
                const auto rnd = random_bytes(rtcrypto::kBlock);
                std::copy(rnd.begin(), rnd.end(), s.rc_key.begin());
                // Clear top byte so rc_key < 2^504 < any 512-bit RSA modulus cleanly in both RtSession & SfcoDmeServer.
                s.rc_key[rtcrypto::kBlock - 1] = 0;
                s.has_rc = true;
                rtcrypto::Block block = s.rc_key;
                const std::uint32_t h = rtcrypto::rt_hash(block, rtcrypto::kCtxRsa);
                rtcrypto::rsa_encrypt17(client_pub, block);
                std::vector<std::uint8_t> out(3 + 4 + rtcrypto::kBlock);
                out[0] = static_cast<std::uint8_t>(0x13 | rtmsg::kEncrypted);
                out[1] = static_cast<std::uint8_t>(rtcrypto::kBlock);
                out[2] = 0;
                out[3] = static_cast<std::uint8_t>(h);
                out[4] = static_cast<std::uint8_t>(h >> 8);
                out[5] = static_cast<std::uint8_t>(h >> 16);
                out[6] = static_cast<std::uint8_t>(h >> 24);
                std::copy(block.begin(), block.end(), out.begin() + 7);
                s.sent_handshake_bytes += out.size();
                tcp_.send(id, std::move(out));
                s.secure = true;
                continue;
            }
            if (base == rtmsg::ClientConnectTcp || base == 0x15) {
                std::int32_t app_id = 0;
                if (s.hello || is_dme_) {
                    if (plain.size() != 72 && plain.size() != 89 && plain.size() != 106) {
                        sessions_.erase(it);
                        return tcp_.close(id);
                    }
                    app_id = get_i32(plain, 4);
                } else {
                    if (plain.size() < 9 + rtcrypto::kBlock) {
                        sessions_.erase(it);
                        return tcp_.close(id);
                    }
                    app_id = get_i32(plain, 5);
                }
                const std::uint16_t backend_port = resolve_fn_ ? resolve_fn_(app_id) : 0;
                if (backend_port == 0 || !s.backend.start_loopback(backend_port)) {
                    sessions_.erase(it);
                    return tcp_.close(id);
                }
                std::string hdr = format_proxy_v1_line(s.peer_ip, dst_port_);
                if (s.has_rc || s.sent_handshake_bytes > 0) {
                    hdr += "OMEGA_RC1 " + to_hex(s.rc_key) + " " + std::to_string(s.sent_handshake_bytes) + "\r\n";
                }
                if (!s.backend.queue({reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()}, kQueueLimit) ||
                    !s.backend.queue(s.raw_log, kQueueLimit)) {
                    sessions_.erase(it);
                    return tcp_.abort(id);
                }
                s.raw_log.clear();
                s.parse_buf.clear();
                s.spliced = true;
                return;
            }
            sessions_.erase(it);
            return tcp_.close(id);
        }
    }

    bool is_dme_ = false;
    std::shared_ptr<const rtcrypto::RsaKey> rt_key_;
    std::vector<std::shared_ptr<const rtcrypto::RsaKey>> sfco_keys_;
    ResolveAppPortFn resolve_fn_;
    TcpServer tcp_;
    TcpServer::Events events_;
    std::uint16_t dst_port_ = 0;
    std::map<std::uint32_t, std::unique_ptr<Session>> sessions_;
};

// PSP SVO HTTP (`:10070` / Dark Mirror HTTP) & SSL 3.0 HTTPS (`:10072`) front-door router.
class SvoFrontRouter {
public:
    using ResolveSvoPortFn = std::function<std::uint16_t(const SfcoHttpRequest& req, std::uint32_t peer_ip)>;

    bool start(std::uint32_t bind_ip, std::uint16_t http_port, std::uint16_t sfdm_http_port,
               std::uint16_t https_port, std::optional<rtcrypto::SfcoCertKey> tls_identity,
               ResolveSvoPortFn resolve_fn, std::string* error) {
        resolve_fn_ = std::move(resolve_fn);
        tls_identity_ = std::move(tls_identity);
        if (!http_tcp_.listen(bind_ip, http_port, error)) return false;
        http_port_ = http_tcp_.port();
        if (sfdm_http_port > 0 && sfdm_http_port != http_port_) {
            std::string ign;
            if (sfdm_tcp_.listen(bind_ip, sfdm_http_port, &ign)) {
                sfdm_port_ = sfdm_tcp_.port();
                sfdm_open_ = true;
            }
        } else if (sfdm_http_port == http_port_ && http_port_ > 0) {
            sfdm_port_ = http_port_;
            sfdm_open_ = true;
        }
        if (https_port > 0 && tls_identity_ && !tls_identity_->cert.empty() && tls_identity_->key.has_private()) {
            std::string ign;
            if (https_tcp_.listen(bind_ip, https_port, &ign) || https_tcp_.listen(bind_ip, 0, &ign)) {
                https_port_ = https_tcp_.port();
                https_open_ = true;
            }
        }

        auto make_http_ev = [this](TcpServer& srv, std::map<std::uint32_t, std::unique_ptr<HttpSession>>& map,
                                   std::uint16_t port_num) {
            TcpServer::Events ev;
            ev.connected = [&srv, &map, port_num](std::uint32_t id, std::uint32_t ip) {
                if (map.size() >= 64) return srv.close(id);
                auto s = std::make_unique<HttpSession>();
                s->peer_ip = ip;
                s->dst_port = port_num;
                s->started = Clock::now();
                map.emplace(id, std::move(s));
            };
            ev.raw = [this, &srv, &map](std::uint32_t id, std::span<const std::uint8_t> bytes) {
                auto it = map.find(id);
                if (it == map.end()) return;
                HttpSession& s = *it->second;
                if (s.dispatched) return;
                s.raw_req.insert(s.raw_req.end(), bytes.begin(), bytes.end());
                const auto st = s.reader.feed(bytes);
                if (st == SfcoHttpReader::State::Incomplete) return;
                if (st == SfcoHttpReader::State::Error) {
                    const auto rep = SfcoHttpReply::text(s.reader.error_status(), "text/xml", "<XML/>").serialize();
                    srv.send(id, rep);
                    map.erase(it);
                    return srv.close(id);
                }
                const std::uint16_t backend_port = resolve_fn_ ? resolve_fn_(s.reader.request(), s.peer_ip) : 0;
                if (backend_port == 0 || !s.backend.start_loopback(backend_port)) {
                    const auto rep = SfcoHttpReply::text(503, "text/svml", "<SVML/>").serialize();
                    srv.send(id, rep);
                    map.erase(it);
                    return srv.close(id);
                }
                const std::string hdr = format_proxy_v1_line(s.peer_ip, s.dst_port);
                if (!s.backend.queue({reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()}, kQueueLimit) ||
                    !s.backend.queue(s.raw_req, kQueueLimit)) {
                    map.erase(it);
                    return srv.close(id);
                }
                s.raw_req.clear();
                s.dispatched = true;
                std::vector<std::uint8_t> rx;
                for (int step = 0; step < 20; ++step) {
                    rx.clear();
                    const bool alive = s.backend.poll(rx);
                    if (!rx.empty()) srv.send(id, rx);
                    if (!alive) {
                        map.erase(it);
                        return srv.close(id);
                    }
                    if (!rx.empty()) continue;
                    std::this_thread::sleep_for(std::chrono::microseconds(150));
                }
            };
            ev.disconnected = [&map](std::uint32_t id) { map.erase(id); };
            return ev;
        };

        http_ev_ = make_http_ev(http_tcp_, http_sessions_, http_port_);
        if (sfdm_open_ && sfdm_port_ != http_port_) {
            sfdm_ev_ = make_http_ev(sfdm_tcp_, sfdm_sessions_, sfdm_port_);
        }
        if (https_open_) {
            https_ev_.connected = [this](std::uint32_t id, std::uint32_t ip) {
                if (!tls_identity_ || https_sessions_.size() >= 64) return https_tcp_.close(id);
                auto s = std::make_unique<HttpsSession>(ip, tls_identity_->cert, tls_identity_->key, https_port_);
                https_sessions_.emplace(id, std::move(s));
            };
            https_ev_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) {
                auto it = https_sessions_.find(id);
                if (it == https_sessions_.end()) return;
                HttpsSession& s = *it->second;
                auto out = s.ssl.feed(bytes);
                if (!out.to_client.empty()) https_tcp_.send(id, std::move(out.to_client));
                if (out.error) {
                    https_sessions_.erase(it);
                    return https_tcp_.close(id);
                }
                if (!out.app_plain.empty() && !s.dispatched) {
                    s.plain_req.insert(s.plain_req.end(), out.app_plain.begin(), out.app_plain.end());
                    const auto st = s.reader.feed(out.app_plain);
                    if (st == SfcoHttpReader::State::Error) {
                        auto rep = SfcoHttpReply::text(s.reader.error_status(), "text/xml", "<XML/>").serialize();
                        https_tcp_.send(id, s.ssl.send_app_and_close(rep));
                        https_sessions_.erase(it);
                        return https_tcp_.close(id);
                    }
                    if (st == SfcoHttpReader::State::Complete) {
                        const std::uint16_t backend_port =
                            resolve_fn_ ? resolve_fn_(s.reader.request(), s.peer_ip) : 0;
                        if (backend_port == 0 || !s.backend.start_loopback(backend_port)) {
                            auto rep = SfcoHttpReply::text(503, "text/xml", "<XML/>").serialize();
                            https_tcp_.send(id, s.ssl.send_app_and_close(rep));
                            https_sessions_.erase(it);
                            return https_tcp_.close(id);
                        }
                        const std::string hdr = format_proxy_v1_line(s.peer_ip, s.dst_port);
                        if (!s.backend.queue({reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()},
                                             kQueueLimit) ||
                            !s.backend.queue(s.plain_req, kQueueLimit)) {
                            https_sessions_.erase(it);
                            return https_tcp_.close(id);
                        }
                        s.plain_req.clear();
                        s.dispatched = true;
                        std::vector<std::uint8_t> rx;
                        for (int step = 0; step < 20; ++step) {
                            rx.clear();
                            const bool alive = s.backend.poll(rx);
                            if (!rx.empty()) s.resp_buf.insert(s.resp_buf.end(), rx.begin(), rx.end());
                            if (!alive) {
                                if (!s.resp_buf.empty()) {
                                    https_tcp_.send(id, s.ssl.send_app_and_close(s.resp_buf));
                                }
                                https_sessions_.erase(it);
                                return https_tcp_.close(id);
                            }
                            if (!rx.empty()) continue;
                            std::this_thread::sleep_for(std::chrono::microseconds(150));
                        }
                    }
                }
                if (out.closed && !s.dispatched) {
                    https_sessions_.erase(it);
                    https_tcp_.close(id);
                }
            };
            https_ev_.disconnected = [this](std::uint32_t id) { https_sessions_.erase(id); };
        }
        return true;
    }

    std::uint16_t http_port() const { return http_port_; }
    std::uint16_t sfdm_http_port() const { return sfdm_open_ ? sfdm_port_ : 0; }
    std::uint16_t https_port() const { return https_open_ ? https_port_ : 0; }
    bool has_active_connections() const {
        return !http_sessions_.empty() || !sfdm_sessions_.empty() || !https_sessions_.empty();
    }

    void poll(int timeout_ms = 0) {
        http_tcp_.poll(timeout_ms, http_ev_);
        if (sfdm_open_ && sfdm_port_ != http_port_) sfdm_tcp_.poll(0, sfdm_ev_);
        if (https_open_) https_tcp_.poll(0, https_ev_);

        const auto now = Clock::now();
        auto pump_http = [&](TcpServer& srv, std::map<std::uint32_t, std::unique_ptr<HttpSession>>& map) {
            std::vector<std::uint8_t> rx;
            for (auto it = map.begin(); it != map.end();) {
                HttpSession& s = *it->second;
                if (now - s.started > std::chrono::seconds(15)) {
                    const std::uint32_t cid = it->first;
                    it = map.erase(it);
                    srv.close(cid);
                    continue;
                }
                if (s.dispatched) {
                    rx.clear();
                    const bool alive = s.backend.poll(rx);
                    if (!rx.empty()) srv.send(it->first, rx);
                    if (!alive) {
                        const std::uint32_t cid = it->first;
                        it = map.erase(it);
                        srv.close(cid);
                        continue;
                    }
                }
                ++it;
            }
        };
        pump_http(http_tcp_, http_sessions_);
        if (sfdm_open_ && sfdm_port_ != http_port_) pump_http(sfdm_tcp_, sfdm_sessions_);

        if (https_open_) {
            std::vector<std::uint8_t> rx;
            for (auto it = https_sessions_.begin(); it != https_sessions_.end();) {
                HttpsSession& s = *it->second;
                if (now - s.started > std::chrono::seconds(15)) {
                    const std::uint32_t cid = it->first;
                    it = https_sessions_.erase(it);
                    https_tcp_.close(cid);
                    continue;
                }
                if (s.dispatched) {
                    rx.clear();
                    const bool alive = s.backend.poll(rx);
                    if (!rx.empty()) s.resp_buf.insert(s.resp_buf.end(), rx.begin(), rx.end());
                    if (!alive) {
                        const std::uint32_t cid = it->first;
                        if (!s.resp_buf.empty()) {
                            https_tcp_.send(cid, s.ssl.send_app_and_close(s.resp_buf));
                        }
                        it = https_sessions_.erase(it);
                        https_tcp_.close(cid);
                        continue;
                    }
                }
                ++it;
            }
        }
    }

private:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kQueueLimit = 256 * 1024;

    struct HttpSession {
        std::uint32_t peer_ip = 0;
        std::uint16_t dst_port = 0;
        Clock::time_point started;
        SfcoHttpReader reader;
        std::vector<std::uint8_t> raw_req;
        bool dispatched = false;
        TcpRawClient backend;
    };

    struct HttpsSession {
        std::uint32_t peer_ip = 0;
        SfcoSsl3Session ssl;
        SfcoHttpReader reader;
        std::uint16_t dst_port = 0;
        Clock::time_point started = Clock::now();
        std::vector<std::uint8_t> plain_req;
        std::vector<std::uint8_t> resp_buf;
        bool dispatched = false;
        TcpRawClient backend;

        HttpsSession(std::uint32_t ip, std::vector<std::uint8_t> cert, rtcrypto::RsaKey key, std::uint16_t port)
            : peer_ip(ip), ssl(std::move(cert), std::move(key)), dst_port(port) {}
    };

    ResolveSvoPortFn resolve_fn_;
    std::optional<rtcrypto::SfcoCertKey> tls_identity_;
    TcpServer http_tcp_;
    TcpServer sfdm_tcp_;
    TcpServer https_tcp_;
    TcpServer::Events http_ev_;
    TcpServer::Events sfdm_ev_;
    TcpServer::Events https_ev_;
    std::uint16_t http_port_ = 0;
    std::uint16_t sfdm_port_ = 0;
    std::uint16_t https_port_ = 0;
    bool sfdm_open_ = false;
    bool https_open_ = false;
    std::map<std::uint32_t, std::unique_ptr<HttpSession>> http_sessions_;
    std::map<std::uint32_t, std::unique_ptr<HttpSession>> sfdm_sessions_;
    std::map<std::uint32_t, std::unique_ptr<HttpsSession>> https_sessions_;
};

#ifdef OPENMEDIUS_UMBRELLANET
// Resident Evil Outbreak (`reobf1` & `reobf2`) shared ingress router (`:10127` app01, `:8085` HTTP, `:8445` HTTPS,
// `:9090/udp` SNAP). Routes File 1 vs File 2 traffic to independent `reobf1` and `reobf2` worker processes while
// rewriting SNAP UDP port fields back to `:9090` so zero new external firewall ports are needed.
class OutbreakFrontRouter {
public:
    using WorkerPortsFn = std::function<std::pair<std::uint16_t, std::uint16_t>(std::string_view mod_id)>;
    using OnlineCountFn =
        std::function<std::optional<std::uint32_t>(umbrellanet::GameTitle game, std::uint16_t plaza_id)>;
    using AdminTokenFn = std::function<std::string()>;

    bool start(std::uint32_t bind_ip, const std::string& public_ip, std::uint16_t http_port,
               std::uint16_t https_port, std::string_view tls_cert, std::string_view tls_key,
               std::uint16_t app01_port, std::uint16_t snap_port, const ServerConfig& cfg,
               WorkerPortsFn ports_fn, std::function<void(const std::string&)> log_fn, std::string* error,
               OnlineCountFn count_fn = {}, AdminTokenFn token_fn = {}) {
        bind_ip_ = bind_ip;
        worker_ip_ = bind_ip ? bind_ip : 0x7f000001u;
        ports_fn_ = std::move(ports_fn);
        count_fn_ = std::move(count_fn);
        token_fn_ = std::move(token_fn);
        log_fn_ = std::move(log_fn);
        umbrellanet::ServerOptions opts;
        opts.bind_ip = ipv4_text(bind_ip);
        opts.public_ip = public_ip;
        opts.f1_top_infor = cfg.outbreak_f1_motd;
        opts.f2_top_infor = cfg.outbreak_f2_motd;
        gate_opts_ = opts;
        gate_opts_.online_count_override_callback =
            [this](umbrellanet::GameTitle game, std::uint16_t plaza_id) -> std::optional<std::uint32_t> {
                if (!count_fn_) return std::nullopt;
                return count_fn_(game, plaza_id);
            };
        gate_opts_.app01_match_result_callback = [this](const umbrellanet::MatchClearRecord& rec) {
            const std::string_view mod_id =
                (rec.game == umbrellanet::GameTitle::File2) ? "reobf2" : "reobf1";
            const auto [w_http, w_snap] =
                ports_fn_ ? ports_fn_(mod_id) : std::pair<std::uint16_t, std::uint16_t>{0, 0};
            (void)w_snap;
            if (w_http == 0) return;
            const std::string json = umbrellanet::WorldState::match_record_to_json(rec);
            const std::string tok = token_fn_ ? token_fn_() : std::string{};
            std::ostringstream req;
            req << "POST /api/admin/match-result HTTP/1.0\r\n"
                << "Host: " << ipv4_text(worker_ip_) << ":" << w_http << "\r\n"
                << "Content-Type: application/json\r\n";
            if (!tok.empty()) req << "X-Admin-Token: " << tok << "\r\n";
            req << "Content-Length: " << json.size() << "\r\n"
                << "Connection: close\r\n\r\n"
                << json;
            (void)tcp_exchange(worker_ip_, w_http, req.str(), 150);
        };
        gate_opts_.app01_file_override_callback =
            [this](umbrellanet::GameTitle game, std::string_view raw_path) -> std::optional<std::string> {
                std::string_view p = raw_path;
                if (p.starts_with("lbs://lbs/")) p.remove_prefix(10u);
                else if (p.starts_with("lbs://")) p.remove_prefix(6u);
                while (!p.empty() && p.front() == '/') p.remove_prefix(1u);
                if (p.starts_with("lbs/")) p.remove_prefix(4u);

                if (p.find("TOP_INFOR") != std::string_view::npos) return std::nullopt;
                if (p.find("DATABASE") == std::string_view::npos && p.find("RANK_") == std::string_view::npos &&
                    p.find("NETBIO") == std::string_view::npos) {
                    return std::nullopt;
                }
                if (!(p.starts_with("01/") || p.starts_with("04/") || p.starts_with("06/"))) {
                    return std::nullopt;
                }
                for (char ch : p) {
                    const auto u = static_cast<unsigned char>(ch);
                    if (u <= 0x20u || u >= 0x7fu) return std::nullopt;
                }
                const std::string_view mod_id =
                    (game == umbrellanet::GameTitle::File2 || p.starts_with("04/") || p.starts_with("06/"))
                        ? "reobf2"
                        : "reobf1";
                const auto [w_http, w_snap] =
                    ports_fn_ ? ports_fn_(mod_id) : std::pair<std::uint16_t, std::uint16_t>{0, 0};
                (void)w_snap;
                if (w_http == 0) return std::nullopt;

                std::ostringstream req;
                req << "GET /lbs/" << p << " HTTP/1.0\r\n"
                    << "Host: " << ipv4_text(worker_ip_) << ":" << w_http << "\r\n"
                    << "Connection: close\r\n\r\n";
                const auto raw = tcp_exchange(worker_ip_, w_http, req.str(), 200);
                if (!raw) return std::nullopt;
                const auto hdr_end = raw->find("\r\n\r\n");
                if (hdr_end == std::string::npos) return std::nullopt;
                const std::string_view hdr(raw->data(), hdr_end);
                const std::string_view status_line = hdr.substr(0, hdr.find("\r\n"));
                if (status_line.find(" 200 ") == std::string_view::npos) return std::nullopt;
                std::size_t expected_len = 0;
                bool has_cl = false;
                std::size_t lp = hdr.find("\r\n");
                while (lp != std::string_view::npos) {
                    const std::size_t nxt = hdr.find("\r\n", lp + 2);
                    const std::string_view hl =
                        hdr.substr(lp + 2, nxt == std::string_view::npos ? std::string_view::npos : nxt - (lp + 2));
                    if (const auto col = hl.find(':'); col != std::string_view::npos) {
                        std::string k(hl.substr(0, col));
                        for (char& ch : k) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                        if (k == "content-length") {
                            std::string_view v = hl.substr(col + 1);
                            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                            expected_len = static_cast<std::size_t>(std::strtoull(std::string(v).c_str(), nullptr, 10));
                            has_cl = true;
                        }
                    }
                    lp = nxt;
                }
                const std::size_t body_off = hdr_end + 4;
                const std::size_t avail = raw->size() - body_off;
                if (has_cl) {
                    if (avail < expected_len) return std::nullopt;
                    return std::string(raw->data() + body_off, expected_len);
                }
                return std::string(raw->data() + body_off, avail);
            };
        app01_ = std::make_unique<umbrellanet::App01Gate>(gate_opts_, gate_world_, log_fn_);
        if (app01_port > 0 && !app01_->start(bind_ip, app01_port, error)) {
            app01_.reset();
            return false;
        }
        if (http_port > 0) {
            if (!http_tcp_.listen(bind_ip, http_port, error)) return false;
            http_open_ = true;
            http_ev_.connected = [this](std::uint32_t id, std::uint32_t ip) {
                if (http_conns_.size() >= 64) return http_tcp_.close(id);
                auto c = std::make_unique<HttpConn>();
                c->peer_ip = ip;
                c->started = Clock::now();
                http_conns_.emplace(id, std::move(c));
            };
            http_ev_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) {
                on_http_raw(id, false, bytes);
            };
            http_ev_.disconnected = [this](std::uint32_t id) { http_conns_.erase(id); };
        }
        if (https_port > 0) {
            if (!tls_cert.empty() && !tls_key.empty()) {
                std::string ign_tls;
                (void)tls_ctx_.load_pem_or_der_files(tls_cert, tls_key, &ign_tls);
            }
            std::string ign;
            if (https_tcp_.listen(bind_ip, https_port, &ign)) {
                https_open_ = true;
                https_ev_.connected = [this](std::uint32_t id, std::uint32_t ip) {
                    if (https_conns_.size() >= 64) return https_tcp_.close(id);
                    auto c = std::make_unique<HttpConn>();
                    c->peer_ip = ip;
                    c->started = Clock::now();
                    c->tls = std::make_unique<umbrellanet::TlsServerSession>(tls_ctx_);
                    https_conns_.emplace(id, std::move(c));
                };
                https_ev_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) {
                    on_http_raw(id, true, bytes);
                };
                https_ev_.disconnected = [this](std::uint32_t id) { https_conns_.erase(id); };
            }
        }
        if (snap_port > 0) {
            if (!snap_udp_.open(bind_ip, snap_port, error)) return false;
            snap_port_ = snap_udp_.port();
        }
        return true;
    }

    void update_motds(std::string f1, std::string f2) {
        gate_opts_.f1_top_infor = std::move(f1);
        gate_opts_.f2_top_infor = std::move(f2);
    }

    std::uint16_t http_port() const { return http_open_ ? http_tcp_.port() : 0; }
    std::uint16_t https_port() const { return https_open_ ? https_tcp_.port() : 0; }
    std::uint16_t app01_port() const { return app01_ ? app01_->port() : 0; }
    std::uint16_t snap_port() const { return snap_udp_.is_open() ? snap_port_ : 0; }

    void poll() {
        if (app01_) app01_->poll(0);
        if (http_open_) http_tcp_.poll(0, http_ev_);
        if (https_open_) https_tcp_.poll(0, https_ev_);
        const auto now = Clock::now();
        auto pump_conns = [&](TcpServer& srv, std::map<std::uint32_t, std::unique_ptr<HttpConn>>& map, bool is_tls) {
            std::vector<std::uint8_t> rx;
            for (auto it = map.begin(); it != map.end();) {
                HttpConn& c = *it->second;
                if (now - c.started > std::chrono::seconds(15)) {
                    const std::uint32_t cid = it->first;
                    it = map.erase(it);
                    srv.close(cid);
                    continue;
                }
                if (c.dispatched) {
                    if (c.mirror) {
                        std::vector<std::uint8_t> ign;
                        if (!c.mirror->poll(ign)) c.mirror.reset();
                    }
                    rx.clear();
                    const bool alive = c.primary.poll(rx);
                    if (!rx.empty()) {
                        if (is_tls) c.tls_resp.insert(c.tls_resp.end(), rx.begin(), rx.end());
                        else srv.send(it->first, rx);
                    }
                    if (!alive) {
                        const std::uint32_t cid = it->first;
                        if (is_tls && c.tls && !c.tls_resp.empty()) {
                            srv.send(cid, c.tls->encrypt_application_data(c.tls_resp, true));
                        }
                        it = map.erase(it);
                        srv.close(cid);
                        continue;
                    }
                }
                ++it;
            }
        };
        if (http_open_) pump_conns(http_tcp_, http_conns_, false);
        if (https_open_) pump_conns(https_tcp_, https_conns_, true);
        if (snap_udp_.is_open()) poll_snap();
    }

private:
    using Clock = std::chrono::steady_clock;

    struct HttpConn {
        std::uint32_t peer_ip = 0;
        Clock::time_point started;
        std::unique_ptr<umbrellanet::TlsServerSession> tls;
        std::string buf;
        std::vector<std::uint8_t> tls_resp;
        bool dispatched = false;
        TcpRawClient primary;
        std::unique_ptr<TcpRawClient> mirror;
    };

    struct SnapPeer {
        std::uint32_t client_ip = 0;
        std::uint16_t client_port = 0;
        std::string module_id;
        UdpSocket proxy_sock;
        Clock::time_point last_seen;
    };

    void on_http_raw(std::uint32_t id, bool is_tls, std::span<const std::uint8_t> bytes) {
        auto& map = is_tls ? https_conns_ : http_conns_;
        TcpServer& srv = is_tls ? https_tcp_ : http_tcp_;
        auto it = map.find(id);
        if (it == map.end()) return;
        HttpConn& c = *it->second;
        if (is_tls && c.tls) {
            std::vector<std::uint8_t> out_wire;
            std::vector<std::uint8_t> out_plain;
            const bool ok = c.tls->on_encrypted_bytes(bytes, out_wire, out_plain);
            if (!out_wire.empty()) srv.send(id, std::move(out_wire));
            if (!ok) {
                map.erase(it);
                return srv.close(id);
            }
            if (out_plain.empty()) {
                if (c.tls->peer_closed() && !c.dispatched) {
                    map.erase(it);
                    srv.close(id);
                }
                return;
            }
            if (!c.dispatched) {
                c.buf.append(reinterpret_cast<const char*>(out_plain.data()), out_plain.size());
            }
        } else {
            if (c.dispatched) return;
            c.buf.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        }
        if (c.dispatched) return;
        if (c.buf.size() > 65536) {
            map.erase(it);
            return srv.close(id);
        }
        const auto hdr_end = c.buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;
        std::size_t content_len = 0;
        const std::string_view hdr(c.buf.data(), hdr_end);
        const std::string_view req_line = hdr.substr(0, hdr.find("\r\n"));
        std::size_t lp = hdr.find("\r\n");
        while (lp != std::string_view::npos) {
            const std::size_t nxt = hdr.find("\r\n", lp + 2);
            const std::string_view hl =
                hdr.substr(lp + 2, nxt == std::string_view::npos ? std::string_view::npos : nxt - (lp + 2));
            const auto col = hl.find(':');
            if (col != std::string_view::npos) {
                std::string k(hl.substr(0, col));
                for (char& ch : k) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (k == "content-length") {
                    std::string_view v = hl.substr(col + 1);
                    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                    content_len = static_cast<std::size_t>(std::strtoull(std::string(v).c_str(), nullptr, 10));
                }
            }
            lp = nxt;
        }
        if (c.buf.size() < hdr_end + 4 + content_len) return;

        const auto sp1 = req_line.find(' ');
        const auto sp2 = sp1 == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp1 + 1);
        const std::string_view path =
            (sp1 != std::string_view::npos && sp2 != std::string_view::npos)
                ? req_line.substr(sp1 + 1, sp2 - sp1 - 1)
                : std::string_view("/");

        const auto [f1_http, f1_snap] = ports_fn_ ? ports_fn_("reobf1") : std::pair<std::uint16_t, std::uint16_t>{0, 0};
        const auto [f2_http, f2_snap] = ports_fn_ ? ports_fn_("reobf2") : std::pair<std::uint16_t, std::uint16_t>{0, 0};
        (void)f1_snap;
        (void)f2_snap;

        std::uint16_t target_port = 0;
        std::uint16_t mirror_port = 0;
        if (path.starts_with("/00000010/") || path.starts_with("/lbs/04/") || path.starts_with("/lbs/06/") ||
            path.find("/rankings/f2") != std::string_view::npos) {
            target_port = f2_http;
        } else if (path.starts_with("/00000002/") || path.starts_with("/lbs/01/") ||
                   path.find("/rankings/f1") != std::string_view::npos) {
            target_port = f1_http;
        } else {
            target_port = f1_http ? f1_http : f2_http;
            if (req_line.starts_with("POST ") && f1_http != 0 && f2_http != 0) mirror_port = f2_http;
        }

        if (target_port == 0 || !c.primary.start_connect(worker_ip_, target_port)) {
            const char resp[] = "HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            const std::span<const std::uint8_t> rb(reinterpret_cast<const std::uint8_t*>(resp), sizeof(resp) - 1);
            if (is_tls && c.tls) srv.send(id, c.tls->encrypt_application_data(rb, true));
            else srv.send(id, std::vector<std::uint8_t>(rb.begin(), rb.end()));
            map.erase(it);
            return srv.close(id);
        }
        const std::span<const std::uint8_t> raw_bytes(reinterpret_cast<const std::uint8_t*>(c.buf.data()), c.buf.size());
        if (!c.primary.queue(raw_bytes, 131072)) {
            map.erase(it);
            return srv.close(id);
        }
        if (mirror_port != 0) {
            c.mirror = std::make_unique<TcpRawClient>();
            if (!c.mirror->start_connect(worker_ip_, mirror_port) || !c.mirror->queue(raw_bytes, 131072)) {
                c.mirror.reset();
            }
        }
        c.buf.clear();
        c.dispatched = true;
    }

    static std::string classify_snap_game(std::span<const std::uint8_t> dgram) {
        const auto pkts = umbrellanet::SnapService::parse_datagram(dgram);
        if (!pkts || pkts->empty()) return "reobf1";
        for (const auto& pkt : *pkts) {
            // AuthRequest (0x2C) or TicketLogin (0x01)
            if (pkt.cmd == 0x2Cu && pkt.payload.size() >= 0x28u) {
                std::string user(reinterpret_cast<const char*>(pkt.payload.data()),
                                 strnlen(reinterpret_cast<const char*>(pkt.payload.data()), 40u));
                std::uint32_t sku = umbrellanet::read_u32_be(pkt.payload.data() + 0x24u);
                if ((sku & 0xFE00u) != 0xCA00u && pkt.payload.size() >= 0x68u) {
                    sku = umbrellanet::read_u32_be(pkt.payload.data() + 0x64u);
                }
                const std::uint32_t masked = sku & 0xFEFEu;
                if (masked == 0xCA18u || masked == 0xCAF2u || user.find("@cee-auth") != std::string::npos) {
                    return "reobf2";
                }
                return "reobf1";
            }
            if (pkt.cmd == 0x01u && pkt.payload.size() >= 0x24u) {
                const std::uint32_t sku = umbrellanet::read_u32_be(pkt.payload.data() + 0x20u) & 0xFEFEu;
                if (sku == 0xCA18u || sku == 0xCAF2u) return "reobf2";
            }
        }
        return "reobf1";
    }

    void rewrite_snap_reply_ports(std::vector<std::uint8_t>& dgram) const {
        auto pkts = umbrellanet::SnapService::parse_datagram(dgram);
        if (!pkts || pkts->empty()) return;
        bool modified = false;
        for (auto& pkt : *pkts) {
            if (pkt.cmd == 0x40u && pkt.payload.size() == 0x118u) {
                umbrellanet::Blowfish bf("SNAP-SWAN");
                bf.decrypt_ecb(pkt.payload);
                umbrellanet::write_u32_be(pkt.payload.data(), snap_port_);
                bf.encrypt_ecb(pkt.payload);
                modified = true;
            } else if (pkt.cmd == 0x2Du && pkt.payload.size() == 0x140u) {
                umbrellanet::Blowfish bf("SNAP-SWAN");
                bf.decrypt_ecb(pkt.payload);
                umbrellanet::write_u32_be(pkt.payload.data() + 0x2Cu, snap_port_);
                umbrellanet::write_u32_be(pkt.payload.data() + 0x30u, snap_port_);
                bf.encrypt_ecb(pkt.payload);
                modified = true;
            } else if ((pkt.cmd == 0x2Eu || pkt.cmd == 0x31u || pkt.cmd == 0x29u) && pkt.payload.size() >= 4u) {
                umbrellanet::write_u32_be(pkt.payload.data(), snap_port_);
                modified = true;
            }
        }
        if (modified) dgram = umbrellanet::SnapService::serialize_datagram(*pkts);
    }

    static bool has_snap_auth_request(std::span<const std::uint8_t> dgram) {
        const auto pkts = umbrellanet::SnapService::parse_datagram(dgram);
        if (!pkts) return false;
        for (const auto& pkt : *pkts) {
            if (pkt.cmd == 0x2Cu) return true;
        }
        return false;
    }

    void poll_snap() {
        const auto now = Clock::now();
        for (int n = 0; n < 256; ++n) {
            auto d = snap_udp_.receive();
            if (!d) break;
            const std::uint64_t key = (static_cast<std::uint64_t>(d->ip) << 16) | d->port;
            auto it = snap_peers_.find(key);
            if (it == snap_peers_.end()) {
                if (snap_peers_.size() >= 256) continue;
                const std::string mod = classify_snap_game(d->bytes);
                const auto [ob_http, ob_snap] =
                    ports_fn_ ? ports_fn_(mod) : std::pair<std::uint16_t, std::uint16_t>{0, 0};
                (void)ob_http;
                if (ob_snap == 0) continue;
                auto peer = std::make_unique<SnapPeer>();
                peer->client_ip = d->ip;
                peer->client_port = d->port;
                peer->module_id = mod;
                std::string ign;
                if (!peer->proxy_sock.open(bind_ip_, 0, &ign)) continue;
                it = snap_peers_.emplace(key, std::move(peer)).first;
            } else if (has_snap_auth_request(d->bytes)) {
                it->second->module_id = classify_snap_game(d->bytes);
            }
            it->second->last_seen = now;
            const auto [ob_http, ob_snap] =
                ports_fn_ ? ports_fn_(it->second->module_id) : std::pair<std::uint16_t, std::uint16_t>{0, 0};
            (void)ob_http;
            if (ob_snap != 0) {
                it->second->proxy_sock.send_to(worker_ip_, ob_snap, d->bytes);
            }
        }
        for (auto it = snap_peers_.begin(); it != snap_peers_.end();) {
            SnapPeer& p = *it->second;
            while (auto back = p.proxy_sock.receive()) {
                rewrite_snap_reply_ports(back->bytes);
                snap_udp_.send_to(p.client_ip, p.client_port, back->bytes);
                p.last_seen = now;
            }
            if (now - p.last_seen > std::chrono::seconds(180)) {
                it = snap_peers_.erase(it);
                continue;
            }
            ++it;
        }
    }

    std::uint32_t bind_ip_ = 0;
    std::uint32_t worker_ip_ = 0x7f000001u;
    WorkerPortsFn ports_fn_;
    OnlineCountFn count_fn_;
    AdminTokenFn token_fn_;
    std::function<void(const std::string&)> log_fn_;
    umbrellanet::ServerOptions gate_opts_;
    umbrellanet::WorldState gate_world_;
    std::unique_ptr<umbrellanet::App01Gate> app01_;
    umbrellanet::TlsServerContext tls_ctx_;
    TcpServer http_tcp_;
    TcpServer https_tcp_;
    TcpServer::Events http_ev_;
    TcpServer::Events https_ev_;
    bool http_open_ = false;
    bool https_open_ = false;
    std::map<std::uint32_t, std::unique_ptr<HttpConn>> http_conns_;
    std::map<std::uint32_t, std::unique_ptr<HttpConn>> https_conns_;
    UdpSocket snap_udp_;
    std::uint16_t snap_port_ = 0;
    std::map<std::uint64_t, std::unique_ptr<SnapPeer>> snap_peers_;
};
#endif

// Coordinates all isolated per-module worker processes for the front-door supervisor.
class ModuleSupervisor {
public:
    using LogFn = std::function<void(const std::string&)>;
    using ClockFn = std::function<std::uint64_t()>;

    ModuleSupervisor(std::filesystem::path self_exe, std::filesystem::path data_dir,
                     std::vector<std::string> base_args, AdvertisedPorts adv_ports, LogFn log, ClockFn clock)
        : self_exe_(std::move(self_exe)),
          data_dir_(std::move(data_dir)),
          base_args_(std::move(base_args)),
          adv_ports_(adv_ports),
          secret_(to_hex(random_bytes(32))),
          log_(std::move(log)),
          clock_(std::move(clock)) {}

    ~ModuleSupervisor() { stop_all(); }

    void sync_desired_modules(const std::vector<ServerConfig::GameModuleConfig>& modules) {
        std::uint32_t dyn_idx = 0;
        for (const auto& gm : modules) {
            if (gm.id.empty() || is_placeholder_unimplemented_module(gm.id)) continue;
#ifndef OPENMEDIUS_UMBRELLANET
            if (is_outbreak_module(gm.id)) continue;
#endif
            auto& entry = workers_[gm.id];
            if (entry.module_id.empty()) {
                entry.module_id = gm.id;
                if (gm.id != "sfos" && gm.id != "rcuya" && gm.id != "sfco" && gm.id != "sfls" &&
                    gm.id != "sfdm" && gm.id != "reobf1" && gm.id != "reobf2") {
                    entry.dynamic_idx = dyn_idx++;
                }
            }
            const bool want_running =
                (gm.status != "disabled" && gm.pool_mode == "local" && !entry.manually_stopped);
            if (want_running && !entry.proc.alive() && !entry.stopping) {
                start_worker_entry(entry);
            } else if (!want_running && entry.proc.alive() && !entry.stopping) {
                entry.pending_restart = false;
                initiate_stop(entry);
            }
        }
    }

    std::string start_module(std::string_view game_id) {
        auto it = workers_.find(std::string(game_id));
        if (it == workers_.end()) {
            const auto dyn = static_cast<std::uint32_t>(workers_.size());
            auto& entry = workers_[std::string(game_id)];
            entry.module_id = std::string(game_id);
            entry.dynamic_idx = dyn;
            it = workers_.find(std::string(game_id));
        }
        WorkerEntry& w = it->second;
        w.manually_stopped = false;
        w.crash_backoff_until = {};
        if (w.stopping) {
            w.pending_restart = true;
            return "starting worker for game module " + std::string(game_id) + " as soon as previous process exits";
        }
        if (w.proc.alive()) {
            return "game module " + std::string(game_id) + " worker is already running (pid " +
                   std::to_string(w.proc.pid()) + ")";
        }
        if (!start_worker_entry(w)) {
            return "gamemodule: failed to start worker for '" + std::string(game_id) + "'";
        }
        return "started worker for game module " + std::string(game_id) + " (pid " +
               std::to_string(w.proc.pid()) + ")";
    }

    std::string stop_module(std::string_view game_id) {
        auto it = workers_.find(std::string(game_id));
        if (it == workers_.end()) return "gamemodule: no worker for '" + std::string(game_id) + "'";
        WorkerEntry& w = it->second;
        w.manually_stopped = true;
        w.pending_restart = false;
        w.crash_backoff_until = {};
        const std::uint32_t old_pid = w.proc.pid();
        initiate_stop(w);
        return "stopping worker for game module " + std::string(game_id) +
               (old_pid ? (" (pid " + std::to_string(old_pid) + ")") : "");
    }

    std::string restart_module(std::string_view game_id) {
        auto it = workers_.find(std::string(game_id));
        if (it == workers_.end()) return start_module(game_id);
        WorkerEntry& w = it->second;
        const std::uint32_t old_pid = w.proc.pid();
        w.manually_stopped = false;
        w.crash_backoff_until = {};
        ++w.restarts;
        const auto next_bin = resolve_module_binary(self_exe_, w.module_id);
        if (!w.proc.alive()) {
            w.stopping = false;
            w.pending_restart = false;
            if (!start_worker_entry(w)) {
                return "gamemodule: failed to restart worker for '" + std::string(game_id) + "'";
            }
            return "restarted worker for game module " + std::string(game_id) + " (pid " +
                   std::to_string(w.proc.pid()) + ", binary " + w.binary_path.filename().string() + ")";
        }
        w.pending_restart = true;
        initiate_stop(w);
        return "restarting worker for game module " + std::string(game_id) + " (replacing pid " +
               std::to_string(old_pid) + " with " + next_bin.string() + ")";
    }

    std::optional<std::string> send_command(std::string_view game_id, std::string_view cmd) {
        const auto it = workers_.find(std::string(game_id));
        if (it == workers_.end() || it->second.stopping || !it->second.ready || it->second.ready->ctrl_port == 0) {
            return std::nullopt;
        }
        const auto resp =
            worker_control_call(it->second.ready->ctrl_port, secret_, "POST", "/worker/command", cmd, 1500);
        if (!resp) return std::nullopt;
        return std::string(resp->begin(), resp->end());
    }

    void broadcast_command(std::string_view cmd) {
        for (auto& [id, w] : workers_) {
            (void)id;
            if (!w.stopping && w.proc.alive() && w.ready && w.ready->ctrl_port != 0) {
                (void)worker_control_call(w.ready->ctrl_port, secret_, "POST", "/worker/command", cmd, 300);
            }
        }
    }

    void broadcast_reload_policy() {
        for (auto& [id, w] : workers_) {
            (void)id;
            if (!w.stopping && w.proc.alive() && w.ready && w.ready->ctrl_port != 0) {
                (void)worker_control_call(w.ready->ctrl_port, secret_, "POST", "/worker/reload_policy", {}, 300);
            }
        }
    }

    const WorkerReadyInfo* ready_for(std::string_view game_id) const {
        const auto it = workers_.find(std::string(game_id));
        if (it == workers_.end() || it->second.stopping || !it->second.ready) return nullptr;
        return &*it->second.ready;
    }

    const OmegaServer::OutbreakModuleView* outbreak_view_for(std::string_view game_id) const {
        const auto it = workers_.find(std::string(game_id));
        if (it == workers_.end() || it->second.stopping || !it->second.last_outbreak) return nullptr;
        return &*it->second.last_outbreak;
    }

    std::string_view secret() const { return secret_; }

    void tick(OmegaServer& server) {
        const auto now_tp = std::chrono::steady_clock::now();
        bool state_changed = false;
        for (auto& [id, w] : workers_) {
            bool alive = w.proc.alive();
            if (w.stopping) {
                if (alive && now_tp >= w.stop_deadline) {
                    w.proc.terminate_now();
                    alive = false;
                }
                if (!alive) {
                    w.stopping = false;
                    w.was_alive = false;
                    w.ready.reset();
                    w.last_outbreak.reset();
                    std::error_code ec;
                    std::filesystem::remove(WorkerReadyInfo::file_path(data_dir_, id), ec);
                    state_changed = true;
                    if (w.pending_restart) {
                        w.pending_restart = false;
                        start_worker_entry(w);
                    }
                }
                continue;
            }
            if (alive && !w.ready) {
                if (auto r = WorkerReadyInfo::load(WorkerReadyInfo::file_path(data_dir_, id));
                    r && r->pid == w.proc.pid()) {
                    w.ready = std::move(*r);
                    state_changed = true;
                    log("supervisor: module '" + id + "' worker ready (pid " + std::to_string(w.ready->pid) +
                        ", ctrl :" + std::to_string(w.ready->ctrl_port) + ")");
                }
            } else if (!alive && w.was_alive) {
                w.was_alive = false;
                w.ready.reset();
                w.last_outbreak.reset();
                state_changed = true;
                std::error_code ec;
                std::filesystem::remove(WorkerReadyInfo::file_path(data_dir_, id), ec);
                if (!w.manually_stopped) {
                    const auto* gm = server.find_game_module(id);
                    if (gm && gm->status != "disabled" && gm->pool_mode == "local") {
                        ++w.restarts;
                        log("supervisor: module '" + id + "' worker exited unexpectedly; scheduling auto-restart #" +
                            std::to_string(w.restarts));
                        w.crash_backoff_until = now_tp + std::chrono::milliseconds(std::min<std::uint32_t>(5000u, w.restarts * 500u));
                    }
                }
            } else if (!alive && !w.manually_stopped && w.crash_backoff_until != std::chrono::steady_clock::time_point{} &&
                       now_tp >= w.crash_backoff_until) {
                w.crash_backoff_until = {};
                const auto* gm = server.find_game_module(id);
                if (gm && gm->status != "disabled" && gm->pool_mode == "local") {
                    start_worker_entry(w);
                    state_changed = true;
                }
            }
        }

        if (state_changed || now_tp - last_snapshot_poll_ >= std::chrono::milliseconds(250)) {
            last_snapshot_poll_ = now_tp;
            refresh_snapshots(server);
        }
    }

    void force_snapshot_refresh() { last_snapshot_poll_ = {}; }

    void refresh_snapshots(OmegaServer& server) {
        std::map<std::string, OmegaServer::WorkerSnapshotData> snaps;
        std::map<std::string, OmegaServer::ModuleWorkerInfo> infos;
        for (auto& [id, w] : workers_) {
            OmegaServer::ModuleWorkerInfo info;
            info.supervised = true;
            info.restarts = w.restarts;
            info.binary_path = w.binary_path.empty() ? self_exe_.filename().string() : w.binary_path.string();
            if (w.stopping) {
                w.last_outbreak.reset();
                info.pid = w.proc.pid();
                info.started_at = w.started_at;
                info.state = w.pending_restart ? "restarting" : "stopping";
            } else if (w.proc.alive()) {
                info.pid = w.proc.pid();
                info.started_at = w.started_at;
                info.state = w.ready ? "running" : "starting";
                if (w.ready && w.ready->ctrl_port != 0) {
                    if (const auto raw =
                            worker_control_call(w.ready->ctrl_port, secret_, "GET", "/worker/snapshot", {}, 200)) {
                        if (auto decoded = OmegaServer::import_worker_snapshot(*raw)) {
                            decoded->info.supervised = true;
                            decoded->info.restarts = w.restarts;
                            if (decoded->info.binary_path.empty()) decoded->info.binary_path = info.binary_path;
                            info = decoded->info;
                            w.last_outbreak = decoded->outbreak;
                            snaps.emplace(id, std::move(*decoded));
                        }
                    }
                }
            } else {
                w.last_outbreak.reset();
                info.state = w.manually_stopped ? "stopped" : (w.crash_backoff_until != std::chrono::steady_clock::time_point{} ? "crashed" : "stopped");
            }
            infos.emplace(id, std::move(info));
        }
        server.set_worker_snapshots(snaps, infos);
    }

    void stop_all() {
        for (auto& [id, w] : workers_) {
            (void)id;
            w.pending_restart = false;
            initiate_stop(w);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
        for (;;) {
            bool any_alive = false;
            for (auto& [id, w] : workers_) {
                (void)id;
                if (w.proc.alive()) any_alive = true;
            }
            if (!any_alive || std::chrono::steady_clock::now() >= deadline) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        for (auto& [id, w] : workers_) {
            w.proc.terminate_now();
            w.stopping = false;
            w.was_alive = false;
            w.ready.reset();
            std::error_code ec;
            std::filesystem::remove(WorkerReadyInfo::file_path(data_dir_, id), ec);
        }
    }

private:
    struct WorkerEntry {
        std::string module_id;
        std::uint32_t dynamic_idx = 0;
        ChildWorkerProcess proc;
        std::optional<WorkerReadyInfo> ready;
        std::optional<OmegaServer::OutbreakModuleView> last_outbreak;
        std::filesystem::path binary_path;
        std::uint64_t started_at = 0;
        std::uint32_t restarts = 0;
        bool was_alive = false;
        bool manually_stopped = false;
        bool stopping = false;
        bool pending_restart = false;
        std::chrono::steady_clock::time_point stop_deadline{};
        std::chrono::steady_clock::time_point crash_backoff_until{};
    };

    void log(const std::string& line) const {
        if (log_) log_(line);
    }

    bool start_worker_entry(WorkerEntry& w) {
        std::error_code ec;
        const auto ready_file = WorkerReadyInfo::file_path(data_dir_, w.module_id);
        std::filesystem::remove(ready_file, ec);

        w.binary_path = resolve_module_binary(self_exe_, w.module_id);
        std::vector<std::string> args = base_args_;
        args.push_back("--no-console");
        args.push_back("--parent-pid");
        args.push_back(std::to_string(current_process_id()));
        args.push_back("--module-worker");
        args.push_back(w.module_id);
        args.push_back("--worker-index");
        args.push_back(std::to_string(w.dynamic_idx));
        args.push_back("--nat-port");
        args.push_back("off");
        args.push_back("--advertised-nat-port");
        args.push_back(std::to_string(adv_ports_.nat_port));
        args.push_back("--advertised-ports");
        args.push_back(adv_ports_.encode());

        std::string err;
        if (!w.proc.spawn(w.binary_path, args, data_dir_, secret_, &err)) {
            log("supervisor: failed to spawn worker for '" + w.module_id + "' (" + w.binary_path.string() + "): " + err);
            return false;
        }
        w.stopping = false;
        w.was_alive = true;
        w.started_at = clock_ ? clock_() : 0;
        w.ready.reset();
        w.last_outbreak.reset();
        log("supervisor: spawned module '" + w.module_id + "' worker pid " + std::to_string(w.proc.pid()) +
            " (" + w.binary_path.string() + ")");
        return true;
    }

    void initiate_stop(WorkerEntry& w) {
        const std::uint16_t ctrl = w.ready ? w.ready->ctrl_port : 0;
        w.ready.reset();
        w.last_outbreak.reset();
        std::error_code ec;
        std::filesystem::remove(WorkerReadyInfo::file_path(data_dir_, w.module_id), ec);
        if (!w.proc.alive()) {
            w.stopping = false;
            w.was_alive = false;
            return;
        }
        if (ctrl != 0 && !secret_.empty()) {
            (void)worker_control_call(ctrl, secret_, "POST", "/worker/shutdown", {}, 150);
        }
#ifndef _WIN32
        if (w.proc.pid() != 0) (void)::kill(static_cast<pid_t>(w.proc.pid()), SIGTERM);
#endif
        w.stopping = true;
        w.stop_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    }

    std::filesystem::path self_exe_;
    std::filesystem::path data_dir_;
    std::vector<std::string> base_args_;
    AdvertisedPorts adv_ports_;
    std::string secret_;
    LogFn log_;
    ClockFn clock_;
    std::map<std::string, WorkerEntry> workers_;
    std::chrono::steady_clock::time_point last_snapshot_poll_{};
};

}  // namespace omega::online::modular
