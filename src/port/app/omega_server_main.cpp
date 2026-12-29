// PORT-ONLY (not in the original; checkpoint 132on1, research/ONLINE.md §5): omega_server, the server side of the
// port's online play. It stands in for the Medius servers the original game reached (authentication / lobby; the
// in-level traffic is the game's own net core, peer to peer from the joiners to the host, ONLINE.md §3.3).
//
//   omega_server [--config FILE] [--bind IP] [--port N] [--accounts FILE] [--policy FILE] [--log FILE]
//                [--stats FILE] [--log-format text|json] [--no-console] [--run-seconds N]
//                [--mod-policy gameplay|any|cosmetic|none] [--relay-port N|any] [--social FILE] [--data-dir DIR]
//                [--parent-pid N] [--service]
//       Runs the server. Its stdin is the admin console (type `help`; `quit` stops the server; `mods` lists the mod
//       reports). --mod-policy (or the config's mod_policy=; checkpoint 132md4, ONLINE.md §6.9): who may create or
//       join a game by the mods their client reports (ServerConfig::mod_policy, applied by OmegaServer; 132md16:
//       gameplay, the default, needs a joiner's gameplay mods to be the game creator's).
//       Checkpoint 132on2d (ONLINE.md §6.10, research/ONLINE_DEPLOY.md): --stats (stats_file=) the statistics store,
//       --log-format (log_format=) json writes one JSON object per log line; backups= / backup_interval= the
//       rotated copies of the account, statistics and policy files.
//       Checkpoint 132on2e (online_relay.hpp, ONLINE_DEPLOY.md §2.3): --relay-port (relay_port=) opens the in-level
//       UDP relay on that port (0, the default: off); relay_max_endpoints / relay_packet_rate / relay_byte_rate /
//       relay_idle are its limits; the console's `relay` prints its state.
//       Checkpoint 132on2g (ONLINE.md §6.14, ONLINE_DEPLOY.md §3, §5, §8): the stores are written atomically and durably, and a store that
//       does not parse falls back to its newest good backup (online_files.hpp); the log rotates at log_max_bytes=
//       (default 10 MiB) keeping log_keep= files; the console's `shutdown` / `restart` warn the players, close the
//       games keeping their results and save (restart: in-process, the same sockets); Ctrl+C / SIGTERM / a service
//       stop are a graceful shutdown now. --social (social_file=) the contact / invitation / recent-player store;
//       chat_filter= / chat_filter_words= the chat filter. --data-dir DIR runs in DIR (relative paths resolve there).
//       --parent-pid N stops the server when process N ends (the test scripts pass their own). --service (Windows)
//       runs under the Service Control Manager (no console). --port 0 and --relay-port any take system-picked ports,
//       which the log's "listening on" / "relay: UDP port" lines name (the test scripts' free ports).
//       Checkpoint 134on5 (ONLINE.md §8.7, ONLINE_DEPLOY.md §10.1): --original-rt-key FILE (original_rt_key=) serves
//       the retail client with its RT security on (online_rt_crypto.hpp); --original-rt-elf FILE checks the key against
//       the operator's own executable. --dns PORT (dns_port=, dns_ip=, dns_dnas_ip=, dns_upstream=, dns_names=) opens the
//       optional DNS responder for a PS2 whose manual DNS is this host (online_dns.hpp).
//       Checkpoint 134on7 (ONLINE.md §8.7): --nat-port N|any|off (nat_port=) the UDP NAT service an original MGCL host
//       resolves its address with before it may create a game (default: the original port's number over UDP).
//       Checkpoint 134web1 (ONLINE_DEPLOY.md §14, online_web_admin.hpp): --web-admin (web_admin=1) opens the web admin
//       page on --web-port (web_port=, default 10081) at --web-bind (web_bind=, default 127.0.0.1; loopback only in
//       this version: reach it with `ssh -L 10081:127.0.0.1:10081 user@host`). Off by default.
//   omega_server admin HOST[:PORT] (--token TOKEN | --user NAME --password PASSWORD) COMMAND...
//       Runs one admin command against a running server and prints the reply.
//   omega_server demo HOST[:PORT]
//       A scripted loopback session of test clients (a declined policy; sign-up, policy, announcements, login, host,
//       list, join, chat, the cheat policy, the statistics; 132on2g: contacts, recent players, the chat filter);
//       prints the transcript. Exit code 0 on success.
//   omega_server login HOST[:PORT] NAME PASSWORD [--original]
//       One client's login sequence (session begin, policy, announcements, login); prints the texts, the status and
//       the notices. --original sends no hello, like an original PS2 session: it must receive no extension frame.
//   omega_server load HOST[:PORT] [--clients N] [--group N] [--chat N] [--relay-seconds S] [--relay-rate R]
//                     [--original-every K] [--prefix NAME] [--token TOKEN]   |   load HOST[:PORT] --abuse
//       132on2h (omega_server_load.cpp): N headless clients through login, lobby, create / join, the relay and leave,
//       with each request's latency and (--token) the server's status; --abuse checks the anti-abuse limits.
//       Exit code 0 when the login succeeded.
//
// Portable C++20: Winsock on Windows, BSD sockets elsewhere; the Windows-only parts (the service, the parent-process
// watch) are under _WIN32.

#include "online_accounts.hpp"
#include "online_client.hpp"
#include "online_dns.hpp"
#include "online_files.hpp"
#include "online_mod_report.hpp"
#include "online_postgres.hpp"
#include "online_sfco_dme.hpp"
#include "online_sfco_svo.hpp"
#include "online_uya_dme.hpp"
#include "online_rt.hpp"
#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_social.hpp"
#include "online_tcp.hpp"
#include "online_uya_gateway.hpp"
#include "online_web_admin.hpp"
#include "online_web_players.hpp"
#include "online_web_players_page.hpp"
#include "online_web_uya.hpp"
#ifdef OPENMEDIUS_UMBRELLANET
#include <umbrellanet/openmedius_adapter.hpp>
#endif
#include "online_workers.hpp"
#include "omega_module_supervisor.hpp"

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <cerrno>
#include <signal.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace omega::online;

namespace {

std::atomic<bool> g_stop{false};

std::uint64_t unix_now() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

#ifndef _WIN32
// Fixed argv, no shell and no request text. The helper is an unprivileged
// client of the root-owned DNAS control socket; GNU timeout bounds it.
std::string run_dnas_helper(const std::string& action) {
    FILE* output = std::tmpfile();
    if (!output) return "error: cannot capture helper output";
    const int fd = fileno(output);
    const pid_t child = fork();
    if (child == 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        execl("/usr/bin/timeout", "timeout", "-k", "1s", "5s",
              "/usr/local/sbin/omega-dnas-control", action.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    if (child < 0) { std::fclose(output); return "error: cannot start helper"; }
    int code = 0;
    while (waitpid(child, &code, 0) < 0) {
        if (errno == EINTR) continue;
        std::fclose(output);
        return "error: cannot collect helper result";
    }
    std::rewind(output);
    char bytes[4001]{};
    const auto size = std::fread(bytes, 1, 4000, output);
    std::fclose(output);
    std::string result(bytes, size);
    for (char& c : result) if (static_cast<unsigned char>(c) < 0x20) c = ' ';
    while (!result.empty() && result.back() == ' ') result.pop_back();
    if (!WIFEXITED(code) || WEXITSTATUS(code) != 0)
        return "error: helper failed" + (result.empty() ? std::string() : " (" + result + ")");
    return result.empty() ? "no helper output" : result;
}
#endif

// Attachments and component children can have their own IDs before the message ID.
std::string extract_discord_message_id(std::string_view json) {
    try {
        const auto message = web_uya::JsonReader(json).parse();
        if (const auto it = message.object.find("id"); it != message.object.end()) {
            const auto& id = it->second.text;
            if (id.size() >= 15 && id.size() <= 22 && id.find_first_not_of("0123456789") == std::string::npos)
                return id;
        }
    } catch (const std::runtime_error&) {
        return {};
    }
    return {};
}

[[maybe_unused]] std::string extract_discord_cdn_url(std::string_view json) {
    const std::string_view prefix = "https://cdn.discordapp.com/attachments/";
    const auto pos = json.find(prefix);
    if (pos == std::string_view::npos) return {};
    std::size_t end = pos;
    while (end < json.size() && json[end] != '"' && json[end] != '\\' && json[end] != ' ') ++end;
    return std::string(json.substr(pos, end - pos));
}

[[maybe_unused]] std::vector<std::uint8_t> decode_data_uri_bytes(std::string_view uri) {
    const auto comma = uri.find(";base64,");
    if (uri.rfind("data:image/", 0) != 0 || comma == std::string_view::npos) return {};
    std::string_view b64 = uri.substr(comma + 8);
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    out.reserve((b64.size() * 3) / 4);
    int buf = 0, bits = 0;
    for (unsigned char c : b64) {
        if (c == '=') break;
        const int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

struct DiscordMessage {
    std::string id;
    bool container = false;
};

std::string extract_discord_json_field(std::string_view json, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\":\"";
    const auto pos = json.find(needle);
    if (pos == std::string_view::npos) return {};
    std::string out;
    for (std::size_t i = pos + needle.size(); i < json.size(); ++i) {
        const char c = json[i];
        if (c == '"') return out;
        if (c == '\\' && i + 1 < json.size()) {
            const char n = json[++i];
            if (n == 'n') out.push_back('\n');
            else if (n == 'r') out.push_back('\r');
            else if (n == 't') out.push_back('\t');
            else if (n == '"' || n == '\\' || n == '/') out.push_back(n);
            else if (n == 'u' && i + 4 < json.size()) {
                unsigned code = 0;
                bool ok = true;
                for (int k = 1; k <= 4; ++k) {
                    const char hc = json[i + k];
                    int hv = (hc >= '0' && hc <= '9') ? (hc - '0')
                           : (hc >= 'a' && hc <= 'f') ? (hc - 'a' + 10)
                           : (hc >= 'A' && hc <= 'F') ? (hc - 'A' + 10) : -1;
                    if (hv < 0) { ok = false; break; }
                    code = (code << 4) | static_cast<unsigned>(hv);
                }
                if (ok) {
                    i += 4;
                    if (code < 0x80) out.push_back(static_cast<char>(code));
                    else if (code < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    }
                }
            }
        } else {
            out.push_back(c);
        }
    }
    return {};
}

#ifndef _WIN32
std::string strip_outbreak_card_extension(const std::string& payload) {
    const auto pos = payload.rfind(",\"outbreak_card\":{");
    if (pos != std::string::npos && !payload.empty() && payload.back() == '}') {
        return payload.substr(0, pos) + "}";
    }
    return payload;
}
#endif

std::string run_discord_http_once(const std::string& base_url, DiscordMessage& message,
                                  const std::string& payload, const ServerConfig::DiscordCardConfig& card,
                                  const std::string& game_id, const std::string& dns_content, std::string* out_body) {
    if (!valid_discord_webhook_url(base_url)) return "invalid webhook URL";
#ifndef _WIN32
    const bool is_uya = (game_id == "rcuya");
    const bool is_outbreak = (game_id == "reobf1" || game_id == "reobf2");
    const bool edit = !message.id.empty();
    const std::string method = edit ? "PATCH" : "POST";
    std::string url = base_url + (edit ? "/messages/" + message.id : "?wait=true");
    struct TempAttach {
        std::string path;
        std::string form_arg;
    };
    std::vector<TempAttach> attaches;
    auto add_attach = [&](const char* filename, std::string_view data_uri) {
        const auto raw = decode_data_uri_bytes(data_uri);
        if (raw.empty()) return;
        char tmpl[] = "/tmp/omega_dc_XXXXXX";
        const int fd = mkstemp(tmpl);
        if (fd < 0) return;
        std::size_t off = 0;
        while (off < raw.size()) {
            const ssize_t n = write(fd, raw.data() + off, raw.size() - off);
            if (n <= 0) break;
            off += static_cast<std::size_t>(n);
        }
        close(fd);
        const std::size_t idx = attaches.size();
        attaches.push_back({tmpl, "files[" + std::to_string(idx) + "]=@" + std::string(tmpl) +
                                      ";filename=" + filename + ";type=image/png"});
    };
    std::string effective_payload = strip_outbreak_card_extension(payload);
    bool rendered_card_ok = false;
    const char* renderer_script = std::filesystem::exists("/opt/omega_server/render_discord_card.py")
        ? "/opt/omega_server/render_discord_card.py"
        : (std::filesystem::exists("tools/deploy/render_discord_card.py") ? "tools/deploy/render_discord_card.py" : nullptr);
    const bool use_card_renderer =
        renderer_script != nullptr &&
        (is_outbreak || message.container || card.render_card_image ||
         card.thumbnail_mode == "right_bottom" || card.thumbnail_mode == "right_both");
    if (use_card_renderer) {
        char in_tmpl[] = "/tmp/omega_dc_in_XXXXXX";
        char out_tmpl[] = "/tmp/omega_dc_out_XXXXXX";
        const int in_fd = mkstemp(in_tmpl);
        const int out_fd_tmp = mkstemp(out_tmpl);
        if (in_fd >= 0 && out_fd_tmp >= 0) {
            close(out_fd_tmp);
            const std::string input_blob = "game_id=" + game_id + ";" +
                                           format_discord_card_config(card) + "\n---PAYLOAD---\n" + payload;
            std::size_t off = 0;
            while (off < input_blob.size()) {
                const ssize_t n = write(in_fd, input_blob.data() + off, input_blob.size() - off);
                if (n <= 0) break;
                off += static_cast<std::size_t>(n);
            }
            close(in_fd);
            const pid_t rpid = fork();
            if (rpid == 0) {
                execl("/usr/bin/python3", "python3", renderer_script,
                      in_tmpl, out_tmpl, static_cast<char*>(nullptr));
                _exit(127);
            } else if (rpid > 0) {
                int rstatus = 0;
                while (waitpid(rpid, &rstatus, 0) < 0 && errno == EINTR) {}
                std::error_code ec;
                if (WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 0 &&
                    std::filesystem::file_size(out_tmpl, ec) > 100 && !ec) {
                    attaches.push_back({out_tmpl, std::string("files[0]=@") + out_tmpl + ";filename=card.png;type=image/png"});
                    // Discord cannot switch a Components V2 message back to plain content.
                    if (!is_uya && (!edit || message.container)) {
                        message.container = true;
                        url += edit ? "?with_components=true" : "&with_components=true";
                        const std::string bot_fallback = is_outbreak ? "UmbrellaNet" : "Omega Server";
                        const std::string bot_name = card.bot_username.empty() ? bot_fallback : card.bot_username;
                        effective_payload = discord_sfos_image_payload(dns_content, bot_name, edit);
                    } else if (edit) {
                        effective_payload = "{\"content\":" + json_escape(dns_content) +
                                            ",\"embeds\":[],\"attachments\":[{\"id\":0,\"filename\":\"card.png\"}]}";
                    } else {
                        const std::string bot_name = card.bot_username.empty()
                            ? (is_outbreak ? "UmbrellaNet" : "Omega Server")
                            : card.bot_username;
                        effective_payload = "{\"username\":" + json_escape(bot_name) +
                                            ",\"content\":" + json_escape(dns_content) + "}";
                    }
                    rendered_card_ok = true;
                }
            }
            unlink(in_tmpl);
            if (!rendered_card_ok) unlink(out_tmpl);
        } else {
            if (in_fd >= 0) { close(in_fd); unlink(in_tmpl); }
            if (out_fd_tmp >= 0) { close(out_fd_tmp); unlink(out_tmpl); }
        }
    }
    if (!rendered_card_ok && message.container) return "card render failed; kept existing Discord container";
    if (!rendered_card_ok && !edit) {
        for (const auto& [tag, disk_path, fname] : std::array<std::tuple<const char*, const char*, const char*>, 3>{{
                 {"attachment://right_us.png", "/var/lib/omega_server/sfos_right_us.png", "right_us.png"},
                 {"attachment://right_pal.png", "/var/lib/omega_server/sfos_right_pal.png", "right_pal.png"},
                 {"attachment://right_jp.png", "/var/lib/omega_server/sfos_right_jp.png", "right_jp.png"},
             }}) {
            if (payload.find(tag) != std::string::npos && std::filesystem::exists(disk_path)) {
                std::string dyn_cov_path;
                if (std::filesystem::exists("/opt/omega_server/render_discord_card.py")) {
                    char in_tmpl[] = "/tmp/omega_dc_cin_XXXXXX";
                    char out_tmpl[] = "/tmp/omega_dc_cout_XXXXXX";
                    const int in_fd = mkstemp(in_tmpl);
                    const int out_fd_tmp = mkstemp(out_tmpl);
                    if (in_fd >= 0 && out_fd_tmp >= 0) {
                        close(out_fd_tmp);
                        const std::string input_blob = omega::online::format_discord_card_config(card) + "\n---PAYLOAD---\n" + payload;
                        std::size_t off = 0;
                        while (off < input_blob.size()) {
                            const ssize_t n = write(in_fd, input_blob.data() + off, input_blob.size() - off);
                            if (n <= 0) break;
                            off += static_cast<std::size_t>(n);
                        }
                        close(in_fd);
                        const pid_t cpid = fork();
                        if (cpid == 0) {
                            execl("/usr/bin/python3", "python3", "/opt/omega_server/render_discord_card.py",
                                  "--cover-canvas", in_tmpl, out_tmpl, static_cast<char*>(nullptr));
                            _exit(127);
                        } else if (cpid > 0) {
                            int cstatus = 0;
                            while (waitpid(cpid, &cstatus, 0) < 0 && errno == EINTR) {}
                            std::error_code ec;
                            if (WIFEXITED(cstatus) && WEXITSTATUS(cstatus) == 0 &&
                                std::filesystem::file_size(out_tmpl, ec) > 100 && !ec) {
                                dyn_cov_path = out_tmpl;
                            }
                        }
                        unlink(in_tmpl);
                        if (dyn_cov_path.empty()) unlink(out_tmpl);
                    } else {
                        if (in_fd >= 0) { close(in_fd); unlink(in_tmpl); }
                        if (out_fd_tmp >= 0) { close(out_fd_tmp); unlink(out_tmpl); }
                    }
                }
                const std::size_t idx = attaches.size();
                const std::string use_path = dyn_cov_path.empty() ? std::string(disk_path) : dyn_cov_path;
                attaches.push_back({dyn_cov_path, "files[" + std::to_string(idx) + "]=@" + use_path +
                                                      ";filename=" + fname + ";type=image/png"});
            }
        }
        if (payload.find("attachment://logo.png") != std::string::npos) {
            if (card.logo_url.empty() && std::filesystem::exists("/var/lib/omega_server/sfos_logo.png")) {
                const std::size_t idx = attaches.size();
                attaches.push_back({"", "files[" + std::to_string(idx) +
                                            "]=@/var/lib/omega_server/sfos_logo.png;filename=logo.png;type=image/png"});
            } else {
                const std::string_view uri = card.logo_url.empty() ? default_discord_logo_data_uri()
                                                                   : std::string_view(card.logo_url);
                add_attach("logo.png", uri);
            }
        }
        if (payload.find("attachment://cover.png") != std::string::npos) {
            std::string_view uri = card.image_us;
            if (card.image_pal.rfind("data:image/", 0) == 0 && payload.find("(PAL)") != std::string::npos)
                uri = card.image_pal;
            else if (card.image_jp.rfind("data:image/", 0) == 0 && payload.find("(NTSC-J)") != std::string::npos)
                uri = card.image_jp;
            add_attach("cover.png", uri);
        }
    }
    std::string json_temp_path;
    if (!attaches.empty()) {
        char jtmpl[] = "/tmp/omega_dc_json_XXXXXX";
        const int jfd = mkstemp(jtmpl);
        if (jfd >= 0) {
            std::size_t off = 0;
            while (off < effective_payload.size()) {
                const ssize_t n = write(jfd, effective_payload.data() + off, effective_payload.size() - off);
                if (n <= 0) break;
                off += static_cast<std::size_t>(n);
            }
            const bool saved = close(jfd) == 0 && off == effective_payload.size();
            if (saved) json_temp_path = jtmpl;
            else unlink(jtmpl);
        }
    }
    auto cleanup_attaches = [&]() {
        for (const auto& a : attaches)
            if (!a.path.empty()) unlink(a.path.c_str());
        if (!json_temp_path.empty()) unlink(json_temp_path.c_str());
    };
    if (!attaches.empty() && json_temp_path.empty()) {
        cleanup_attaches();
        return "could not write Discord attachment metadata";
    }

    int in_pipe[2]{-1, -1};
    if (pipe(in_pipe) != 0) {
        cleanup_attaches();
        return "pipe failed";
    }
    FILE* output = std::tmpfile();
    if (!output) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        cleanup_attaches();
        return "tmpfile failed";
    }
    const int out_fd = fileno(output);
    const std::string payload_form_arg = "payload_json=<" + json_temp_path + ";type=application/json";
    const pid_t child = fork();
    if (child == 0) {
        close(in_pipe[1]);
        dup2(in_pipe[0], STDIN_FILENO);
        close(in_pipe[0]);
        dup2(out_fd, STDOUT_FILENO);
        dup2(out_fd, STDERR_FILENO);
        if (attaches.empty()) {
            execl("/usr/bin/curl", "curl", "-sS", "--fail-with-body", "--max-time", "8", "-X", method.c_str(),
                  "-H", "Content-Type: application/json", "--data-binary", "@-", url.c_str(),
                  static_cast<char*>(nullptr));
        } else {
            std::vector<const char*> argv = {
                "curl", "-sS", "--fail-with-body", "--max-time", "8", "-X", method.c_str(),
                "-F", payload_form_arg.c_str()
            };
            for (const auto& a : attaches) {
                argv.push_back("-F");
                argv.push_back(a.form_arg.c_str());
            }
            argv.push_back(url.c_str());
            argv.push_back(nullptr);
            execv("/usr/bin/curl", const_cast<char* const*>(argv.data()));
        }
        _exit(127);
    }
    close(in_pipe[0]);
    if (child < 0) {
        close(in_pipe[1]);
        std::fclose(output);
        cleanup_attaches();
        return "fork failed";
    }
    std::size_t written = 0;
    while (attaches.empty() && written < effective_payload.size()) {
        const ssize_t n = write(in_pipe[1], effective_payload.data() + written, effective_payload.size() - written);
        if (n <= 0) {
            if (errno == EINTR) continue;
            break;
        }
        written += static_cast<std::size_t>(n);
    }
    close(in_pipe[1]);
    int code = 0;
    while (waitpid(child, &code, 0) < 0) {
        if (errno == EINTR) continue;
        std::fclose(output);
        cleanup_attaches();
        return "waitpid failed";
    }
    cleanup_attaches();
    std::rewind(output);
    char bytes[65536]{};
    const auto size = std::fread(bytes, 1, sizeof(bytes) - 1, output);
    std::fclose(output);
    if (out_body) out_body->assign(bytes, size);
    if (WIFEXITED(code) && WEXITSTATUS(code) == 22) {
        const std::string_view resp(bytes, size);
        if (const auto pos = resp.find("\"retry_after\""); pos != std::string_view::npos) {
            const auto colon = resp.find(':', pos);
            if (colon != std::string_view::npos) {
                const double sec = std::strtod(resp.data() + colon + 1, nullptr);
                if (sec > 0.0 && sec <= 30.0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<int>(sec * 1000.0) + 150));
                }
            }
            return "Discord rate-limited " + method;
        }
        return "Discord rejected " + method;
    }
    if (!WIFEXITED(code) || WEXITSTATUS(code) != 0) return "curl exited with error";
    return "ok";
#else
    (void)message;
    (void)payload;
    (void)card;
    (void)game_id;
    (void)dns_content;
    (void)out_body;
    return "ok";
#endif
}

std::string run_discord_http(const std::string& base_url, DiscordMessage& message,
                             const std::string& payload, const ServerConfig::DiscordCardConfig& card,
                             const std::string& game_id, const std::string& dns_content, std::string* out_body) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        const DiscordMessage saved = message;
        std::string res = run_discord_http_once(base_url, message, payload, card, game_id, dns_content, out_body);
        if (res.rfind("Discord rate-limited ", 0) == 0 && attempt == 0) {
            message = saved;
            continue;
        }
        return res;
    }
    return "Discord rate-limited";
}

// 132on2h (the `status` command's "process:" line): this process's CPU time and memory.
std::string process_info() {
    char text[160];
#ifdef _WIN32
    FILETIME created, exited, kernel, user;
    double cpu = 0;
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
        auto seconds = [](const FILETIME& f) {
            return static_cast<double>((static_cast<unsigned long long>(f.dwHighDateTime) << 32) | f.dwLowDateTime) / 1e7;
        };
        cpu = seconds(kernel) + seconds(user);
    }
    PROCESS_MEMORY_COUNTERS m{};
    m.cb = sizeof m;
    K32GetProcessMemoryInfo(GetCurrentProcess(), &m, sizeof m);
    std::snprintf(text, sizeof text, "cpu %.2f s, working set %.1f MB (peak %.1f MB)", cpu,
                  static_cast<double>(m.WorkingSetSize) / 1048576.0, static_cast<double>(m.PeakWorkingSetSize) / 1048576.0);
#else
    rusage u{};
    getrusage(RUSAGE_SELF, &u);
    const double cpu = static_cast<double>(u.ru_utime.tv_sec + u.ru_stime.tv_sec) +
                       static_cast<double>(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
    // 134az1: the peak comes from the same file as the current size (VmHWM beside VmRSS). getrusage's ru_maxrss is
    // only the fallback: on Linux it is sampled differently and could read below VmRSS ("resident 4.8 MB (peak 4.6
    // MB)" in the first Linux run).
    long rss_kb = 0, peak_kb = 0;
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);) {
        if (line.rfind("VmRSS:", 0) == 0) rss_kb = std::strtol(line.c_str() + 6, nullptr, 10);
        else if (line.rfind("VmHWM:", 0) == 0) peak_kb = std::strtol(line.c_str() + 6, nullptr, 10);
    }
    if (peak_kb <= 0) peak_kb = static_cast<long>(u.ru_maxrss);
    if (peak_kb < rss_kb) peak_kb = rss_kb;
    std::snprintf(text, sizeof text, "cpu %.2f s, resident %.1f MB (peak %.1f MB)", cpu, static_cast<double>(rss_kb) / 1024.0,
                  static_cast<double>(peak_kb) / 1024.0);
#endif
    return text;
}

std::string timestamp() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

std::string read_file(const std::string& path, bool* ok) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::ostringstream s;
    s << in.rdbuf();
    if (ok) *ok = true;
    return s.str();
}

// Checkpoint 132on2d (ONLINE.md §6.10): log_format=json writes each line as one JSON object: the UTC time, the level
// ("warn" for the limits, refusals and denials; else "info"), the event (the line's first word: login, logout, game,
// join, chat, stats, result, limit, admin, policy, mods, conn, ...) and the text.
std::string utc_iso() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

std::string json_text(std::string_view s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') out += '\\', out += static_cast<char>(c);
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\u%04x", c);
            out += buf;
        } else out += static_cast<char>(c);
    }
    return out + "\"";
}

std::string json_log_line(const std::string& line) {
    std::size_t end = 0;
    while (end < line.size() && (std::isalnum(static_cast<unsigned char>(line[end])) || line[end] == '_')) ++end;
    const std::string event = end ? line.substr(0, end) : "server";
    const bool warn = event == "limit" || event == "abuse" || line.find("refused") != std::string::npos ||
                      line.find("denied") != std::string::npos || line.find("cannot") != std::string::npos ||
                      line.find("bad ") != std::string::npos;
    return "{\"ts\":" + json_text(utc_iso()) + ",\"level\":\"" + (warn ? "warn" : "info") + "\",\"event\":" +
           json_text(event) + ",\"msg\":" + json_text(line) + "}";
}

int usage() {
    std::cerr << "usage:\n"
                 "  omega_server [--config FILE] [--bind IP] [--public-ip IP] [--port N] [--accounts FILE]\n"
                 "               [--policy FILE] [--log FILE]\n"
                 "               [--stats FILE] [--log-format text|json] [--no-console] [--run-seconds N]\n"
                 "               [--mod-policy gameplay|any|cosmetic|none] [--relay-port N|any] [--social FILE]\n"
                 "               [--data-dir DIR] [--parent-pid N] [--service] [--original-port N|any]\n"
                 "               [--original-rt-key FILE] [--original-rt-elf FILE]\n"
                 "               [--sfco-port N|any|off] [--sfco-rt-elf FILE] [--sfco-rt-key FILE]\n"
                   "               [--sfls-rt-elf FILE] [--sfls-rt-key FILE] [--sfdm-rt-key FILE]\n"
                   "               [--sfco-http-port N|any|off] [--sfdm-http-port N|any|off] [--sfco-https-port N|any|off]\n"
                 "               [--sfco-dme-port N|any|off] [--sfco-missions FILE] [--sfls-missions FILE]\n"
                 "               [--dns PORT] [--dns-upstream IP]\n"
                 "               [--nat-port N|any|off] [--web-admin] [--web-port N] [--web-bind IP]\n"
                 "               [--umbrellanet-http-port N] [--umbrellanet-https-port N]\n"
                 "               [--umbrellanet-tls-cert FILE] [--umbrellanet-tls-key FILE]\n"
                 "               [--umbrellanet-f1-patch FILE] [--umbrellanet-verbose-wire]\n"
                 "               [--supervisor | --no-supervisor] [--module-worker GAME_ID]\n"
                 "  omega_server check [the server's options]   (validate the config and the stores, change nothing)\n"
                 "  omega_server sfco-prelogin --bind PRIVATE_IPV4 [--run-seconds N] [--original-rt-key FILE]\n"
                 "  omega_server uya-transport-probe --bind IP --original-port N --original-rt-key FILE [--run-seconds N]\n"
                 "  omega_server shared-transport-probe --bind IP --original-port N --original-rt-key FILE [--run-seconds N]\n"
                 "  omega_server import-player-data --config FILE --data-dir DIR [--empty]\n"
                 "  omega_server export-player-data --config FILE --data-dir DIR --export-dir EMPTY_DIR\n"
                 "  omega_server export-web player|admin OUTPUT_DIR\n"
                 "  omega_server admin HOST[:PORT] (--token TOKEN | --user NAME --password PASSWORD) COMMAND...\n"
                 "  omega_server demo HOST[:PORT]\n"
                 "  omega_server login HOST[:PORT] NAME PASSWORD [--original]\n"
                 "  omega_server load HOST[:PORT] [--clients N] [--group N] [--chat N] [--relay-seconds S]\n"
                 "               [--relay-rate R] [--original-every K] [--prefix NAME] [--token TOKEN] | --abuse\n";
    return 2;
}

// ---- server mode -------------------------------------------------------------------------------------------------

// Everything the config file and the command line set; read at the start and again by an in-process restart.
struct Settings {
    ServerConfig cfg;
    std::string bind_text = "127.0.0.1", accounts_path = "omega_accounts.txt", policy_path = "omega_policy.txt",
                log_path = "omega_server.log", stats_path = "omega_stats.txt", log_format = "text",
                social_path = "omega_social.txt", filter_words_path;
    std::string postgres_service;
    bool postgres_shared = false;
    std::uint32_t iterations = kDefaultPbkdf2Iterations;
    int password_threads = 0;  // 132on2h: the PBKDF2 worker threads (0: half the CPUs, 1..4)
    int backups = 5;
    std::uint64_t backup_interval = 3600;
    std::uint64_t log_max_bytes = 10ull << 20;  // 132on2g: the log's rotation (0: never)
    int log_keep = 5;
    // 133on1 (ONLINE.md §8.4): the TCP port for ORIGINAL clients (the retail disc's SCE-RT stream, online_rt.hpp);
    // -1: off, 0: a free port. The disc's INI names MAS_PORT=10075, so a PS2 / PCSX2 deployment gives 10075 to this
    // listener and moves the port framing (`port`) elsewhere.
    int original_port = -1;
    int sfco_port = -1;  // Dedicated Combat Ops SCE-RT TCP port (-1: off / fall back to original_port, 0: OS-picked)
    // 134on5 (ONLINE.md §8.7): the private key for the disc's Medius public key (original_rt_key=, a file the
    // operator supplies; none in this repository), the operator's own retail executable to check it against
    // (original_rt_elf=), and whether the session's own messages are encrypted after the key exchange.
    std::string rt_key_path, rt_elf_path;
    std::vector<std::string> sfco_rt_elf_paths, sfco_rt_key_paths;
    std::vector<std::string> sfls_rt_elf_paths, sfls_rt_key_paths;
    std::vector<std::string> sfdm_rt_key_paths;
    std::string sfco_missions_path = "omega_sfco_missions.bin";
    std::string sfls_missions_path = "omega_sfls_missions.bin";
    int sfco_http_port = -1;   // -1: off, 0: OS-picked, >0: explicit port
    int sfdm_http_port = -2;   // -2: auto (10070 when sfdm is enabled and sfco_http_port > 0), -1: off, 0: OS-picked
    int sfco_https_port = -2;  // -2: auto (10072 when sfco_http_port > 0 and cert loaded), -1: off, 0: OS-picked
    int sfco_dme_port = -2;    // -2: auto (10074 when original_port > 0 and SFCO keys loaded), -1: off, 0: OS-picked
    bool rt_encrypt_replies = true;
    std::uint16_t uya_backend_mas = 0, uya_backend_mls = 0, uya_lobby_port = 0;
    // 134on5 (online_dns.hpp): the optional DNS responder. dns_port -1: off. dns_ip: the address our names answer
    // with (default public_ip); dns_dnas_ip: the DNAS replacement's address (empty: the DNAS names are not ours);
    // dns_upstream: IP[:port] for every other name (empty: refused); dns_names: more "name[=ip]" entries, commas.
    int dns_port = -1;
    std::string dns_ip, dns_dnas_ip, dns_upstream, dns_names;
    // 134on7 (online_rt.hpp nat_service_answer): the UDP NAT service an original MGCL host resolves its address with.
    // -1 off, 0 (the default) the original listener's port number over UDP, -3 a system-picked port, else that port.
    // Only opened with the original listener.
    int nat_port = 0;
    std::string role = "all";  // "all" (game + web), "game" (game listeners only), "web" (standalone web front-end + admin)
    // 134web1 (online_web_admin.hpp): the web admin page (off by default; loopback only).
    WebAdminConfig web;
    WebPlayersConfig player_web;
    bool dnas_control = false;  // optional Linux helper; off unless dnas_control=1
    std::uint16_t umbrellanet_http_port = 8085;
};

struct CommandLine {
    std::string config_path;
    int port_override = -1;  // 0: a system-picked port (the log's "listening on" line names it)
    int relay_port_override = -1;
    int original_port_override = -2;  // 133on1: -2 none, -1 off, 0 any
    int sfco_port_override = -2;      // -2 none, -1 off, 0 any, >0 port
    int dns_port_override = -2;       // 134on5: -2 none, -1 off
    int nat_port_override = -2;       // 134on7: -2 none, -1 off, -3 any
    std::optional<std::string> rt_key, rt_elf, dns_upstream, role;
    std::vector<std::string> sfco_rt_elfs, sfco_rt_keys;
    std::vector<std::string> sfls_rt_elfs, sfls_rt_keys;
    std::vector<std::string> sfdm_rt_keys;
    std::optional<std::string> sfco_missions, sfls_missions;
    int sfco_http_port_override = -2;   // -2: none, -1: off, 0: any, >0: port
    int sfdm_http_port_override = -2;   // -2: none, -1: off, 0: any, >0: port
    int sfco_https_port_override = -2;  // -2: none, -1: off, 0: any, >0: port
    int sfco_dme_port_override = -2;    // -2: none, -1: off, 0: any, >0: port
    std::optional<std::string> bind, public_ip, accounts, policy, log, stats, log_format, mod_policy, social;
    bool web_admin = false;  // 134web1
    int web_port_override = -1;
    std::optional<std::string> web_bind;
    bool player_web = false;
    int player_web_port_override = -1;
    int umbrellanet_http_port_override = -1;
    int umbrellanet_https_port_override = -1;
    std::optional<std::string> umbrellanet_tls_cert, umbrellanet_tls_key, umbrellanet_f1_patch;
    std::optional<bool> umbrellanet_verbose_wire;
    std::optional<bool> supervisor_override;
    std::optional<std::string> module_worker;
    std::uint32_t worker_index = 0;
    std::optional<modular::AdvertisedPorts> advertised_ports;
    int advertised_nat_port_override = -1;
};

Settings load_settings(const CommandLine& cl, bool write_policy = true) {
    Settings s;
    ServerConfig& cfg = s.cfg;
    if (!cl.config_path.empty()) {
        bool ok = false;
        const std::string text = read_file(cl.config_path, &ok);
        if (!ok) throw std::runtime_error("cannot read " + cl.config_path);
        const auto extra = parse_server_config(text, cfg);
        auto take = [&](const char* key, std::string& into) {
            if (auto it = extra.find(key); it != extra.end()) into = it->second;
        };
        take("accounts", s.accounts_path);
        take("policy_file", s.policy_path);
        take("log", s.log_path);
        take("bind", s.bind_text);
        take("stats_file", s.stats_path);
        take("log_format", s.log_format);
        take("social_file", s.social_path);
        take("postgres_service", s.postgres_service);
        if (auto it = extra.find("postgres_shared"); it != extra.end()) {
            if (it->second != "0" && it->second != "1") throw std::runtime_error("bad postgres_shared (0 or 1)");
            s.postgres_shared = it->second == "1";
            if (s.postgres_shared && s.postgres_service.empty())
                throw std::runtime_error("postgres_shared requires postgres_service");
        }
        take("chat_filter_words", s.filter_words_path);
        if (auto it = extra.find("backups"); it != extra.end()) s.backups = std::clamp(std::atoi(it->second.c_str()), 0, 100);
        if (auto it = extra.find("backup_interval"); it != extra.end()) {
            const auto seconds = parse_ban_duration(it->second);
            if (!seconds || *seconds == kBanForever) throw std::runtime_error("bad backup_interval " + it->second);
            s.backup_interval = *seconds;
        }
        if (auto it = extra.find("pbkdf2_iterations"); it != extra.end())
            s.iterations = static_cast<std::uint32_t>(std::max(1000L, std::strtol(it->second.c_str(), nullptr, 10)));
        if (auto it = extra.find("password_threads"); it != extra.end())
            s.password_threads = std::clamp(std::atoi(it->second.c_str()), 0, 64);
        if (auto it = extra.find("log_max_bytes"); it != extra.end()) s.log_max_bytes = std::strtoull(it->second.c_str(), nullptr, 10);
        if (auto it = extra.find("log_keep"); it != extra.end()) s.log_keep = std::atoi(it->second.c_str());
        if (auto it = extra.find("original_port"); it != extra.end()) {
            const int p = std::atoi(it->second.c_str());
            if (p < -1 || p > 65535) throw std::runtime_error("bad original_port " + it->second);
            s.original_port = p;
        }
        if (auto it = extra.find("sfco_port"); it != extra.end()) {
            if (it->second == "off" || it->second == "-1") s.sfco_port = -1;
            else if (it->second == "any" || it->second == "0") s.sfco_port = 0;
            else {
                const int p = std::atoi(it->second.c_str());
                if (p < 1 || p > 65535) throw std::runtime_error("bad sfco_port " + it->second);
                s.sfco_port = p;
            }
        }
        take("original_rt_key", s.rt_key_path);
        take("original_rt_elf", s.rt_elf_path);
        auto split_path_list = [](std::string_view raw, std::vector<std::string>& dest) {
            std::size_t pos = 0;
            while (pos < raw.size()) {
                const std::size_t sep = raw.find_first_of(";, ", pos) == std::string_view::npos
                                            ? std::string_view::npos
                                            : raw.find_first_of(";,", pos);
                std::string_view part =
                    raw.substr(pos, sep == std::string_view::npos ? std::string_view::npos : sep - pos);
                while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
                while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
                if (!part.empty()) dest.emplace_back(part);
                if (sep == std::string_view::npos) break;
                pos = sep + 1;
            }
        };
        if (auto it = extra.find("sfco_rt_elf"); it != extra.end()) split_path_list(it->second, s.sfco_rt_elf_paths);
        if (auto it = extra.find("sfls_rt_elf"); it != extra.end()) split_path_list(it->second, s.sfls_rt_elf_paths);
        if (auto it = extra.find("sfco_rt_key"); it != extra.end()) split_path_list(it->second, s.sfco_rt_key_paths);
        if (auto it = extra.find("sfls_rt_key"); it != extra.end()) split_path_list(it->second, s.sfls_rt_key_paths);
        if (auto it = extra.find("sfdm_rt_key"); it != extra.end()) split_path_list(it->second, s.sfdm_rt_key_paths);
        take("sfco_missions_file", s.sfco_missions_path);
        take("sfls_missions_file", s.sfls_missions_path);
        if (cfg.sfco_start_port > 0) s.sfco_http_port = cfg.sfco_start_port;
        if (auto it = extra.find("sfdm_http_port"); it != extra.end()) {
            if (it->second == "off" || it->second == "-1") s.sfdm_http_port = -1;
            else if (it->second == "any" || it->second == "0") s.sfdm_http_port = 0;
            else {
                const int p = std::atoi(it->second.c_str());
                if (p < 1 || p > 65535) throw std::runtime_error("bad sfdm_http_port " + it->second);
                s.sfdm_http_port = p;
            }
        }
        if (auto it = extra.find("sfco_https_port"); it != extra.end()) {
            s.sfco_https_port = cfg.sfco_https_port == 0 ? -1 : static_cast<int>(cfg.sfco_https_port);
        }
        if (auto it = extra.find("sfco_dme_port"); it != extra.end()) {
            s.sfco_dme_port = cfg.sfco_dme_port == 0 ? -1 : static_cast<int>(cfg.sfco_dme_port);
        }
        auto uya_port = [&](const char* key) -> std::uint16_t {
            const auto it = extra.find(key);
            if (it == extra.end()) return 0;
            const auto& value = it->second;
            if (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos ||
                std::stoul(value) > 65535) throw std::runtime_error(std::string("bad ") + key);
            return static_cast<std::uint16_t>(std::stoul(value));
        };
        s.uya_backend_mas = uya_port("uya_backend_mas_port");
        s.uya_backend_mls = uya_port("uya_backend_mls_port");
        s.uya_lobby_port = uya_port("uya_lobby_port");
        if (auto it = extra.find("original_rt_encrypt_replies"); it != extra.end()) s.rt_encrypt_replies = it->second != "0";
        if (auto it = extra.find("dns_port"); it != extra.end()) {
            const int p = std::atoi(it->second.c_str());
            if (p < -1 || p > 65535) throw std::runtime_error("bad dns_port " + it->second);
            s.dns_port = p == 0 ? -1 : p;
        }
        take("dns_ip", s.dns_ip);
        take("dns_dnas_ip", s.dns_dnas_ip);
        take("dns_upstream", s.dns_upstream);
        take("dns_names", s.dns_names);
        if (auto it = extra.find("nat_port"); it != extra.end()) {
            const int p = it->second == "off" ? -1 : it->second == "any" ? -3 : std::atoi(it->second.c_str());
            if (p < -3 || p == -2 || p > 65535) throw std::runtime_error("bad nat_port " + it->second);
            s.nat_port = p;
        }
        apply_web_admin_config(extra, s.web);  // 134web1
        // The public player site has its own listener and no admin routes.
        if (auto it = extra.find("player_web"); it != extra.end()) {
            if (it->second != "0" && it->second != "1") throw std::runtime_error("bad player_web (0 or 1)");
            s.player_web.enabled = it->second == "1";
        }
        if (auto it = extra.find("player_web_api_only"); it != extra.end()) {
            if (it->second != "0" && it->second != "1") throw std::runtime_error("bad player_web_api_only (0 or 1)");
            s.player_web.api_only = it->second == "1";
        }
        if (auto it = extra.find("player_web_port"); it != extra.end()) {
            const auto& value = it->second;
            if (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos ||
                std::stoul(value) > 65535) throw std::runtime_error("bad player_web_port");
            s.player_web.port = static_cast<std::uint16_t>(std::stoul(value));
        }
        if (auto it = extra.find("player_web_bind"); it != extra.end()) s.player_web.bind = it->second;
        if (auto it = extra.find("umbrellanet_http_port"); it != extra.end()) {
            const auto& value = it->second;
            if (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos ||
                std::stoul(value) > 65535) throw std::runtime_error("bad umbrellanet_http_port");
            s.umbrellanet_http_port = static_cast<std::uint16_t>(std::stoul(value));
        }
        if (!is_loopback_bind(s.player_web.bind)) throw std::runtime_error("player_web_bind must be loopback; use an HTTPS proxy");
        if (auto it = extra.find("dnas_control"); it != extra.end()) {
            if (it->second != "0" && it->second != "1") throw std::runtime_error("bad dnas_control (0 or 1)");
            s.dnas_control = it->second == "1";
        }
        if (auto it = extra.find("server_role"); it != extra.end()) {
            if (it->second != "all" && it->second != "game" && it->second != "web")
                throw std::runtime_error("bad server_role '" + it->second + "' (all, game, or web)");
            s.role = it->second;
        }
    }
    if (cl.role) {
        if (*cl.role != "all" && *cl.role != "game" && *cl.role != "web")
            throw std::runtime_error("bad --role '" + *cl.role + "' (all, game, or web)");
        s.role = *cl.role;
    }
    if (cl.web_admin) s.web.enabled = true;
    if (cl.web_port_override >= 0) s.web.port = static_cast<std::uint16_t>(cl.web_port_override);
    if (cl.web_bind) s.web.bind = *cl.web_bind;
    if (cl.player_web) s.player_web.enabled = true;
    if (cl.player_web_port_override >= 0) s.player_web.port = static_cast<std::uint16_t>(cl.player_web_port_override);
    if (cl.umbrellanet_http_port_override >= 0) {
        s.umbrellanet_http_port = static_cast<std::uint16_t>(cl.umbrellanet_http_port_override);
        cfg.umbrellanet_http_port = s.umbrellanet_http_port;
    } else {
        s.umbrellanet_http_port = cfg.umbrellanet_http_port;
    }
    if (cl.umbrellanet_https_port_override >= 0)
        cfg.umbrellanet_https_port = static_cast<std::uint16_t>(cl.umbrellanet_https_port_override);
    if (cl.umbrellanet_tls_cert) cfg.umbrellanet_tls_cert = *cl.umbrellanet_tls_cert;
    if (cl.umbrellanet_tls_key) cfg.umbrellanet_tls_key = *cl.umbrellanet_tls_key;
    if (cl.umbrellanet_f1_patch) cfg.umbrellanet_f1_patch_file = *cl.umbrellanet_f1_patch;
    if (cl.umbrellanet_verbose_wire) cfg.umbrellanet_verbose_wire_log = *cl.umbrellanet_verbose_wire;
    if (cl.supervisor_override) cfg.worker_isolation = *cl.supervisor_override;
    if (cl.module_worker) cfg.worker_isolation = false;
    if (s.role == "web") {
        s.web.enabled = true;
        s.player_web.enabled = true;
        s.original_port = -1;
        s.sfco_port = -1;
        s.nat_port = -1;
        s.dns_port = -1;
        cfg.relay_port = 0;
    } else if (s.role == "game") {
        s.player_web.enabled = false;
    }
    apply_web_admin_config({}, s.web);  // a non-loopback --web-bind is refused too
    if (cl.original_port_override != -2) s.original_port = cl.original_port_override;
    if (cl.sfco_port_override != -2) s.sfco_port = cl.sfco_port_override;
    if (cl.dns_port_override != -2) s.dns_port = cl.dns_port_override;
    if (cl.nat_port_override != -2) s.nat_port = cl.nat_port_override;
    if (cl.rt_key) s.rt_key_path = *cl.rt_key;
    if (cl.rt_elf) s.rt_elf_path = *cl.rt_elf;
    auto parse_cli_paths = [](const std::vector<std::string>& src, std::vector<std::string>& dst) {
        if (src.empty()) return;
        dst.clear();
        for (const auto& item : src) {
            std::size_t pos = 0;
            while (pos < item.size()) {
                const std::size_t sep = item.find_first_of(";,", pos);
                std::string_view part =
                    std::string_view(item).substr(pos, sep == std::string::npos ? std::string_view::npos : sep - pos);
                while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
                while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
                if (!part.empty()) dst.emplace_back(part);
                if (sep == std::string::npos) break;
                pos = sep + 1;
            }
        }
    };
    parse_cli_paths(cl.sfco_rt_elfs, s.sfco_rt_elf_paths);
    parse_cli_paths(cl.sfls_rt_elfs, s.sfls_rt_elf_paths);
    parse_cli_paths(cl.sfco_rt_keys, s.sfco_rt_key_paths);
    parse_cli_paths(cl.sfls_rt_keys, s.sfls_rt_key_paths);
    parse_cli_paths(cl.sfdm_rt_keys, s.sfdm_rt_key_paths);
    s.sfco_rt_elf_paths.insert(s.sfco_rt_elf_paths.end(), s.sfls_rt_elf_paths.begin(), s.sfls_rt_elf_paths.end());
    s.sfco_rt_key_paths.insert(s.sfco_rt_key_paths.end(), s.sfls_rt_key_paths.begin(), s.sfls_rt_key_paths.end());
    if (cl.sfco_missions) s.sfco_missions_path = *cl.sfco_missions;
    if (cl.sfls_missions) s.sfls_missions_path = *cl.sfls_missions;
    if (cl.sfco_http_port_override != -2) s.sfco_http_port = cl.sfco_http_port_override;
    if (cl.sfdm_http_port_override != -2) s.sfdm_http_port = cl.sfdm_http_port_override;
    if (cl.sfco_https_port_override != -2) s.sfco_https_port = cl.sfco_https_port_override;
    if (cl.sfco_dme_port_override != -2) s.sfco_dme_port = cl.sfco_dme_port_override;
    if (s.role == "web") {
        s.sfco_port = -1;
        s.sfco_http_port = -1;
        s.sfdm_http_port = -1;
        s.sfco_https_port = -1;
        s.sfco_dme_port = -1;
    }
    if (cl.dns_upstream) s.dns_upstream = *cl.dns_upstream;
    if (cl.bind) s.bind_text = *cl.bind;
    if (cl.public_ip) cfg.public_ip = *cl.public_ip;
    if (cl.accounts) s.accounts_path = *cl.accounts;
    if (cl.policy) s.policy_path = *cl.policy;
    if (cl.log) s.log_path = *cl.log;
    if (cl.stats) s.stats_path = *cl.stats;
    if (cl.social) s.social_path = *cl.social;
    if (cl.log_format) s.log_format = *cl.log_format;
    if (s.log_format != "text" && s.log_format != "json")
        throw std::runtime_error("bad log format '" + s.log_format + "' (text or json)");
    if (cl.mod_policy) {
        const auto policy = parse_mod_policy(*cl.mod_policy);
        if (!policy) throw std::runtime_error("bad mod policy '" + *cl.mod_policy + "' (gameplay, any, cosmetic or none)");
        cfg.mod_policy = *policy;
    }
    if (cl.port_override >= 0 && cl.port_override < 65536) cfg.port = static_cast<std::uint16_t>(cl.port_override);
    if (cl.relay_port_override > 65535) throw std::runtime_error("bad relay port " + std::to_string(cl.relay_port_override));
    if (cl.relay_port_override >= 0) cfg.relay_port = static_cast<std::uint16_t>(cl.relay_port_override);
    if (s.role != "web" && (s.uya_backend_mas || s.uya_backend_mls || s.uya_lobby_port)) {
        if (!s.uya_backend_mas || !s.uya_backend_mls || !s.uya_lobby_port || s.original_port < 0 ||
            s.uya_backend_mas == s.uya_backend_mls || s.uya_lobby_port == s.original_port ||
            s.uya_backend_mas == s.original_port || s.uya_backend_mls == s.original_port ||
            s.uya_backend_mas == s.uya_lobby_port || s.uya_backend_mls == s.uya_lobby_port ||
            s.uya_lobby_port == cfg.port ||
            s.uya_backend_mas == cfg.port || s.uya_backend_mls == cfg.port)
            throw std::runtime_error("shared UYA routing requires an original port and three distinct UYA listener ports");
    }
    bool have_policy = false;
    const std::string policy_text = read_file(s.policy_path, &have_policy);
    if (have_policy) parse_policy_file(policy_text, cfg);
    else if (write_policy) write_file_atomic(s.policy_path, format_policy_file(cfg));  // a first, editable copy
    return s;
}

// 132on2g: --parent-pid. The test scripts pass their own process id, so a server they leave behind (a script killed
// or timed out) stops by itself instead of holding its port.
class ParentWatch {
public:
    explicit ParentWatch(unsigned long pid) : pid_(pid) {
#ifdef _WIN32
        if (pid_) handle_ = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid_));
#endif
    }
    ~ParentWatch() {
#ifdef _WIN32
        if (handle_) CloseHandle(handle_);
#endif
    }
    ParentWatch(const ParentWatch&) = delete;
    ParentWatch& operator=(const ParentWatch&) = delete;
    bool active() const { return pid_ != 0; }
    bool gone() const {
        if (!pid_) return false;
#ifdef _WIN32
        return !handle_ || WaitForSingleObject(handle_, 0) != WAIT_TIMEOUT;
#else
        return kill(static_cast<pid_t>(pid_), 0) != 0 && errno == ESRCH;
#endif
    }

private:
    unsigned long pid_ = 0;
#ifdef _WIN32
    HANDLE handle_ = nullptr;
#endif
};

// 134on5 (ONLINE.md §8.7): the operator's RT key file, parsed; its pair checked (e = 17 then d gives m back); its
// modulus compared with the disc's Medius public key when the operator's own executable is configured. Throws with
// the reason (the server does not start on a key that cannot serve the disc). nullptr: no key configured.
std::shared_ptr<const rtcrypto::RsaKey> load_rt_key(const Settings& s, std::string* detail) {
    if (s.rt_key_path.empty()) return nullptr;
    bool ok = false;
    const std::string text = read_file(s.rt_key_path, &ok);
    if (!ok) throw std::runtime_error("cannot read original_rt_key " + s.rt_key_path);
    std::shared_ptr<rtcrypto::RsaKey> key;
    try {
        key = std::make_shared<rtcrypto::RsaKey>(rtcrypto::parse_rsa_key(text));
    } catch (const std::exception& e) {
        throw std::runtime_error("original_rt_key " + s.rt_key_path + ": " + e.what());
    }
    if (!rtcrypto::rsa_pair_consistent(*key))
        throw std::runtime_error("original_rt_key " + s.rt_key_path + ": d does not invert e = 17 for this n");
    std::string d = s.rt_key_path + " (n " + rtcrypto::to_hex_be(key->n).substr(0, 16) + "..., pair consistent";
    if (!s.rt_elf_path.empty()) {
        const std::string elf = read_file(s.rt_elf_path, &ok);
        if (!ok) throw std::runtime_error("cannot read original_rt_elf " + s.rt_elf_path);
        const auto pub = rtcrypto::read_disc_public_key(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(elf.data()), elf.size()));
        if (!pub) throw std::runtime_error("original_rt_elf " + s.rt_elf_path + " is no ELF holding EE address 0x00492bf0");
        if (*pub != key->n)
            throw std::runtime_error("original_rt_key " + s.rt_key_path + ": n is not the disc's Medius public key "
                                     "(KM_GetMediusPublicKey 0x00352c30 in " + s.rt_elf_path + ")");
        d += ", matches the disc's Medius public key in " + s.rt_elf_path;
    } else {
        d += ", not checked against the disc: set original_rt_elf=";
    }
    *detail = d + ")";
    return key;
}

struct LoadedSfcoKeys {
    std::vector<std::shared_ptr<const rtcrypto::RsaKey>> rsa_keys;
    std::shared_ptr<const rtcrypto::RsaKey> sfdm_key;
    std::optional<rtcrypto::SfcoCertKey> primary_tls;
};

LoadedSfcoKeys load_sfco_rt_keys(const Settings& s, std::string* detail) {
    LoadedSfcoKeys out;
    auto cert_rank = [](std::int32_t app_id) {
        if (app_id == 21064 || app_id == 21074 || app_id == 21514) return 3;
        if (app_id == 21513) return 2;
        if (app_id != 0) return 1;
        return 0;
    };
    auto maybe_promote_tls = [&](const rtcrypto::SfcoCertKey& entry) {
        if (entry.cert.empty()) return;
        if (!out.primary_tls || cert_rank(entry.app_id) > cert_rank(out.primary_tls->app_id)) {
            out.primary_tls = entry;
        }
    };
    auto add_key = [&](rtcrypto::SfcoCertKey entry) -> std::shared_ptr<const rtcrypto::RsaKey> {
        for (const auto& existing : out.rsa_keys) {
            if (existing->n == entry.key.n) {
                maybe_promote_tls(entry);
                return existing;
            }
        }
        auto ptr = std::make_shared<rtcrypto::RsaKey>(entry.key);
        out.rsa_keys.push_back(ptr);
        maybe_promote_tls(entry);
        return ptr;
    };
    for (const auto& elf_path : s.sfco_rt_elf_paths) {
        bool ok = false;
        const std::string elf = read_file(elf_path, &ok);
        if (!ok) throw std::runtime_error("cannot read sfco_rt_elf " + elf_path);
        auto extracted = rtcrypto::read_sfco_elf_keys(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(elf.data()), elf.size()));
        if (extracted.empty()) {
            throw std::runtime_error("sfco_rt_elf " + elf_path + ": no consistent 512-bit RSA key pair found");
        }
        for (auto& entry : extracted) (void)add_key(std::move(entry));
    }
    for (const auto& key_path : s.sfco_rt_key_paths) {
        bool ok = false;
        const std::string text = read_file(key_path, &ok);
        if (!ok) throw std::runtime_error("cannot read sfco_rt_key " + key_path);
        rtcrypto::SfcoCertKey entry;
        try {
            entry = rtcrypto::parse_sfco_cert_key(text);
        } catch (const std::exception& e) {
            throw std::runtime_error("sfco_rt_key " + key_path + ": " + e.what());
        }
        (void)add_key(std::move(entry));
    }
    for (const auto& key_path : s.sfdm_rt_key_paths) {
        bool ok = false;
        const std::string text = read_file(key_path, &ok);
        if (!ok) throw std::runtime_error("cannot read sfdm_rt_key " + key_path);
        rtcrypto::SfcoCertKey entry;
        try {
            entry = rtcrypto::parse_sfco_cert_key(text);
        } catch (const std::exception& e) {
            throw std::runtime_error("sfdm_rt_key " + key_path + ": " + e.what());
        }
        auto added = add_key(std::move(entry));
        if (!out.sfdm_key) out.sfdm_key = std::move(added);
    }
    if (detail && !out.rsa_keys.empty()) {
        *detail = std::to_string(out.rsa_keys.size()) + " verified 512-bit key pair(s)" +
                  (out.sfdm_key ? ", Dark Mirror key ready" : "") +
                  (out.primary_tls ? ", SSL 3.0 certificate ready" : "");
    }
    return out;
}

// 134on5 (online_dns.hpp): the DNS responder's names and upstream from the settings. Throws on a bad address.
struct DnsSetup {
    DnsResponder rules;
    std::optional<std::pair<std::uint32_t, std::uint16_t>> upstream;
    std::string summary;
};
DnsSetup make_dns(const Settings& s) {
    DnsSetup d;
    auto ip_of = [](const std::string& text, const char* what) {
        const auto ip = resolve_ipv4(text);
        if (!ip || *ip == 0) throw std::runtime_error(std::string("bad ") + what + " '" + text + "'");
        return *ip;
    };
    const std::string own_text = s.dns_ip.empty() ? s.cfg.public_ip : s.dns_ip;
    const std::uint32_t own = ip_of(own_text, "dns_ip");
    d.rules.add(kMasHostName, own);
    d.summary = std::string(kMasHostName) + " -> " + own_text;
    if (!s.dns_dnas_ip.empty()) {
        const std::uint32_t dnas = ip_of(s.dns_dnas_ip, "dns_dnas_ip");
        for (const char* n : kDnasHostNames) d.rules.add(n, dnas);
        d.summary += ", gate1.{us,eu,jp}.dnas.playstation.org -> " + s.dns_dnas_ip;
    } else {
        d.summary += ", DNAS names not answered (dns_dnas_ip unset)";
    }
    bool outbreak_dns_enabled = false;
    for (const auto& gm : s.cfg.game_modules) {
        if ((gm.id == "reobf1" || gm.id == "reobf2") && gm.status == "online" && gm.pool_mode == "local") {
            outbreak_dns_enabled = true;
            break;
        }
    }
    if (outbreak_dns_enabled) {
#ifdef OPENMEDIUS_UMBRELLANET
        umbrellanet::openmedius::register_dns_hosts(d.rules, own);
#else
        for (const char* n : kOutbreakHostNames) d.rules.add(n, own);
#endif
        d.summary += ", Outbreak (app01/snap01/regweb/kddi-mmbb) -> " + own_text;
    }
    bool sfco_dns_enabled = false;
    for (const auto& gm : s.cfg.game_modules) {
        if (gm.id == "sfco" && gm.status != "disabled" && gm.pool_mode == "local") {
            sfco_dns_enabled = true;
            break;
        }
    }
    if (sfco_dns_enabled) {
        d.rules.add("combatops.psp.online.scea.com", own);
        d.rules.add("combatopspsp.online.scee.com", own);
        d.rules.add("combatops.psp.online.scee.com", own);
        d.rules.add("blob160.scea.com", own);
        d.summary += ", Combat Ops (scea/scee) -> " + own_text;
    }
    bool sfls_dns_enabled = false;
    for (const auto& gm : s.cfg.game_modules) {
        if (gm.id == "sfls" && gm.status != "disabled" && gm.pool_mode == "local") {
            sfls_dns_enabled = true;
            break;
        }
    }
    if (sfls_dns_enabled) {
        d.rules.add("loganshadow.psp.online.scea.com", own);
        d.rules.add("loganshadowpsp.online.scee.com", own);
        d.rules.add("loganshadow.psp.online.scee.com", own);
        d.rules.add("blob161.scea.com", own);
        if (!sfco_dns_enabled) d.rules.add("blob160.scea.com", own);
        d.summary += ", Logan's Shadow (scea/scee) -> " + own_text;
    }
    bool sfdm_dns_enabled = false;
    for (const auto& gm : s.cfg.game_modules) {
        if (gm.id == "sfdm" && gm.status != "disabled" && gm.pool_mode == "local") {
            sfdm_dns_enabled = true;
            break;
        }
    }
    if (sfdm_dns_enabled) {
        d.rules.add("syphonfilterdm-prod.pdonline.scea.com", own);
        d.rules.add("syphonfilterdm-prod.svo.pdonline.scea.com", own);
        d.rules.add("syphonfilterdm-prod.pdonline.scee.com", own);
        d.rules.add("syphonfilterdm-prod.svo.pdonline.scee.com", own);
        d.rules.add("darkmirror.psp.online.scea.com", own);
        d.rules.add("darkmirror.psp.online.scee.com", own);
        d.rules.add("darkmirrorpsp.online.scee.com", own);
        d.rules.add("blob114.scea.com", own);
        d.summary += ", Dark Mirror (scea/scee) -> " + own_text;
    }
    std::stringstream names(s.dns_names);
    for (std::string item; std::getline(names, item, ',');) {
        item.erase(0, item.find_first_not_of(" \t"));
        item.erase(item.find_last_not_of(" \t") + 1);
        if (item.empty()) continue;
        const auto eq = item.find('=');
        const std::string name = item.substr(0, eq);
        const std::string ip_text = eq == std::string::npos ? own_text : item.substr(eq + 1);
        d.rules.add(name, ip_of(ip_text, "dns_names address"));
        d.summary += ", " + name + " -> " + ip_text;
    }
    if (!s.dns_upstream.empty()) {
        std::string host = s.dns_upstream;
        std::uint16_t port = 53;
        if (const auto colon = host.find(':'); colon != std::string::npos) {
            const int p = std::atoi(host.c_str() + colon + 1);
            if (p <= 0 || p > 65535) throw std::runtime_error("bad dns_upstream '" + s.dns_upstream + "'");
            port = static_cast<std::uint16_t>(p);
            host.resize(colon);
        }
        d.upstream = std::make_pair(ip_of(host, "dns_upstream"), port);
        d.summary += "; other names forwarded to " + s.dns_upstream;
    } else {
        d.summary += "; other names refused (dns_upstream unset)";
    }
    return d;
}

std::string ip_text(std::uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 0xff) + "." + std::to_string((ip >> 8) & 0xff) +
           "." + std::to_string(ip & 0xff);
}

enum class ServerMode { Run, Check, Import, Export, UyaProbe, SharedProbe };

// Dedicated listeners: never load a deployment, open account stores or forward wire/debug logs.
int run_sfco_prelogin(int argc, char** argv) try {
    Settings settings;
    int seconds = 600;
    if (argc < 4 || std::string_view(argv[2]) != "--bind" || argc % 2) return usage();
    const auto ip = parse_ipv4_literal(argv[3]);
    const auto local = [](std::uint32_t addr) {
        return (addr >> 24) == 127 || (addr >> 24) == 10 || (addr >> 20) == 0xac1 || (addr >> 16) == 0xc0a8;
    };
    if (!ip || !local(*ip) || ip_text(*ip) != argv[3]) {
        std::cerr << "Use a private LAN or loopback IPv4 address.\n";
        return 1;
    }
    for (int i = 4; i < argc; i += 2) {
        const std::string_view flag = argv[i], value = argv[i + 1];
        if (flag == "--original-rt-key" && !value.empty()) settings.rt_key_path = value;
        else if ((flag == "--sfco-rt-elf" || flag == "--sfls-rt-elf") && !value.empty())
            settings.sfco_rt_elf_paths.emplace_back(value);
        else if ((flag == "--sfco-rt-key" || flag == "--sfls-rt-key" || flag == "--sfdm-rt-key") && !value.empty())
            settings.sfco_rt_key_paths.emplace_back(value);
        else if (flag == "--run-seconds") {
            auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), seconds);
            if (ec != std::errc{} || end != value.data() + value.size() || seconds < 1 || seconds > 1500) return usage();
        } else return usage();
    }
    std::string detail, sfco_detail;
    const auto key = load_rt_key(settings, &detail);
    const auto sfco_keys = load_sfco_rt_keys(settings, &sfco_detail);
    const bool have_transport_key = (key != nullptr) || !sfco_keys.rsa_keys.empty();
    auto& cfg = settings.cfg;
    cfg.public_ip = ip_text(*ip);
    cfg.original_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.server_name = "Combat Ops local test";
    cfg.usage_policy = "Local pre-login test only. Stop here; do not enter credentials.";
    cfg.privacy_policy = "This test prints stages only. No accounts or tickets are saved.";
    TcpServer rt, web;
    std::string error;
    if (!rt.listen(*ip, cfg.original_port, &error) || !web.listen(*ip, cfg.sfco_start_port, &error)) {
        std::cerr << "Cannot bind both test ports. Check the local address and TCP 10070/10071 availability.\n";
        return 1;
    }
    const auto stage = [](std::string_view name) { std::cout << name << '\n' << std::flush; };
    using Clock = std::chrono::steady_clock;
    struct Peer {
        RtSession session;
        Clock::time_point last;
        bool first = true;
    };
    struct Request {
        HttpParser parser;
        Clock::time_point start = Clock::now();
    };
    std::map<std::uint32_t, Peer> peers;
    std::map<std::uint32_t, Request> requests;
    AccountStore accounts;
    OmegaServer server(accounts, cfg, [&](std::uint32_t id, std::vector<std::uint8_t> data) {
        FrameReader frames;
        frames.feed(data);
        while (const auto f = frames.next()) {
            rt.send(id, peers.at(id).session.seal(RtSession::from_server_frame(*f)));
            switch (f->type) {
            case mid::sfco::UniverseResponse: stage("universe sent"); break;
            case mid::MediusSessionBeginResponse: stage("session begun"); break;
            case mid::SetLocalizationParamsResponse: stage("localization accepted"); break;
            case mid::GetPolicyResponse: stage("policy sent"); break;
            case mid::sfco::TicketLoginResponse: stage("login denied"); break;
            }
        }
    }, [&](std::uint32_t id) { rt.close(id); }, {}, unix_now);
    TcpServer::Events transport, http;
    transport.connected = [&](std::uint32_t id, std::uint32_t addr) {
        if (!local(addr) || peers.size() >= 16) return rt.close(id);
        auto& peer = peers.emplace(id, Peer{RtSession(0, addr), Clock::now()}).first->second;
        peer.session.set_security(key);
        peer.session.set_sfco_keys(sfco_keys.rsa_keys);
        server.on_connect(id, addr, ClientKind::Original);
        stage("TCP connected");
    };
    transport.raw = [&](std::uint32_t id, std::span<const std::uint8_t> bytes) {
        const auto it = peers.find(id);
        if (it == peers.end() || bytes.empty()) return;
        auto& peer = it->second;
        peer.last = Clock::now();
        if (peer.first) {
            peer.first = false;
            if (bytes.front() != rtmsg::ClientHello) {
                stage("unexpected transport");
                return rt.abort(id);
            }
            stage("hello started");
            if (!have_transport_key) {
                stage("stopped: transport key not configured");
                return rt.abort(id);
            }
        }
        const bool hello = peer.session.combat_ops(), secure = peer.session.secure();
        auto out = peer.session.feed(bytes);
        if (!hello && peer.session.combat_ops()) stage("hello accepted");
        if (!secure && peer.session.secure()) stage("secure transport established");
        if (out.close) {
            stage("transport closed");
            return rt.close(id);
        }
        if (out.connected) {
            if (!peer.session.combat_ops() || !out.connect_session_key.empty() ||
                !server.accept_original_client(id, out.app_id, "")) {
                stage("connection refused");
                return rt.close(id);
            }
            stage("application connected");
        }
        if (!out.to_client.empty()) rt.send(id, std::move(out.to_client));
        for (const auto& f : out.medius) {
            switch (f.type) {
            case mid::sfco::Universe:
            case mid::sfco::SessionBegin:
            case mid::MediusSessionBegin:
            case mid::sfco::Localization:
            case mid::GetPolicy:
            case mid::SessionEnd:
            case mid::sfco::TicketLogin:
                server.on_frame(id, f);
                break;
            case mid::DnasSignature: break;  // Discard without inspecting or logging device data.
            default:
                stage("stopped: outside pre-login scope");
                return rt.close(id);
            }
        }
    };
    transport.disconnected = [&](std::uint32_t id) {
        if (peers.erase(id)) server.on_disconnect(id);
    };
    http.connected = [&](std::uint32_t id, std::uint32_t addr) {
        if (!local(addr) || requests.size() >= 16) return web.close(id);
        requests.try_emplace(id);
    };
    http.raw = [&](std::uint32_t id, std::span<const std::uint8_t> bytes) {
        const auto it = requests.find(id);
        if (it == requests.end()) return;
        auto& parser = it->second.parser;
        const auto state = parser.feed(bytes);
        if (state == HttpParser::State::Incomplete) return;
        const auto& req = parser.request();
        HttpResponse response;
        response.content_type = "text/svml";
        if (state == HttpParser::State::Error) response.status = parser.error_status();
        else if (req.method != "GET" || !req.body.empty()) response.status = 405;
        else if (req.path != "/SPYWARSGPS_SVML/" && req.path != "/SPYWARSGPS_SVML/home") response.status = 404;
        else if (req.path == "/SPYWARSGPS_SVML/home") response.body = "<SVML/>";
        else {
            response.body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<SVML><BROWSER_INIT name=\"init\"/>"
                            "<DATA dataType=\"URI\" name=\"homeURI\" value=\"http://" + cfg.public_ip +
                            ":10070/SPYWARSGPS_SVML/home\"/></SVML>";
        }
        web.send(id, response.bytes());
        stage(response.status == 200 ? "SVML sent" : "web request refused");
        requests.erase(it);
        web.close(id);
    };
    http.disconnected = [&](std::uint32_t id) { requests.erase(id); };
    std::signal(SIGINT, [](int) { g_stop = true; });
    std::signal(SIGTERM, [](int) { g_stop = true; });
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    stage("pre-login ready");
    if (!have_transport_key) stage("transport key not configured: hello observation only");
    const auto deadline = Clock::now() + std::chrono::seconds(seconds);
    while (!g_stop && Clock::now() < deadline) {
        rt.poll(10, transport);
        web.poll(10, http);
        const auto now = Clock::now();
        for (const auto& [id, peer] : peers)
            if (now - peer.last > std::chrono::seconds(30)) rt.close(id);
        for (const auto& [id, request] : requests)
            if (now - request.start > std::chrono::seconds(5)) web.close(id);
    }
    stage("pre-login stopped");
    return 0;
} catch (const std::exception&) {
    std::cerr << "Pre-login test failed. Check transport configuration and local listener availability.\n";
    return 1;
}

int run_transport_probe(const Settings& s, int run_seconds, bool include_sfos) {
    const auto ip = resolve_ipv4(s.bind_text);
    if (!ip || !*ip || s.original_port < 0 || !s.postgres_service.empty() || !s.dns_upstream.empty())
        throw std::runtime_error("Transport probe requires a dedicated IPv4 bind and original-client port; no PostgreSQL or DNS upstream");
    std::string key_detail;
    const auto key = load_rt_key(s, &key_detail);
    if (!key || !s.rt_encrypt_replies)
        throw std::runtime_error("Transport probe requires an original-client key and encrypted replies");
    if (run_seconds < 0 || run_seconds > 1500)
        throw std::runtime_error("Transport probe can run for at most 1500 seconds");
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(*ip, static_cast<std::uint16_t>(s.original_port), &error))
        throw std::runtime_error("Transport probe TCP listener: " + error);
    UdpSocket dns;
    std::optional<DnsSetup> dns_config;
    if (s.dns_port > 0) {
        dns_config = make_dns(s);
        if (!dns.open(*ip, static_cast<std::uint16_t>(s.dns_port), &error))
            throw std::runtime_error("Transport probe DNS listener: " + error);
    }

    using Clock = std::chrono::steady_clock;
    struct Peer {
        RtSession rt;
        Clock::time_point last_activity;
    };
    std::map<std::uint32_t, Peer> peers;
    TcpServer::Events events;
    events.connected = [&](std::uint32_t conn, std::uint32_t peer_ip) {
        if (peers.size() >= 32) {
            std::cout << "Transport probe: connection limit reached\n" << std::flush;
            tcp.close(conn);
            return;
        }
        auto it = peers.emplace(conn, Peer{RtSession(0, RtSession::TransportProbe{peer_ip, include_sfos}), Clock::now()}).first;
        it->second.rt.set_security(key);
    };
    events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) {
        const auto it = peers.find(conn);
        if (it == peers.end()) return;
        it->second.last_activity = Clock::now();
        auto out = it->second.rt.feed(bytes);
        for (const auto& line : out.log)
            std::cout << timestamp() << " probe conn " << conn << ": " << line << "\n" << std::flush;
        if (!out.to_client.empty()) tcp.send(conn, std::move(out.to_client));
        if (out.close) tcp.close(conn);
    };
    events.disconnected = [&](std::uint32_t conn) { peers.erase(conn); };
    std::signal(SIGINT, [](int) { g_stop = true; });
    std::signal(SIGTERM, [](int) { g_stop = true; });
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::cout << (include_sfos ? "Shared" : "UYA") << " transport probe listening on " << s.bind_text << ":"
              << tcp.port() << "\n" << std::flush;
    const auto deadline = Clock::now() + std::chrono::seconds(run_seconds ? run_seconds : 1500);
    while (!g_stop && Clock::now() < deadline) {
        tcp.poll(20, events, dns_config ? &dns : nullptr);
        const auto now = Clock::now();
        for (const auto& [conn, peer] : peers)
            if (now - peer.last_activity > std::chrono::seconds(30)) tcp.close(conn);
        if (!dns_config) continue;
        for (int n = 0; n < 64; ++n) {
            const auto request = dns.receive();
            if (!request) break;
            const auto answer = dns_config->rules.handle(request->bytes, false);
            if (!answer.reply.empty()) dns.send_to(request->ip, request->port, answer.reply);
        }
    }
    return 0;
}

int export_web(int argc, char** argv) try {
    if (argc != 4 || (std::string_view(argv[2]) != "player" && std::string_view(argv[2]) != "admin") || !argv[3][0])
        return usage();
    const std::string_view site = argv[2];
    const std::filesystem::path dir = argv[3];
    if (std::filesystem::exists(dir) && (!std::filesystem::is_directory(dir) || !std::filesystem::is_empty(dir)))
        throw std::runtime_error("output directory must be empty");

    std::string page = site == "player" ? player_portal_page("export") : WebAdmin::page("export");
    // Export the same sources as the embedded pages, but externalize the nonce-protected blocks for static hosting.
    const auto extract = [&](std::string_view open, std::string_view close, std::string_view replacement) {
        const auto start = page.find(open);
        if (start == std::string::npos || page.find(open, start + open.size()) != std::string::npos)
            throw std::runtime_error("expected exactly one " + std::string(open) + " block");
        const auto content = start + open.size();
        const auto end = page.find(close, content);
        if (end == std::string::npos) throw std::runtime_error("missing " + std::string(close) + " tag");
        auto block = page.substr(content, end - content);
        page.replace(start, end + close.size() - start, replacement);
        return block;
    };
    const auto css = extract("<style nonce=\"export\">", "</style>", "<link rel=\"stylesheet\" href=\"/site.css\">");
    const auto js = extract("<script nonce=\"export\">", "</script>", "<script src=\"/site.js\" defer></script>");
    write_file_atomic(dir / "site.css", css);
    write_file_atomic(dir / "site.js", js);
    write_file_atomic(dir / "index.html", page);
    std::cout << "Exported the " << site << " site to " << dir << '\n';
    return 0;
} catch (const std::exception& e) {
    std::cerr << "omega_server: export-web: " << e.what() << '\n';
    return 1;
}

void report_player_snapshots(const Settings& s, const PlayerSnapshots& snapshots) {
    AccountStore accounts;
    StatsStore stats({}, 0, s.cfg.max_results);
    SocialStore social;
    std::istringstream a(snapshots[0]), st(snapshots[1]), so(snapshots[2]);
    accounts.load(a);
    stats.load(st);
    social.load(so);
    std::cout << accounts.accounts().size() << " account(s), " << stats.records().size() << " statistics record(s), "
              << stats.results().size() << " completed match(es); social data parsed\n";
}

int run_server(int argc, char** argv, bool service, ServerMode mode = ServerMode::Run) try {
    const std::filesystem::path self_exe =
        modular::resolve_self_executable((argc > 0 && argv && argv[0]) ? argv[0] : "");
    CommandLine cl;
    bool console = !service;
    int run_seconds = 0;
    unsigned long parent_pid = 0;
    std::string data_dir;
    std::string export_dir;
    bool import_empty = false;
    bool relay_any = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : std::string(); };
        if (a == "--config") cl.config_path = next();
        else if (a == "--bind") cl.bind = next();
        else if (a == "--public-ip") cl.public_ip = next();
        else if (a == "--port") cl.port_override = std::atoi(next().c_str());
        else if (a == "--accounts") cl.accounts = next();
        else if (a == "--policy") cl.policy = next();
        else if (a == "--log") cl.log = next();
        else if (a == "--stats") cl.stats = next();
        else if (a == "--social") cl.social = next();
        else if (a == "--log-format") cl.log_format = next();
        else if (a == "--no-console") console = false;
        else if (a == "--run-seconds") run_seconds = std::atoi(next().c_str());
        else if (a == "--mod-policy") cl.mod_policy = next();
        else if (a == "--relay-port") {
            const std::string v = next();
            // 132on2g: "any" opens the relay on a system-picked UDP port (the log's "relay: UDP port" line names it)
            if (v == "any") relay_any = true;
            else cl.relay_port_override = std::atoi(v.c_str());
        }
        else if (a == "--original-port") {
            const std::string v = next();
            cl.original_port_override = v == "any" ? 0 : v == "off" ? -1 : std::atoi(v.c_str());
            if (cl.original_port_override < -1 || cl.original_port_override > 65535) return usage();
        }
        else if (a == "--sfco-port") {
            const std::string v = next();
            if (v.empty()) return usage();
            if (v == "off" || v == "-1") cl.sfco_port_override = -1;
            else if (v == "any" || v == "0") cl.sfco_port_override = 0;
            else {
                char* end = nullptr;
                const long p = std::strtol(v.c_str(), &end, 10);
                if (!end || *end != '\0' || p < 1 || p > 65535) return usage();
                cl.sfco_port_override = static_cast<int>(p);
            }
        }
        else if (a == "--dns") {
            const std::string v = next();
            cl.dns_port_override = v == "off" ? -1 : std::atoi(v.c_str());
            if (cl.dns_port_override < -1 || cl.dns_port_override == 0 || cl.dns_port_override > 65535) return usage();
        }
        else if (a == "--dns-upstream") cl.dns_upstream = next();
        else if (a == "--nat-port") {
            const std::string v = next();
            cl.nat_port_override = v == "off" ? -1 : v == "any" ? -3 : std::atoi(v.c_str());
            if (cl.nat_port_override < -3 || cl.nat_port_override == -2 || cl.nat_port_override == 0 ||
                cl.nat_port_override > 65535)
                return usage();
        }
        else if (a == "--web-admin") cl.web_admin = true;
        else if (a == "--web-port") {
            const std::string v = next();
            cl.web_port_override = std::atoi(v.c_str());
            if (v.empty() || cl.web_port_override < 0 || cl.web_port_override > 65535) return usage();
        }
        else if (a == "--web-bind") cl.web_bind = next();
        else if (a == "--player-web") cl.player_web = true;
        else if (a == "--player-web-port") {
            const std::string v = next();
            cl.player_web_port_override = std::atoi(v.c_str());
            if (v.empty() || cl.player_web_port_override < 0 || cl.player_web_port_override > 65535) return usage();
        }
        else if (a == "--umbrellanet-http-port") {
            const std::string v = next();
            cl.umbrellanet_http_port_override = std::atoi(v.c_str());
            if (v.empty() || cl.umbrellanet_http_port_override < 0 || cl.umbrellanet_http_port_override > 65535)
                return usage();
        }
        else if (a == "--umbrellanet-https-port") {
            const std::string v = next();
            cl.umbrellanet_https_port_override = std::atoi(v.c_str());
            if (v.empty() || cl.umbrellanet_https_port_override < 0 || cl.umbrellanet_https_port_override > 65535)
                return usage();
        }
        else if (a == "--umbrellanet-tls-cert") cl.umbrellanet_tls_cert = next();
        else if (a == "--umbrellanet-tls-key") cl.umbrellanet_tls_key = next();
        else if (a == "--umbrellanet-f1-patch") cl.umbrellanet_f1_patch = next();
        else if (a == "--umbrellanet-verbose-wire") cl.umbrellanet_verbose_wire = true;
        else if (a == "--role") cl.role = next();
        else if (a == "--web-only") cl.role = "web";
        else if (a == "--game-only") cl.role = "game";
        else if (a == "--original-rt-key") cl.rt_key = next();
        else if (a == "--original-rt-elf") cl.rt_elf = next();
        else if (a == "--sfco-rt-elf") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfco_rt_elfs.push_back(v);
        }
        else if (a == "--sfls-rt-elf") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfls_rt_elfs.push_back(v);
        }
        else if (a == "--sfco-rt-key") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfco_rt_keys.push_back(v);
        }
        else if (a == "--sfls-rt-key") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfls_rt_keys.push_back(v);
        }
        else if (a == "--sfdm-rt-key") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfdm_rt_keys.push_back(v);
        }
        else if (a == "--sfco-missions") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfco_missions = v;
        }
        else if (a == "--sfls-missions") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.sfls_missions = v;
        }
        else if (a == "--sfco-http-port" || a == "--sfdm-http-port" || a == "--sfco-https-port" ||
                 a == "--sfco-dme-port") {
            const std::string v = next();
            if (v.empty()) return usage();
            int parsed = -2;
            if (v == "off" || v == "0") parsed = -1;
            else if (v == "any") parsed = 0;
            else {
                char* end = nullptr;
                const long p = std::strtol(v.c_str(), &end, 10);
                if (!end || *end != '\0' || p < 1 || p > 65535) return usage();
                parsed = static_cast<int>(p);
            }
            if (a == "--sfco-http-port") cl.sfco_http_port_override = parsed;
            else if (a == "--sfdm-http-port") cl.sfdm_http_port_override = parsed;
            else if (a == "--sfco-https-port") cl.sfco_https_port_override = parsed;
            else cl.sfco_dme_port_override = parsed;
        }
        else if (a == "--parent-pid") parent_pid = std::strtoul(next().c_str(), nullptr, 10);
        else if (a == "--supervisor") cl.supervisor_override = true;
        else if (a == "--no-supervisor") cl.supervisor_override = false;
        else if (a == "--module-worker") {
            const std::string v = next();
            if (v.empty()) return usage();
            cl.module_worker = v;
        }
        else if (a == "--worker-index") {
            cl.worker_index = static_cast<std::uint32_t>(std::strtoul(next().c_str(), nullptr, 10));
        }
        else if (a == "--advertised-ports") {
            const auto decoded = modular::AdvertisedPorts::decode(next());
            if (!decoded) return usage();
            cl.advertised_ports = *decoded;
        }
        else if (a == "--advertised-nat-port") {
            const int p = std::atoi(next().c_str());
            if (p < 0 || p > 65535) return usage();
            cl.advertised_nat_port_override = p;
        }
        else if (a == "--data-dir") data_dir = next();
        else if (a == "--empty" && mode == ServerMode::Import) import_empty = true;
        else if (a == "--export-dir" && mode == ServerMode::Export) export_dir = next();
        else if (a == "--service") continue;
        else return usage();
    }
    Settings s;
    if (mode == ServerMode::Export && export_dir.empty()) return usage();
    const auto export_path = export_dir.empty() ? std::filesystem::path{} : std::filesystem::absolute(export_dir);
    try {
        if (!data_dir.empty()) std::filesystem::current_path(data_dir);
        s = load_settings(cl, mode == ServerMode::Run);
    } catch (const std::exception& e) {
        std::cerr << "omega_server: " << e.what() << "\n";
        return 1;
    }
    if (mode == ServerMode::UyaProbe || mode == ServerMode::SharedProbe)
        return run_transport_probe(s, run_seconds, mode == ServerMode::SharedProbe);
    if (mode == ServerMode::Import || mode == ServerMode::Export) {
        if (s.postgres_service.empty()) throw std::runtime_error("set postgres_service in the server configuration");
        if (mode == ServerMode::Import) {
            PlayerSnapshots snapshots;
            if (!import_empty) {
                const std::string* paths[] = {&s.accounts_path, &s.stats_path, &s.social_path};
                for (std::size_t i = 0; i < snapshots.size(); ++i) {
                    bool ok = false;
                    snapshots[i] = read_file(*paths[i], &ok);
                    if (!ok) throw std::runtime_error("cannot read migration source " + *paths[i]);
                }
            }
            report_player_snapshots(s, snapshots);
            PostgresPlayerStore storage(s.postgres_service, PostgresAccess::Exclusive);
            storage.initialize(snapshots);
            if (storage.read_all() != snapshots)
                throw std::runtime_error("PostgreSQL: imported data does not match the source");
            std::cout << "Player data imported and verified.\n";
        } else {
            if (!std::filesystem::is_directory(export_path) || !std::filesystem::is_empty(export_path))
                throw std::runtime_error("export destination must be an existing, empty private directory");
            PostgresPlayerStore storage(s.postgres_service, PostgresAccess::Exclusive);
            const auto snapshots = storage.read_all();
            report_player_snapshots(s, snapshots);
            write_file_atomic(export_path / "omega_accounts.txt", snapshots[0]);
            write_file_atomic(export_path / "omega_stats.txt", snapshots[1]);
            write_file_atomic(export_path / "omega_social.txt", snapshots[2]);
            std::cout << "Player data exported.\n";
        }
        return 0;
    }
    if (mode == ServerMode::Check) {
        // 133on1 (ONLINE_DEPLOY.md §6): the config, the bind address and each store parsed as the server would read
        // them, without opening a port or writing a file (a store that does not parse is reported, not recovered).
        int bad = 0;
        auto report = [&](const std::string& what, bool ok, const std::string& detail) {
            std::cout << (ok ? "ok    " : "FAIL  ") << what << (detail.empty() ? "" : ": " + detail) << "\n";
            if (!ok) ++bad;
        };
        report("config", true, cl.config_path.empty() ? "defaults (no --config)" : cl.config_path);
        const auto ip = s.bind_text == "0.0.0.0" ? std::optional<std::uint32_t>(0) : resolve_ipv4(s.bind_text);
        report("bind address", ip.has_value(), s.bind_text + ":" + std::to_string(s.cfg.port));
        auto store = [&](const std::string& what, const std::string& path, const std::function<std::string()>& load) {
            if (!std::filesystem::exists(path)) return report(what, true, path + " (absent: created at the first save)");
            try {
                report(what, true, path + " (" + load() + ")");
            } catch (const std::exception& e) {
                report(what, false, path + ": " + e.what());
            }
        };
        if (!s.postgres_service.empty()) {
            try {
                PostgresPlayerStore storage(s.postgres_service, PostgresAccess::ReadOnly);
                report_player_snapshots(s, storage.read_all());
                report("PostgreSQL", true, s.postgres_shared ? "player data parsed (shared mode configured)" : "player data parsed");
            } catch (const std::exception& e) {
                report("PostgreSQL", false, e.what());
            }
        } else {
            store("accounts", s.accounts_path, [&] {
                AccountStore a(s.accounts_path, s.iterations);
                a.load();
                return std::to_string(a.accounts().size()) + " account(s)";
            });
            store("stats", s.stats_path, [&] {
                StatsStore st(s.stats_path, 0, s.cfg.max_results, 0);
                st.load();
                return std::string("parsed");
            });
            store("social", s.social_path, [&] {
                SocialStore so(s.social_path);
                so.load();
                return std::string("parsed");
            });
        }
        if (!s.filter_words_path.empty()) {
            bool ok = false;
            (void)read_file(s.filter_words_path, &ok);
            report("chat_filter_words", ok, s.filter_words_path);
        }
        report("policy", true, std::filesystem::exists(s.policy_path) ? s.policy_path : s.policy_path + " (absent: the defaults)");
        if (!s.rt_key_path.empty()) {  // 134on5
            try {
                std::string detail;
                (void)load_rt_key(s, &detail);
                report("original_rt_key", true, detail);
            } catch (const std::exception& e) {
                report("original_rt_key", false, e.what());
            }
        }
        if (!s.sfco_rt_elf_paths.empty() || !s.sfco_rt_key_paths.empty() || !s.sfdm_rt_key_paths.empty()) {
            try {
                std::string sfco_detail;
                (void)load_sfco_rt_keys(s, &sfco_detail);
                report("sfco_rt", true, sfco_detail);
            } catch (const std::exception& e) {
                report("sfco_rt", false, e.what());
            }
        }
        const auto web_detail = [](const auto& web) {
            if (!web.enabled) return std::string("off");
            return "on, http://" + web.bind + ":" + std::to_string(web.port) +
                   (web.api_only ? "/api/ (loopback only; API only)" : "/ (loopback only; embedded UI)");
        };
        report("web admin", true, web_detail(s.web));
        report("player portal", true, web_detail(s.player_web));
        if (s.dns_port > 0) {
            try {
                report("dns", true, "UDP " + std::to_string(s.dns_port) + ": " + make_dns(s).summary);
            } catch (const std::exception& e) {
                report("dns", false, e.what());
            }
        }
        std::cout << (bad ? "CHECK FAILED" : "CHECK OK") << "\n";
        return bad ? 1 : 0;
    }

    const bool is_worker = cl.module_worker.has_value();
    const std::string worker_mod = is_worker ? *cl.module_worker : std::string{};
    const bool is_supervisor = (!is_worker && s.role != "web" && s.cfg.worker_isolation);
    const bool multi_proc_stores = (is_supervisor || is_worker);
    if (multi_proc_stores && !s.postgres_service.empty()) {
        s.postgres_shared = true;
    }
    if (is_worker) {
        console = false;
        service = true;
        s.dns_port = -1;
        s.web.enabled = false;
        s.player_web.enabled = false;
        s.dnas_control = false;
        const std::filesystem::path lp(s.log_path);
        const std::string stem = lp.stem().string().empty() ? "omega_server" : lp.stem().string();
        const std::string ext = lp.extension().string().empty() ? ".log" : lp.extension().string();
        s.log_path = (lp.parent_path() / (stem + "_" + worker_mod + ext)).string();
    }

    RotatingLog log_file;
    if (!log_file.open(s.log_path, s.log_max_bytes, s.log_keep))
        std::cerr << "omega_server: cannot open the log " << s.log_path << " (logging to stdout only)\n";
    std::mutex log_mutex;
    bool json_log = s.log_format == "json";
    WebAdmin* web_log = nullptr;  // 134web1: the web admin's log tail (set once it exists)
    auto log = [&](const std::string& line) {
        std::lock_guard<std::mutex> lock(log_mutex);
        const std::string prefixed = is_worker ? ("[" + worker_mod + "] " + line) : line;
        const std::string stamped = json_log ? json_log_line(prefixed) : timestamp() + " " + prefixed;
        if (!service) std::cout << stamped << "\n" << std::flush;
        log_file.write_line(stamped);
        if (web_log) web_log->note_log(json_log ? timestamp() + " " + prefixed : stamped);
    };

    std::unique_ptr<PostgresPlayerStore> postgres;
    if (!s.postgres_service.empty()) {
        postgres = std::make_unique<PostgresPlayerStore>(
            s.postgres_service, s.postgres_shared ? PostgresAccess::Shared : PostgresAccess::Exclusive);
        log(s.postgres_shared ? "player data: PostgreSQL (shared writers)" : "player data: PostgreSQL (exclusive writer)");
    }

    const auto bind_ip = s.bind_text == "0.0.0.0" ? std::optional<std::uint32_t>(0) : resolve_ipv4(s.bind_text);
    if (!bind_ip) {
        std::cerr << "omega_server: bad bind address " << s.bind_text << "\n";
        log("omega_server: bad bind address " + s.bind_text);
        return 1;
    }

    const bool worker_is_outbreak = is_worker && modular::is_outbreak_module(worker_mod);
    const bool worker_is_psp =
        is_worker && (games::is_psp_syphon_game(worker_mod) ||
                      (!worker_is_outbreak && worker_mod != "sfos" && worker_mod != "rcuya"));

    TcpServer tcp;
    std::optional<modular::PortOrAdminFrontRouter> sup_port_router;
    std::optional<modular::RtInspectSpliceRouter> sup_mas_router, sup_sfco_mls_router, sup_psp_dme_router;
    std::optional<modular::DirectTcpSpliceRouter> sup_uya_dme_router;
    std::optional<modular::SvoFrontRouter> sup_svo_router;
#ifdef OPENMEDIUS_UMBRELLANET
    std::optional<modular::OutbreakFrontRouter> sup_outbreak_router;
#endif
    std::unique_ptr<modular::ModuleSupervisor> supervisor;
    std::string error;

    if (is_worker) {
        if (!worker_is_outbreak) {
            tcp.expect_proxy_line(true);
            if (!tcp.listen(0x7f000001u, 0, &error)) {
                log("worker tcp listen failed: " + error);
                return 1;
            }
        }
    } else if (!is_supervisor) {
        tcp.expect_proxy_line(s.cfg.port_behind_tls);
        if (s.role != "web" && !tcp.listen(s.cfg.port_behind_tls ? 0x7f000001u : *bind_ip, s.cfg.port, &error)) {
            std::cerr << "omega_server: listen on " << s.bind_text << ":" << std::to_string(s.cfg.port) << " failed: " << error << "\n";
            log("omega_server: listen on " + s.bind_text + ":" + std::to_string(s.cfg.port) + " failed: " + error);
            return 1;
        }
    }
    const std::string first_bind = s.bind_text;
    std::uint16_t first_port = s.role == "web" ? s.cfg.port : tcp.port();
    const std::uint16_t first_relay_port = s.cfg.relay_port;
    UdpSocket udp;
    const bool want_relay_udp =
        (!is_supervisor && s.role != "web" && (!is_worker || worker_mod == "sfos") && (s.cfg.relay_port || relay_any));
    if (want_relay_udp && !udp.open(*bind_ip, relay_any ? 0 : s.cfg.relay_port, &error)) {
        std::cerr << "omega_server: relay UDP port " << s.bind_text << ":" << s.cfg.relay_port << " failed: " << error << "\n";
        log("omega_server: relay UDP port " + std::to_string(s.cfg.relay_port) + " failed: " + error);
        return 1;
    }

    // 133on1: the original clients' listener (SCE-RT); their connection ids carry kOriginalConn so the server core
    // and the TCP servers keep them apart. Dedicated Combat Ops SCE-RT connections on sfco_tcp also carry
    // kSfcoListenerConn inside rt_sessions / rt_live.
    TcpServer original, sfco_tcp;
    constexpr std::uint32_t kOriginalConn = 0x40000000u;
    constexpr std::uint32_t kSfcoListenerConn = 0x20000000u;
    const bool original_open = is_worker ? (!worker_is_outbreak) : (!is_supervisor && s.role != "web" && s.original_port >= 0);
    if (original_open) {
        if (is_worker) {
            original.expect_proxy_line(true);
            if (!original.listen(0x7f000001u, 0, &error)) {
                log("worker original-client port failed: " + error);
                return 1;
            }
        } else if (!original.listen(*bind_ip, static_cast<std::uint16_t>(s.original_port), &error)) {
            std::cerr << "omega_server: original-client port " << s.original_port << " failed: " << error << "\n";
            log("omega_server: original-client port " + std::to_string(s.original_port) + " failed: " + error);
            return 1;
        }
    }
    const bool sfco_shares_original =
        (!is_worker && !is_supervisor && original_open && s.sfco_port > 0 && s.original_port > 0 && s.sfco_port == s.original_port);
    const bool sfco_tcp_open = (!is_worker && !is_supervisor && s.role != "web" && s.sfco_port >= 0 && !sfco_shares_original);
    if (sfco_tcp_open && !sfco_tcp.listen(*bind_ip, static_cast<std::uint16_t>(s.sfco_port), &error)) {
        std::cerr << "omega_server: sfco-port " << s.sfco_port << " failed: " << error << "\n";
        log("omega_server: sfco-port " + std::to_string(s.sfco_port) + " failed: " + error);
        return 1;
    }
    std::map<std::uint32_t, RtSession> rt_sessions;
    TcpServer uya_lobby;
    Sha256Digest uya_secret{};
    std::optional<UyaGateway> uya_mas_gateway, uya_mls_gateway;
    struct UyaLobbyPeer {
        RtSession rt;
        std::uint32_t peer_ip;
        std::uint64_t started;
    };
    std::map<std::uint32_t, UyaLobbyPeer> uya_lobby_peers;
    struct RtLive {
        std::uint16_t index = 0;
        std::uint32_t peer_ip = 0;
        std::uint64_t last_ms = 0;
        bool closing = false;
        bool seed_checked = false;
        std::size_t skip_tx_bytes = 0;
        std::vector<std::uint8_t> seed_buf;
    };
    std::map<std::uint32_t, RtLive> rt_live;
    constexpr std::uint64_t kRtIdleMs = 120000;
    UdpSocket nat_socket;
    if (!is_worker && s.original_port >= 0 && s.nat_port != -1) {
        const std::uint16_t fallback_nat =
            original_open ? original.port() : (s.original_port > 0 ? static_cast<std::uint16_t>(s.original_port) : 0);
        const std::uint16_t want = s.nat_port > 0 ? static_cast<std::uint16_t>(s.nat_port) : s.nat_port == -3 ? 0 : fallback_nat;
        if (nat_socket.open(*bind_ip, want, &error))
            log("original clients: NAT service on UDP " + s.bind_text + ":" + std::to_string(nat_socket.port()) +
                " (the MGCL host's address resolution, ONLINE.md 8.7)");
        else
            log("omega_server: NAT service UDP port " + std::to_string(want) + " failed: " + error +
                " (original clients cannot host games)");
    }
    // 134on5: the RT key (a retail client with security on) and the DNS responder; both refuse to start on a bad
    // setting rather than run half-configured.
    // 134web1 (ONLINE_DEPLOY.md §14): the web admin page, its own raw listener polled in this loop. Off by default;
    // the bind is loopback (load_settings refuses any other).
    TcpServer web_tcp;
    bool web_open = false;
    if (s.web.enabled) {
        const auto web_ip = resolve_ipv4(s.web.bind);
        if (!web_ip || !web_tcp.listen(*web_ip, s.web.port, &error)) {
            std::cerr << "omega_server: web admin " << s.web.bind << ":" << s.web.port << " failed: " << error << "\n";
            log("omega_server: web admin " + s.web.bind + ":" + std::to_string(s.web.port) + " failed: " + error);
            return 1;
        }
        web_open = true;
    }
    WebAdmin web(
        s.web, [&](std::uint32_t conn, std::vector<std::uint8_t> bytes) { web_tcp.send(conn, std::move(bytes)); },
        [&](std::uint32_t conn) { web_tcp.close(conn); }, log, unix_now);
    web.set_port(web_open ? web_tcp.port() : s.web.port);
    web.set_version("omega_server (PORT-ONLY), protocol " + std::to_string(kProtocolVersion) + ", built " + __DATE__);
    web.set_process_info(process_info);
    if (web_open) {
        {
            std::lock_guard<std::mutex> lock(log_mutex);
            web_log = &web;
        }
        log("web admin (PORT-ONLY): http://" + s.web.bind + ":" + std::to_string(web_tcp.port()) +
            (s.web.api_only ? "/api/ (loopback only; serve the exported dashboard separately)"
             : "/ (loopback only; from elsewhere: ssh -L " + std::to_string(web_tcp.port()) + ":" + s.web.bind + ":" +
               std::to_string(web_tcp.port()) + " user@this-host; sign in with admin_token or an admin account)"));
    }
    TcpServer::Events web_events;
    web_events.connected = [&](std::uint32_t conn, std::uint32_t ip) { web.on_connect(conn, ip); };
    web_events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) { web.on_bytes(conn, bytes); };
    web_events.frame = [](std::uint32_t, const Frame&) {};
    web_events.disconnected = [&](std::uint32_t conn) { web.on_disconnect(conn); };
    TcpServer player_web_tcp;
    const bool player_web_open = s.player_web.enabled;
    if (player_web_open) {
        const auto ip = resolve_ipv4(s.player_web.bind);
        if (!ip || !player_web_tcp.listen(*ip, s.player_web.port, &error)) {
            log("player portal listener failed: " + error);
            return 1;
        }
        log("player portal: loopback port " + std::to_string(player_web_tcp.port()) +
            (s.player_web.api_only ? " (API only; serve the exported portal separately)" : " (HTTPS proxy required for public access)"));
    }
    WebPlayers player_web(s.player_web,
        [&](std::uint32_t conn, std::vector<std::uint8_t> bytes) { player_web_tcp.send(conn, std::move(bytes)); },
        [&](std::uint32_t conn) { player_web_tcp.close(conn); }, log, unix_now);
    player_web.set_port(player_web_open ? player_web_tcp.port() : s.player_web.port);
    TcpServer::Events player_web_events;
    player_web_events.connected = [&](std::uint32_t conn, std::uint32_t ip) { player_web.on_connect(conn, ip); };
    player_web_events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) { player_web.on_bytes(conn, bytes); };
    player_web_events.frame = [](std::uint32_t, const Frame&) {};
    player_web_events.disconnected = [&](std::uint32_t conn) { player_web.on_disconnect(conn); };
    struct WebLogReset {  // the log lambda must not reach the web admin after it is gone
        std::mutex& m;
        WebAdmin*& p;
        ~WebLogReset() {
            std::lock_guard<std::mutex> lock(m);
            p = nullptr;
        }
    } web_log_reset{log_mutex, web_log};
    std::shared_ptr<const rtcrypto::RsaKey> rt_key;
    LoadedSfcoKeys sfco_rt;
    std::optional<DnsSetup> dns_setup;
    UdpSocket dns_socket, dns_upstream_socket;
    DnsForwarder dns_forwarder;
    try {
        std::string detail;
        rt_key = load_rt_key(s, &detail);
        if (rt_key) log("original clients: RT security key " + detail);
        if (!s.sfco_rt_elf_paths.empty() || !s.sfco_rt_key_paths.empty() || !s.sfdm_rt_key_paths.empty()) {
            std::string sfco_detail;
            sfco_rt = load_sfco_rt_keys(s, &sfco_detail);
            if (!sfco_detail.empty()) log("Combat Ops RT security: " + sfco_detail);
        }
        if (s.role != "web" && s.uya_lobby_port) {
            if (!rt_key || !s.rt_encrypt_replies)
                throw std::runtime_error("shared UYA routing requires encrypted original RT with a verified key");
            const char* configured = std::getenv("OPENMEDIUS_UYA_HANDOFF_SECRET_FILE");
            const std::filesystem::path secret_path = configured ? configured : "";
            if (!secret_path.is_absolute() || !std::filesystem::is_regular_file(secret_path))
                throw std::runtime_error("set OPENMEDIUS_UYA_HANDOFF_SECRET_FILE to a private 32-byte file");
#ifndef _WIN32
            using std::filesystem::perms;
            const auto mode = std::filesystem::status(secret_path).permissions();
            if ((mode & (perms::group_write | perms::others_all)) != perms::none)
                throw std::runtime_error("the UYA handoff secret must not be group-writable or accessible to others");
#endif
            std::ifstream secret(secret_path, std::ios::binary);
            if (!secret.read(reinterpret_cast<char*>(uya_secret.data()), uya_secret.size()) ||
                secret.peek() != std::char_traits<char>::eof())
                throw std::runtime_error("the UYA handoff secret file must contain exactly 32 raw bytes");
            if (!uya_lobby.listen(*bind_ip, s.uya_lobby_port, &error))
                throw std::runtime_error("shared UYA lobby listener could not start: " + error);
            uya_mas_gateway.emplace(s.uya_backend_mas, uya_secret);
            uya_mls_gateway.emplace(s.uya_backend_mls, uya_secret);
            log("UYA gateway: shared original-client ingress, with lobby on TCP " + std::to_string(uya_lobby.port()));
        }
        if (s.dns_port > 0) dns_setup = make_dns(s);
    } catch (const std::exception& e) {
        std::cerr << "omega_server: " << e.what() << "\n";
        log("omega_server: " + std::string(e.what()));
        return 1;
    }
    if (dns_setup) {
        if (!dns_socket.open(*bind_ip, static_cast<std::uint16_t>(s.dns_port), &error)) {
            std::cerr << "omega_server: DNS UDP port " << s.dns_port << " failed: " << error << "\n";
            log("omega_server: DNS UDP port " + std::to_string(s.dns_port) + " failed: " + error);
            return 1;
        }
        if (dns_setup->upstream && !dns_upstream_socket.open(0, 0, &error)) {
            log("omega_server: DNS upstream socket failed: " + error);
            return 1;
        }
        log("dns (PORT-ONLY): UDP " + s.bind_text + ":" + std::to_string(dns_socket.port()) + "; " + dns_setup->summary);
    }

    std::mutex console_mutex;
    std::deque<std::string> console_lines;
    if (console) {
        std::thread([&] {
            std::string line;
            while (std::getline(std::cin, line)) {
                std::lock_guard<std::mutex> lock(console_mutex);
                console_lines.push_back(line);
            }
        }).detach();
    }
    std::signal(SIGINT, [](int) { g_stop = true; });
    std::signal(SIGTERM, [](int) { g_stop = true; });  // 132on2d: a service manager's stop (systemd, ONLINE_DEPLOY.md)
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);  // 134az1: a write to a reset connection fails with EPIPE (online_tcp.cpp kSendFlags)
#endif
    const ParentWatch parent(parent_pid);
    if (parent.active() && parent.gone()) {
        log("omega_server: parent process " + std::to_string(parent_pid) + " is not running; not starting");
        return 1;
    }
    auto steady_ms = [] {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::steady_clock::now().time_since_epoch())
                                              .count());
    };
    const auto start = std::chrono::steady_clock::now();

    OmegaServer* active_server = nullptr;
    if (is_supervisor) {
        if (!sup_port_router.emplace().start(
                *bind_ip, s.cfg.port, s.cfg.port_behind_tls,
                [&]() -> std::uint16_t {
                    const auto* r = supervisor ? supervisor->ready_for("sfos") : nullptr;
                    return r ? r->port : 0;
                },
                {}, {}, &error)) {
            std::cerr << "omega_server: listen on " << s.bind_text << ":" << std::to_string(s.cfg.port) << " failed: " << error << "\n";
            log("omega_server: listen on " + s.bind_text + ":" + std::to_string(s.cfg.port) + " failed: " + error);
            return 1;
        }
        first_port = sup_port_router->port();

        auto resolve_rt_worker_port = [&](std::int32_t app_id, bool for_dme) -> std::uint16_t {
            if (!supervisor) return 0;
            std::string gid;
            if (active_server) {
                gid = active_server->game_id_for_app(app_id);
            } else if (games::is_sfdm(app_id)) {
                gid = "sfdm";
            } else if (games::is_sfls(app_id)) {
                gid = "sfls";
            } else if (games::is_sfco(app_id)) {
                gid = "sfco";
            } else if (app_id == 10684 || app_id == 10683) {
                gid = "rcuya";
            }
            if (gid.empty() || gid == "sfos") {
                for (const auto& gm : (active_server ? active_server->config().game_modules : s.cfg.game_modules)) {
                    if (std::find(gm.app_ids.begin(), gm.app_ids.end(), app_id) != gm.app_ids.end()) {
                        gid = gm.id;
                        break;
                    }
                }
                if (gid.empty()) gid = "sfos";
            }
            if (active_server) {
                if (const auto* gm = active_server->find_game_module(gid)) {
                    if (gm->status == "disabled") return 0;
                }
            }
            const auto* r = supervisor->ready_for(gid);
            if (!r) return 0;
            return for_dme ? r->dme_port : r->rt_port;
        };

        if (s.original_port >= 0) {
            if (!sup_mas_router.emplace().start(
                    *bind_ip, static_cast<std::uint16_t>(s.original_port), false, rt_key, sfco_rt.rsa_keys,
                    [resolve_rt_worker_port](std::int32_t app_id) { return resolve_rt_worker_port(app_id, false); },
                    &error)) {
                std::cerr << "omega_server: original-client port " << s.original_port << " failed: " << error << "\n";
                log("omega_server: original-client port " + std::to_string(s.original_port) + " failed: " + error);
                return 1;
            }
            if (!nat_socket.is_open() && s.nat_port != -1 && s.original_port == 0) {
                std::string ign;
                if (nat_socket.open(*bind_ip, 0, &ign))
                    log("original clients: NAT service on UDP " + s.bind_text + ":" + std::to_string(nat_socket.port()));
            }
        }
        const bool sup_sfco_separate =
            (s.sfco_port >= 0 && !(s.original_port > 0 && s.sfco_port > 0 && s.sfco_port == s.original_port));
        if (sup_sfco_separate) {
            if (!sup_sfco_mls_router.emplace().start(
                    *bind_ip, static_cast<std::uint16_t>(s.sfco_port), false, rt_key, sfco_rt.rsa_keys,
                    [resolve_rt_worker_port](std::int32_t app_id) { return resolve_rt_worker_port(app_id, false); },
                    &error)) {
                std::cerr << "omega_server: sfco-port " << s.sfco_port << " failed: " << error << "\n";
                log("omega_server: sfco-port " + std::to_string(s.sfco_port) + " failed: " + error);
                return 1;
            }
        }
        if (s.original_port >= 0 && !uya_mas_gateway) {
            const std::uint16_t want_uya_dme = (s.original_port == 0) ? 0 : s.cfg.uya_dme_port;
            std::string uya_err;
            if (!sup_uya_dme_router.emplace().start(
                    *bind_ip, want_uya_dme,
                    [&]() -> std::uint16_t {
                        const auto* r = supervisor ? supervisor->ready_for("rcuya") : nullptr;
                        return r ? r->uya_dme_port : 0;
                    },
                    &uya_err)) {
                if (want_uya_dme == 0 ||
                    !sup_uya_dme_router->start(
                        *bind_ip, 0,
                        [&]() -> std::uint16_t {
                            const auto* r = supervisor ? supervisor->ready_for("rcuya") : nullptr;
                            return r ? r->uya_dme_port : 0;
                        },
                        &uya_err)) {
                    log("supervisor: UYA DME router failed: " + uya_err);
                    sup_uya_dme_router.reset();
                }
            }
        }
        const bool have_any_psp_key = !sfco_rt.rsa_keys.empty() || rt_key != nullptr;
        if ((s.original_port >= 0 || s.sfco_port >= 0) && s.sfco_dme_port != -1 &&
            (have_any_psp_key || s.sfco_dme_port >= 0)) {
            const bool ephemeral_rt = (sup_sfco_separate && s.sfco_port == 0) || (!sup_sfco_separate && s.original_port == 0);
            const std::uint16_t want_psp_dme =
                s.sfco_dme_port > 0 ? static_cast<std::uint16_t>(s.sfco_dme_port)
                                    : ((s.sfco_dme_port == 0 || ephemeral_rt) ? 0 : 10074);
            std::string psp_err;
            if (!sup_psp_dme_router.emplace().start(
                    *bind_ip, want_psp_dme, true, rt_key, sfco_rt.rsa_keys,
                    [resolve_rt_worker_port](std::int32_t app_id) { return resolve_rt_worker_port(app_id, true); },
                    &psp_err)) {
                if (want_psp_dme == 0 ||
                    !sup_psp_dme_router->start(
                        *bind_ip, 0, true, rt_key, sfco_rt.rsa_keys,
                        [resolve_rt_worker_port](std::int32_t app_id) { return resolve_rt_worker_port(app_id, true); },
                        &psp_err)) {
                    log("supervisor: PSP DME router failed: " + psp_err);
                    sup_psp_dme_router.reset();
                }
            }
        }
        if (s.sfco_http_port >= 0 || s.sfdm_http_port >= 0) {
            const std::uint16_t want_http =
                s.sfco_http_port >= 0 ? static_cast<std::uint16_t>(s.sfco_http_port)
                                      : static_cast<std::uint16_t>(s.sfdm_http_port);
            std::uint16_t want_sfdm_http = 0;
            if (s.sfdm_http_port > 0) want_sfdm_http = static_cast<std::uint16_t>(s.sfdm_http_port);
            else if (s.sfdm_http_port == -2 && want_http > 0) want_sfdm_http = 10070;
            std::uint16_t want_https = 0;
            if (sfco_rt.primary_tls && s.sfco_https_port != -1) {
                if (s.sfco_https_port > 0) want_https = static_cast<std::uint16_t>(s.sfco_https_port);
                else if (s.sfco_https_port == 0) {
                    TcpServer probe;
                    std::string ign;
                    if (probe.listen(*bind_ip, 0, &ign)) want_https = probe.port();
                } else {
                    want_https = (want_http == 0) ? 0 : 10072;
                }
            }
            std::string svo_err;
            if (!sup_svo_router.emplace().start(
                    *bind_ip, want_http, want_sfdm_http, want_https, sfco_rt.primary_tls,
                    [&](const SfcoHttpRequest& req, std::uint32_t peer_ip) -> std::uint16_t {
                        if (!supervisor) return 0;
                        std::string gid = "sfco";
                        if (req.path.starts_with("/SFO2PSP_SVML/") || req.svo_title_id == 20214 ||
                            req.host.find("syphonfilterdm") != std::string::npos) {
                            gid = "sfdm";
                        } else if (req.path.starts_with("/SFLS_SVML/") || req.svo_title_id == 21514 ||
                                   req.svo_title_id == 21510 || req.host.find("syphonfilterls") != std::string::npos) {
                            gid = "sfls";
                        } else if (active_server) {
                            const auto sessions = active_server->admin_sessions();
                            bool found = false;
                            for (const auto& sess : sessions) {
                                if (sess.peer_ip == peer_ip &&
                                    (sess.game_id == "sfls" || sess.game_id == "sfdm" || sess.game_id == "sfco")) {
                                    gid = sess.game_id;
                                    found = true;
                                    break;
                                }
                            }
                            if (!found) {
                                // Check AccountID query param across accounts store for MissionListGet/stats routes.
                                const auto qpos = req.query.find("AccountID=");
                                if (qpos != std::string::npos) {
                                    const auto acct_id = static_cast<std::uint32_t>(
                                        std::strtoul(req.query.c_str() + qpos + 10, nullptr, 10));
                                    if (acct_id > 0 && acct_id != 10 && acct_id != 12) {
                                        if (const auto* a = active_server->accounts_view().find(acct_id)) {
                                            if (!a->game_id.empty() && a->game_id != "all") gid = a->game_id;
                                        }
                                    }
                                }
                            }
                        }
                        const auto* r = supervisor->ready_for(gid);
                        return r ? r->svo_port : 0;
                    },
                    &svo_err)) {
                log("supervisor: SVO router failed: " + svo_err);
                sup_svo_router.reset();
            }
        }
#ifdef OPENMEDIUS_UMBRELLANET
        if (s.original_port >= 0 && s.cfg.umbrellanet_http_port > 0) {
            auto resolve_store_path = [](const std::string& p) -> std::string {
                if (p.empty()) return {};
                const std::filesystem::path fp(p);
                return fp.is_absolute() ? fp.string() : (std::filesystem::current_path() / fp).string();
            };
            std::string ob_err;
            if (!sup_outbreak_router.emplace().start(
                    *bind_ip, s.cfg.public_ip, s.cfg.umbrellanet_http_port, s.cfg.umbrellanet_https_port,
                    resolve_store_path(s.cfg.umbrellanet_tls_cert), resolve_store_path(s.cfg.umbrellanet_tls_key),
                    s.cfg.umbrellanet_app01_port, s.cfg.umbrellanet_snap_port, s.cfg,
                    [&](std::string_view mod_id) -> std::pair<std::uint16_t, std::uint16_t> {
                        const auto* r = supervisor ? supervisor->ready_for(mod_id) : nullptr;
                        return r ? std::make_pair(r->ob_http_port, r->ob_snap_port)
                                 : std::make_pair<std::uint16_t, std::uint16_t>(0, 0);
                    },
                    [&](const std::string& line) { log("[umbrellanet-front] " + line); }, &ob_err,
                    [&](umbrellanet::GameTitle game, std::uint16_t plaza_id) -> std::optional<std::uint32_t> {
                        const std::string_view mod_id =
                            (game == umbrellanet::GameTitle::File2) ? "reobf2" : "reobf1";
                        const auto* ov = supervisor ? supervisor->outbreak_view_for(mod_id) : nullptr;
                        if (!ov) return std::uint32_t{0};
                        if (plaza_id == 0u) return static_cast<std::uint32_t>(ov->online_players);
                        std::set<std::uint32_t> uids;
                        for (const auto& rm : ov->rooms) {
                            if (rm.plaza_id == plaza_id) {
                                for (const auto& m : rm.members) {
                                    if (!m.disconnected) uids.insert(m.user_id);
                                }
                            }
                        }
                        if (plaza_id <= 99u) {
                            char pfx[16]{};
                            std::snprintf(pfx, sizeof(pfx), "ob2p%02u", static_cast<unsigned>(plaza_id));
                            for (const auto& p : ov->players) {
                                if (p.channel_name.starts_with(pfx)) uids.insert(p.user_id);
                            }
                        }
                        return static_cast<std::uint32_t>(uids.size());
                    },
                    [&]() -> std::string {
                        if (!s.cfg.umbrellanet_admin_token.empty()) return s.cfg.umbrellanet_admin_token;
                        if (!s.cfg.admin_token.empty()) return s.cfg.admin_token;
                        return supervisor ? std::string(supervisor->secret()) : std::string{};
                    })) {
                log("supervisor: Outbreak front router failed: " + ob_err);
                sup_outbreak_router.reset();
            }
        }
#endif
        modular::AdvertisedPorts adv;
        adv.port = sup_port_router ? sup_port_router->port() : s.cfg.port;
        adv.original_port = sup_mas_router ? sup_mas_router->port() : 0;
        adv.sfco_port = sup_sfco_mls_router ? sup_sfco_mls_router->port() : adv.original_port;
        adv.sfco_dme_port = sup_psp_dme_router ? sup_psp_dme_router->port() : 0;
        adv.uya_dme_port = sup_uya_dme_router ? sup_uya_dme_router->port() : 0;
        adv.svo_http_port = sup_svo_router ? sup_svo_router->http_port() : 0;
        adv.svo_https_port = sup_svo_router ? sup_svo_router->https_port() : 0;
        adv.sfdm_http_port = sup_svo_router ? sup_svo_router->sfdm_http_port() : 0;
        adv.nat_port = nat_socket.is_open()
                           ? nat_socket.port()
                           : (s.nat_port > 0 ? static_cast<std::uint16_t>(s.nat_port)
                                             : (s.nat_port != -1 ? adv.original_port : 0));

        std::vector<std::string> worker_args;
        if (!cl.config_path.empty()) { worker_args.push_back("--config"); worker_args.push_back(cl.config_path); }
        if (cl.bind) { worker_args.push_back("--bind"); worker_args.push_back(*cl.bind); }
        if (cl.public_ip) { worker_args.push_back("--public-ip"); worker_args.push_back(*cl.public_ip); }
        if (cl.accounts) { worker_args.push_back("--accounts"); worker_args.push_back(*cl.accounts); }
        if (cl.policy) { worker_args.push_back("--policy"); worker_args.push_back(*cl.policy); }
        if (cl.log) { worker_args.push_back("--log"); worker_args.push_back(*cl.log); }
        if (cl.stats) { worker_args.push_back("--stats"); worker_args.push_back(*cl.stats); }
        if (cl.social) { worker_args.push_back("--social"); worker_args.push_back(*cl.social); }
        if (cl.log_format) { worker_args.push_back("--log-format"); worker_args.push_back(*cl.log_format); }
        if (cl.mod_policy) { worker_args.push_back("--mod-policy"); worker_args.push_back(*cl.mod_policy); }
        if (relay_any) { worker_args.push_back("--relay-port"); worker_args.push_back("any"); }
        else if (cl.relay_port_override >= 0) {
            worker_args.push_back("--relay-port");
            worker_args.push_back(std::to_string(cl.relay_port_override));
        }
        if (s.original_port == 0) { worker_args.push_back("--original-port"); worker_args.push_back("any"); }
        if (s.sfco_dme_port == 0) { worker_args.push_back("--sfco-dme-port"); worker_args.push_back("any"); }
        if (cl.rt_key) { worker_args.push_back("--original-rt-key"); worker_args.push_back(*cl.rt_key); }
        if (cl.rt_elf) { worker_args.push_back("--original-rt-elf"); worker_args.push_back(*cl.rt_elf); }
        for (const auto& p : cl.sfco_rt_elfs) { worker_args.push_back("--sfco-rt-elf"); worker_args.push_back(p); }
        for (const auto& p : cl.sfls_rt_elfs) { worker_args.push_back("--sfls-rt-elf"); worker_args.push_back(p); }
        for (const auto& p : cl.sfco_rt_keys) { worker_args.push_back("--sfco-rt-key"); worker_args.push_back(p); }
        for (const auto& p : cl.sfls_rt_keys) { worker_args.push_back("--sfls-rt-key"); worker_args.push_back(p); }
        for (const auto& p : cl.sfdm_rt_keys) { worker_args.push_back("--sfdm-rt-key"); worker_args.push_back(p); }
        if (cl.sfco_missions) { worker_args.push_back("--sfco-missions"); worker_args.push_back(*cl.sfco_missions); }
        if (cl.sfls_missions) { worker_args.push_back("--sfls-missions"); worker_args.push_back(*cl.sfls_missions); }
        if (cl.umbrellanet_f1_patch) { worker_args.push_back("--umbrellanet-f1-patch"); worker_args.push_back(*cl.umbrellanet_f1_patch); }
        if (cl.umbrellanet_verbose_wire) { worker_args.push_back("--umbrellanet-verbose-wire"); }

        supervisor = std::make_unique<modular::ModuleSupervisor>(
            self_exe, std::filesystem::current_path(), std::move(worker_args), adv, log, unix_now);
        log("modular worker supervisor active (front-door TCP :" + std::to_string(adv.port) +
            (adv.original_port ? (", MAS :" + std::to_string(adv.original_port)) : "") +
            (adv.nat_port ? (", NAT UDP :" + std::to_string(adv.nat_port)) : "") +
            (adv.sfco_port && adv.sfco_port != adv.original_port ? (", PSP MLS :" + std::to_string(adv.sfco_port)) : "") +
            (adv.uya_dme_port ? (", UYA DME :" + std::to_string(adv.uya_dme_port)) : "") +
            (adv.sfco_dme_port ? (", PSP DME :" + std::to_string(adv.sfco_dme_port)) : "") +
            (adv.svo_http_port ? (", SVO HTTP :" + std::to_string(adv.svo_http_port)) : "") +
            (adv.svo_https_port ? (", SVO HTTPS :" + std::to_string(adv.svo_https_port)) : "") + ")");
    }

    // One pass per server life: an admin `restart` closes every session, reads the settings and the stores again and
    // begins the next pass on the same sockets.
    for (int life = 1;; ++life) {
        (void)first_port;
        (void)first_relay_port;
        ServerConfig cfg = s.cfg;
        const modular::WorkerSlotAssignment worker_slot =
            is_worker ? modular::slot_for_module(worker_mod, cl.worker_index) : modular::WorkerSlotAssignment{};
        if (is_worker) {
            cfg.world_id_base = worker_slot.world_id_base;
            cfg.world_id_max = worker_slot.world_id_max;
            cfg.channel_id_base = worker_slot.channel_id_base;
            if (worker_mod != "sfos") {
                cfg.p2p_relay_mode = "off";
                cfg.p2p_relay_udp_base = 0;
            }
            if (cl.advertised_ports) {
                cfg.advertised_port = cl.advertised_ports->port;
                cfg.advertised_original_port = cl.advertised_ports->original_port;
                cfg.advertised_sfco_port = cl.advertised_ports->sfco_port;
                cfg.advertised_sfco_dme_port = cl.advertised_ports->sfco_dme_port;
                cfg.advertised_uya_dme_port = cl.advertised_ports->uya_dme_port;
                cfg.advertised_nat_port = cl.advertised_ports->nat_port;
            }
            if (cl.advertised_nat_port_override >= 0) {
                cfg.advertised_nat_port = static_cast<std::uint16_t>(cl.advertised_nat_port_override);
            }
        }
        cfg.port = s.role == "web" ? s.cfg.port : (sup_port_router ? sup_port_router->port() : tcp.port());
        cfg.relay_port = udp.is_open() ? udp.port() : (is_supervisor ? s.cfg.relay_port : 0);
        cfg.original_port = sup_mas_router ? sup_mas_router->port() : (original_open ? original.port() : 0);
        cfg.sfco_port = sup_sfco_mls_router
                            ? sup_sfco_mls_router->port()
                            : (sup_mas_router ? sup_mas_router->port()
                                              : (sfco_tcp_open ? sfco_tcp.port() : (sfco_shares_original ? original.port() : 0)));
        cfg.nat_port = nat_socket.is_open() ? nat_socket.port()
                                            : (s.nat_port > 0 ? static_cast<std::uint16_t>(s.nat_port) : 0);
        if (rt_key) cfg.uya_rsa_public_key = rt_key->n;
        std::optional<UyaDmeServer> uya_dme;
        const bool want_local_uya_dme =
            !is_supervisor && !uya_mas_gateway &&
            (is_worker ? (worker_mod == "rcuya") : (s.original_port >= 0));
        if (want_local_uya_dme) {
            const std::uint16_t want_dme = (is_worker || s.original_port == 0) ? 0 : cfg.uya_dme_port;
            const std::uint16_t want_udp = s.original_port == 0 ? 0 : cfg.uya_dme_udp_base;
            const std::uint32_t dme_tcp_bind = is_worker ? 0x7f000001u : *bind_ip;
            uya_dme.emplace(cfg.public_ip, dme_tcp_bind, want_dme, want_udp, rt_key, log);
            if (is_worker) {
                uya_dme->expect_proxy_line(true);
                uya_dme->set_udp_bind_ip(*bind_ip);
            }
            std::string dme_err;
            if (uya_dme->start(&dme_err)) {
                cfg.uya_dme_port = uya_dme->tcp_port();
                log("native UYA DME: TCP " + (is_worker ? std::string("127.0.0.1") : first_bind) + ":" +
                    std::to_string(cfg.uya_dme_port) + " + Aux UDP base :" + std::to_string(want_udp));
            } else if (want_dme != 0) {
                uya_dme.emplace(cfg.public_ip, dme_tcp_bind, 0, 0, rt_key, log);
                if (is_worker) {
                    uya_dme->expect_proxy_line(true);
                    uya_dme->set_udp_bind_ip(*bind_ip);
                }
                if (uya_dme->start(&dme_err)) {
                    cfg.uya_dme_port = uya_dme->tcp_port();
                    log("native UYA DME: TCP " + first_bind + ":" + std::to_string(cfg.uya_dme_port) + " (fallback port)");
                } else {
                    uya_dme.reset();
                    log("native UYA DME listener failed: " + dme_err);
                }
            } else {
                uya_dme.reset();
            }
        }
        std::optional<SfcoSvoServer> sfco_svo;
        const bool want_any_svo =
            !is_supervisor && s.role != "web" &&
            (is_worker ? (worker_is_psp && (s.sfco_http_port >= 0 || s.sfdm_http_port >= 0))
                       : (s.sfco_http_port >= 0 || s.sfdm_http_port >= 0));
        if (want_any_svo) {
            const auto want_http = is_worker
                ? static_cast<std::uint16_t>(0)
                : (s.sfco_http_port >= 0 ? static_cast<std::uint16_t>(s.sfco_http_port)
                                         : static_cast<std::uint16_t>(s.sfdm_http_port));
            std::uint16_t want_sfdm_http = 0;
            if (!is_worker) {
                if (s.sfdm_http_port > 0) {
                    want_sfdm_http = static_cast<std::uint16_t>(s.sfdm_http_port);
                } else if (s.sfdm_http_port == 0 && s.sfco_http_port >= 0) {
                    TcpServer probe_dm;
                    std::string ign;
                    if (probe_dm.listen(*bind_ip, 0, &ign)) want_sfdm_http = probe_dm.port();
                } else if (s.sfdm_http_port == -2 && want_http > 0) {
                    const bool sfdm_enabled = std::any_of(cfg.game_modules.begin(), cfg.game_modules.end(),
                                                          [](const auto& gm) {
                                                              return gm.id == "sfdm" && gm.status != "disabled" &&
                                                                     gm.pool_mode == "local";
                                                          });
                    if (sfdm_enabled) want_sfdm_http = 10070;
                }
            }
            std::uint16_t want_https = 0;
            if (!is_worker && sfco_rt.primary_tls && s.sfco_https_port != -1) {
                if (s.sfco_https_port > 0) want_https = static_cast<std::uint16_t>(s.sfco_https_port);
                else if (s.sfco_https_port == 0) want_https = 0;
                else want_https = (want_http == 0) ? 0 : 10072;
            }
            if (!is_worker && sfco_rt.primary_tls && s.sfco_https_port == 0) {
                TcpServer probe_tls;
                std::string ign;
                if (probe_tls.listen(*bind_ip, 0, &ign)) want_https = probe_tls.port();
            }
            sfco_svo.emplace(cfg.public_ip, is_worker ? 0x7f000001u : *bind_ip, want_http, want_https,
                             sfco_rt.primary_tls, std::filesystem::path{}, log);
            if (is_worker) {
                sfco_svo->expect_proxy_line(true);
                if (cl.advertised_ports) {
                    sfco_svo->set_advertised_ports(cl.advertised_ports->svo_http_port,
                                                   cl.advertised_ports->svo_https_port,
                                                   cl.advertised_ports->sfdm_http_port);
                }
            } else if (want_sfdm_http > 0) {
                sfco_svo->set_sfdm_http_port(want_sfdm_http);
            }
            std::string svo_err;
            if (sfco_svo->start(&svo_err)) {
                const std::uint16_t bound_http = sfco_svo->http_port();
                if (is_worker && cl.advertised_ports) {
                    cfg.sfco_start_port = cl.advertised_ports->svo_http_port;
                    cfg.sfdm_start_port = cl.advertised_ports->sfdm_http_port;
                    cfg.sfco_https_port = cl.advertised_ports->svo_https_port;
                } else {
                    cfg.sfco_start_port = bound_http;
                    cfg.sfdm_start_port = sfco_svo->sfdm_http_port();
                    cfg.sfco_https_port = sfco_svo->https_port();
                }
                log("Combat Ops SVO: HTTP " + (is_worker ? std::string("127.0.0.1") : first_bind) + ":" +
                    std::to_string(bound_http) +
                    (!is_worker && cfg.sfdm_start_port && cfg.sfdm_start_port != cfg.sfco_start_port
                         ? (" + Dark Mirror SVO :" + std::to_string(cfg.sfdm_start_port))
                         : "") +
                    (!is_worker && cfg.sfco_https_port
                         ? (" + SSL 3.0 HTTPS :" + std::to_string(cfg.sfco_https_port))
                         : (is_worker ? (" (behind supervisor :" + std::to_string(cfg.sfco_start_port) + ")")
                                      : " (SVO_STATE fallback mode)")));
            } else {
                sfco_svo.reset();
                cfg.sfco_start_port = 0;
                cfg.sfdm_start_port = 0;
                cfg.sfco_https_port = 0;
                log("Combat Ops SVO listener failed: " + svo_err);
            }
        } else if (sup_svo_router) {
            cfg.sfco_start_port = sup_svo_router->http_port();
            cfg.sfdm_start_port = sup_svo_router->sfdm_http_port();
            cfg.sfco_https_port = sup_svo_router->https_port();
        } else {
            cfg.sfco_start_port = 0;
            cfg.sfdm_start_port = 0;
            cfg.sfco_https_port = 0;
        }
        if (sup_uya_dme_router) {
            cfg.uya_dme_port = sup_uya_dme_router->port();
        }
        std::optional<SfcoDmeServer> sfco_dme;
        const bool have_any_sfco_key = !sfco_rt.rsa_keys.empty() || rt_key != nullptr;
        const bool want_local_psp_dme =
            !is_supervisor && s.role != "web" && s.sfco_dme_port != -1 &&
            (is_worker ? (worker_is_psp && (have_any_sfco_key || s.sfco_dme_port >= 0))
                       : ((original_open || sfco_tcp_open) && (have_any_sfco_key || s.sfco_dme_port >= 0)));
        if (want_local_psp_dme) {
            const bool ephemeral_rt = !is_worker &&
                ((sfco_tcp_open && s.sfco_port == 0) || (!sfco_tcp_open && s.original_port == 0));
            const std::uint16_t want_dme = is_worker
                ? static_cast<std::uint16_t>(0)
                : (s.sfco_dme_port > 0 ? static_cast<std::uint16_t>(s.sfco_dme_port)
                                       : ((s.sfco_dme_port == 0 || ephemeral_rt) ? 0 : 10074));
            const bool ephemeral_udp = (s.original_port == 0 || s.sfco_dme_port == 0 || cfg.sfco_dme_udp_base == 0);
            const std::uint16_t want_udp = ephemeral_udp
                ? static_cast<std::uint16_t>(0)
                : static_cast<std::uint16_t>(cfg.sfco_dme_udp_base + (is_worker ? worker_slot.psp_dme_udp_offset : 0));
            sfco_dme.emplace(cfg.public_ip, is_worker ? 0x7f000001u : *bind_ip, want_dme, want_udp,
                             sfco_rt.rsa_keys, rt_key, log);
            if (is_worker) {
                sfco_dme->expect_proxy_line(true);
                sfco_dme->set_udp_bind_ip(*bind_ip);
            }
            std::string sfco_dme_err;
            if (sfco_dme->start(&sfco_dme_err)) {
                cfg.sfco_dme_port = sfco_dme->tcp_port();
                log("Combat Ops DME: TCP " + (is_worker ? std::string("127.0.0.1") : first_bind) + ":" +
                    std::to_string(cfg.sfco_dme_port) + " + Aux UDP base :" + std::to_string(want_udp));
            } else if (want_dme != 0) {
                sfco_dme.emplace(cfg.public_ip, *bind_ip, 0, 0, sfco_rt.rsa_keys, rt_key, log);
                if (sfco_dme->start(&sfco_dme_err)) {
                    cfg.sfco_dme_port = sfco_dme->tcp_port();
                    log("Combat Ops DME: TCP " + first_bind + ":" + std::to_string(cfg.sfco_dme_port) + " (fallback port)");
                } else {
                    sfco_dme.reset();
                    cfg.sfco_dme_port = 0;
                    log("Combat Ops DME listener failed: " + sfco_dme_err);
                }
            } else {
                sfco_dme.reset();
                cfg.sfco_dme_port = 0;
            }
        } else if (sup_psp_dme_router) {
            cfg.sfco_dme_port = sup_psp_dme_router->port();
        } else {
            cfg.sfco_dme_port = 0;
        }
        AccountStore accounts(s.accounts_path, s.iterations);
        accounts.set_backups(s.backups, s.backup_interval);
        StatsStore stats(s.stats_path, s.backups, cfg.max_results, s.backup_interval);
        SocialStore social(s.social_path, s.backups, s.backup_interval);
        ChatFilter filter;
        try {
            // 132on2g: a store that does not parse falls back to its newest backup that does (online_files.hpp).
            if (postgres) {
                accounts.use_postgres(*postgres);
                stats.use_postgres(*postgres);
                social.use_postgres(*postgres);
                if (s.postgres_shared) postgres->begin_shared_update();
                accounts.load();
                stats.load();
                social.load();
                if (s.postgres_shared) postgres->commit_shared_update();
            } else {
                load_or_recover(s.accounts_path, s.backups, [&] { accounts.load(); }, log, unix_now());
                load_or_recover(s.stats_path, s.backups, [&] { stats.load(); }, log, unix_now());
                load_or_recover(s.social_path, s.backups, [&] { social.load(); }, log, unix_now());
            }
            if (!s.filter_words_path.empty()) {
                bool ok = false;
                const std::string words = read_file(s.filter_words_path, &ok);
                if (!ok) throw std::runtime_error("cannot read chat_filter_words " + s.filter_words_path);
                filter.load_words(words);
            }
        } catch (const std::exception& e) {
            std::cerr << "omega_server: " << e.what() << "\n";
            log("omega_server: " + std::string(e.what()) + "; stopping");
            return 1;
        }

        WorkerPool discord_workers(1);
        std::mutex discord_map_mutex;
        std::map<std::pair<std::uint32_t, std::string>, DiscordMessage> discord_world_messages;
        std::map<std::pair<std::uint32_t, std::string>, std::uint64_t> discord_latest_seq;
        std::map<std::uint32_t, std::string> discord_world_cdn_urls;
#ifndef _WIN32
        std::string dnas_state = "checking";
        bool dnas_busy = false;
        auto dnas_next_refresh = std::chrono::steady_clock::now();
        std::unique_ptr<WorkerPool> dnas_workers;
        if (s.dnas_control) dnas_workers = std::make_unique<WorkerPool>(1);
        auto submit_dnas = [&](const std::string& requested) -> std::string {
            if (dnas_busy) return "error: a DNAS helper request is already running";
            dnas_busy = true;
            if (requested == "status") dnas_next_refresh = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            dnas_workers->submit([&, requested]() -> std::function<void()> {
                const std::string result = run_dnas_helper(requested);
                return [&, requested, result] {
                    dnas_state = result;
                    dnas_busy = false;
                    if (requested != "status") dnas_next_refresh = std::chrono::steady_clock::now();
                    log("dnas helper " + requested + ": " + result);
                };
            });
            return requested + " queued";
        };
#endif
        OmegaServer server(
            accounts, cfg,
            [&](std::uint32_t conn, std::vector<std::uint8_t> frame) {
                if (!(conn & kOriginalConn)) {
                    if (sup_port_router) sup_port_router->send_local(conn, std::move(frame));
                    else tcp.send(conn, std::move(frame));
                    return;
                }
                const std::uint32_t rt_id = conn & ~kOriginalConn;
                TcpServer& target_rt = (rt_id & kSfcoListenerConn) ? sfco_tcp : original;
                const std::uint32_t raw_conn = rt_id & ~kSfcoListenerConn;
                FrameReader r;  // 133on1: the core's frame, re-wrapped as the original's RT message
                r.feed(frame);
                while (auto f = r.next()) {
                    std::string note;
                    auto bytes = RtSession::from_server_frame(*f, &note);
                    const auto rs = rt_sessions.find(rt_id);
                    if (rs != rt_sessions.end() && !bytes.empty())
                        bytes = rs->second.seal(bytes);  // 134on5: encrypted after the key exchange
                    if (!note.empty()) log("rt conn " + std::to_string(rt_id) + ": " + note);
                    if (!bytes.empty()) {
                        if (!(f->type == rt::MemoryPoke && f->body.size() >= 512)) {
                            log("rt conn " + std::to_string(rt_id) + " <- Medius " + std::to_string(f->type) +
                                " (" + std::to_string(f->body.size()) + " bytes)" +
                                (rs != rt_sessions.end() && rs->second.combat_ops() ? "" : ": " + hex_preview(f->body, 32)));
                        }
                        target_rt.send(raw_conn, std::move(bytes));
                    }
                }
            },
            [&](std::uint32_t conn) {
                if (conn & kOriginalConn) {
                    const std::uint32_t rt_id = conn & ~kOriginalConn;
                    if (rt_id & kSfcoListenerConn) sfco_tcp.close(rt_id & ~kSfcoListenerConn);
                    else original.close(rt_id);
                } else {
                    if (sup_port_router) sup_port_router->close_local(conn);
                    else tcp.close(conn);
                }
            },
            log, unix_now);
        active_server = &server;
        struct ActiveServerReset {
            OmegaServer*& ptr;
            ~ActiveServerReset() { ptr = nullptr; }
        } active_server_reset{active_server};
        server.set_p2p_relay_bind_ip(*bind_ip);

        // Track file timestamps/sizes in file-backed multi-process mode (`worker_isolation=1` without PostgreSQL)
        // so supervisor + module workers serialize updates cleanly via `CrossProcessFileLock`.
        struct FileStamp {
            std::filesystem::file_time_type mtime{};
            std::uintmax_t size = 0;
            bool valid = false;
            bool operator==(const FileStamp&) const = default;
            static FileStamp read(const std::string& p) {
                FileStamp st;
                if (p.empty()) return st;
                std::error_code ec;
                const auto wt = std::filesystem::last_write_time(p, ec);
                if (ec) return st;
                const auto sz = std::filesystem::file_size(p, ec);
                if (ec) return st;
                st.mtime = wt;
                st.size = sz;
                st.valid = true;
                return st;
            }
        };
        FileStamp acc_stamp = FileStamp::read(s.accounts_path);
        FileStamp st_stamp = FileStamp::read(s.stats_path);
        FileStamp soc_stamp = FileStamp::read(s.social_path);
        const std::filesystem::path shared_file_lock_path =
            std::filesystem::path(s.accounts_path.empty() ? "omega_accounts.txt" : s.accounts_path).string() + ".lock";

        // Socket callbacks enqueue replies; commit before the poller can put them on the wire.
        auto update_player_data = [&](const auto& action) {
            if (!s.postgres_shared) {
                if (!multi_proc_stores) {
                    action();
                    return;
                }
                CrossProcessFileLock flock(shared_file_lock_path);
                const FileStamp cur_acc = FileStamp::read(s.accounts_path);
                const FileStamp cur_st = FileStamp::read(s.stats_path);
                const FileStamp cur_soc = FileStamp::read(s.social_path);
                bool reloaded_acc = false;
                try {
                    if (cur_acc.valid && !(cur_acc == acc_stamp)) {
                        accounts.load();
                        acc_stamp = cur_acc;
                        reloaded_acc = true;
                    }
                    if (cur_st.valid && !(cur_st == st_stamp)) {
                        server.stats().load();
                        st_stamp = cur_st;
                    }
                    if (cur_soc.valid && !(cur_soc == soc_stamp)) {
                        server.social().load();
                        soc_stamp = cur_soc;
                    }
                } catch (const std::exception& e) {
                    log("omega_server: file-store reload warning: " + std::string(e.what()));
                }
                if (reloaded_acc) server.reconcile_shared_accounts();
                server.recover_deleted_accounts();
                action();
                server.flush_player_data();
                acc_stamp = FileStamp::read(s.accounts_path);
                st_stamp = FileStamp::read(s.stats_path);
                soc_stamp = FileStamp::read(s.social_path);
                return;
            }
            try {
                const auto changed = postgres->begin_shared_update();
                if (changed[static_cast<unsigned>(PlayerStore::Accounts)]) accounts.load();
                if (changed[static_cast<unsigned>(PlayerStore::Stats)]) server.stats().load();
                if (changed[static_cast<unsigned>(PlayerStore::Social)]) server.social().load();
                if (changed[static_cast<unsigned>(PlayerStore::Accounts)]) server.reconcile_shared_accounts();
                server.recover_deleted_accounts();
                action();
                server.flush_player_data();
                postgres->commit_shared_update();
            } catch (const std::exception& e) {
                postgres->abandon_shared_update();
                log("omega_server: shared player-data update failed; stopping: " + std::string(e.what()));
                throw;
            }
        };
#ifdef OPENMEDIUS_UMBRELLANET
        std::unique_ptr<umbrellanet::openmedius::EmbeddedHost> outbreak_host;
        auto outbreak_next_sync = std::chrono::steady_clock::now();
        const bool want_local_outbreak =
            !is_supervisor && s.role != "web" && server.config().umbrellanet_http_port > 0 &&
            (is_worker ? worker_is_outbreak : (s.original_port >= 0));
        if (want_local_outbreak) {
            auto resolve_store_path = [](const std::string& p) -> std::string {
                if (p.empty()) return {};
                const std::filesystem::path fp(p);
                return fp.is_absolute() ? fp.string() : (std::filesystem::current_path() / fp).string();
            };
            auto per_mod_path = [&](const std::string& raw, const std::string& mod_id) -> std::string {
                const std::string base = resolve_store_path(raw);
                if (base.empty() || !is_worker) return base;
                const std::filesystem::path bp(base);
                const std::filesystem::path mp =
                    bp.parent_path() / (bp.stem().string() + "_" + mod_id + bp.extension().string());
                std::error_code ec;
                if (!std::filesystem::exists(mp, ec) && std::filesystem::exists(bp, ec)) {
                    std::filesystem::copy_file(bp, mp, std::filesystem::copy_options::skip_existing, ec);
                }
                return mp.string();
            };
            umbrellanet::ServerOptions unet_opts;
            unet_opts.bind_ip = first_bind;
            unet_opts.public_ip = cfg.public_ip;
            unet_opts.http_port = is_worker ? 0 : server.config().umbrellanet_http_port;
            unet_opts.https_port = is_worker ? 0 : server.config().umbrellanet_https_port;
            unet_opts.enable_https = (!is_worker && unet_opts.https_port > 0);
            unet_opts.tls_cert_file = resolve_store_path(server.config().umbrellanet_tls_cert);
            unet_opts.tls_key_file = resolve_store_path(server.config().umbrellanet_tls_key);
            unet_opts.state_file_path = per_mod_path(server.config().umbrellanet_state_file, worker_mod);
            unet_opts.rankings_json_path = per_mod_path(server.config().umbrellanet_rankings_file, worker_mod);
            unet_opts.f1_patch_file = resolve_store_path(server.config().umbrellanet_f1_patch_file);
            unet_opts.app01_tcp_port = is_worker ? 0 : server.config().umbrellanet_app01_port;
            unet_opts.snap_udp_port = is_worker ? 0 : server.config().umbrellanet_snap_port;
            unet_opts.f1_lbs_tcp_port = (!is_worker || worker_mod == "reobf1") ? server.config().umbrellanet_f1_lbs_port : 0;
            unet_opts.f1_gs_tcp_port = (!is_worker || worker_mod == "reobf1") ? server.config().umbrellanet_f1_gs_port : 0;
            unet_opts.f2_lbs_tcp_port = (!is_worker || worker_mod == "reobf2") ? server.config().umbrellanet_f2_lbs_port : 0;
            unet_opts.f2_gs_tcp_port = (!is_worker || worker_mod == "reobf2") ? server.config().umbrellanet_f2_gs_port : 0;
            unet_opts.f1_top_infor = server.config().outbreak_f1_motd;
            unet_opts.f2_top_infor = server.config().outbreak_f2_motd;
            unet_opts.dnas_ip = s.dns_dnas_ip;
            unet_opts.snap_use_challenge = true;
            unet_opts.auto_register_on_login = true;
            unet_opts.verbose_wire_log = server.config().umbrellanet_verbose_wire_log;
            const char* worker_sec_env = is_worker ? std::getenv("OMEGA_WORKER_SECRET") : nullptr;
            unet_opts.admin_token = !server.config().umbrellanet_admin_token.empty()
                ? server.config().umbrellanet_admin_token
                : (!server.config().admin_token.empty()
                       ? server.config().admin_token
                       : ((worker_sec_env && *worker_sec_env) ? std::string(worker_sec_env) : to_hex(random_bytes(32))));
            // EmbeddedHost::start() + poll(0) runs synchronously on this main loop thread.
            unet_opts.account_db_callback = [&](std::string_view user, std::string_view pass, bool is_reg) {
                bool ok = false;
                update_player_data([&] {
                    ok = server.register_or_verify_outbreak_account(user, pass, is_reg);
                });
                return ok;
            };
            outbreak_host = std::make_unique<umbrellanet::openmedius::EmbeddedHost>(
                unet_opts, [&](const std::string& line) { log("[umbrellanet] " + line); });
            if (is_worker) {
                std::vector<ServerConfig::GameModuleConfig> filtered;
                for (auto gm : server.config().game_modules) {
                    if (gm.id != worker_mod) gm.status = "disabled";
                    else if (gm.status != "disabled") gm.status = "online";
                    filtered.push_back(std::move(gm));
                }
                outbreak_host->sync_from_modules(filtered);
            } else {
                outbreak_host->sync_from_modules(server.config().game_modules);
            }
            std::string unet_err;
            if (outbreak_host->start(&unet_err)) {
                server.set_outbreak_motd_hook([&outbreak_host](std::string_view f1, std::string_view f2) {
                    if (outbreak_host && outbreak_host->raw_server()) {
                        outbreak_host->raw_server()->set_top_infor(std::string(f1), std::string(f2));
                    }
                });
                const auto bp = outbreak_host->bound_ports();
                log("UmbrellaNet (Outbreak F1/F2): HTTP :" + std::to_string(bp.http_port) +
                    (bp.https_port ? (", HTTPS :" + std::to_string(bp.https_port)) : std::string{}) +
                    ", app01 :" + std::to_string(bp.app01_tcp_port) +
                    ", SNAP UDP :" + std::to_string(bp.snap_udp_port) +
                    ", JP F1 :" + std::to_string(bp.f1_lbs_tcp_port) + "/" + std::to_string(bp.f1_gs_tcp_port) +
                    ", JP F2 :" + std::to_string(bp.f2_lbs_tcp_port) + "/" + std::to_string(bp.f2_gs_tcp_port) +
                    (unet_opts.state_file_path.empty() ? std::string{} : (", state=" + unet_opts.state_file_path)));
            } else {
                log("UmbrellaNet start failed: " + unet_err);
                outbreak_host.reset();
            }
        }
#endif
        WorkerPool passwords(s.password_threads > 0
                                 ? static_cast<unsigned>(s.password_threads)
                                 : std::clamp(std::thread::hardware_concurrency() / 2, 1u, 4u));
#ifndef _WIN32
        if (dnas_workers) {
            server.set_dnas_control([&](std::string_view action) -> std::string {
                if (action.empty()) {
                    if (!dnas_busy && std::chrono::steady_clock::now() >= dnas_next_refresh)
                        submit_dnas("status");
                    return dnas_state + (dnas_busy ? " (updating)" : "");
                }
                return submit_dnas(std::string(action));
            });
            server.admin_command("dnas status", "startup");
        }
#endif
        // 132on2h: the password work (PBKDF2) on the pool; its answers are drained on this thread after each poll.
        server.set_hash_runner([&](OmegaServer::PasswordWork work, OmegaServer::PasswordDone done) {
            passwords.submit([&update_player_data, work = std::move(work),
                              done = std::move(done)]() mutable -> std::function<void()> {
                auto result = std::make_shared<std::vector<std::uint8_t>>(work());
                return [&update_player_data, done = std::move(done), result]() {
                    update_player_data([&] { done(std::move(*result)); });
                };
            });
        });
        server.set_discord_notify([&](std::uint32_t world_id, OmegaServer::DiscordAction action,
                                      const std::string& webhook_url, const std::string& payload) -> std::string {
            std::string game_id = "sfos";
            if ((world_id & 0xE0000000u) == 0x40000000u) {
                game_id = "reobf1";
            } else if ((world_id & 0xE0000000u) == 0x60000000u) {
                game_id = "reobf2";
            } else if ((world_id & 0x80000000u) != 0) {
                game_id = "rcuya";
            } else if (world_id != 0) {
                if (const auto git = server.games().find(world_id); git != server.games().end())
                    game_id = server.game_id_for_app(git->second.app_id);
            } else {
                if (payload.find("\"outbreak_card\":{\"game_id\":\"reobf2\"") != std::string::npos) {
                    game_id = "reobf2";
                } else if (payload.find("\"outbreak_card\":{\"game_id\":\"reobf1\"") != std::string::npos) {
                    game_id = "reobf1";
                } else {
                    for (const char* cand : {"reobf1", "reobf2", "rcuya"}) {
                        const auto c_urls = server.discord_webhooks_for_module(cand);
                        const auto sfos_urls = server.discord_webhooks_for_module("sfos");
                        if (std::find(c_urls.begin(), c_urls.end(), webhook_url) != c_urls.end() &&
                            std::find(sfos_urls.begin(), sfos_urls.end(), webhook_url) == sfos_urls.end()) {
                            game_id = cand;
                            break;
                        }
                    }
                }
            }
            const auto card_snap = server.discord_card_for_module(game_id);
            const bool is_ob = (game_id == "reobf1" || game_id == "reobf2");
            std::string dns_content = is_ob ? extract_discord_json_field(payload, "content") : std::string();
            if (dns_content.empty()) {
                dns_content = discord_dns_content(server.config().public_ip, game_id == "rcuya" || is_ob);
            }
            std::uint64_t seq_num = 0;
            if (world_id != 0) {
                std::lock_guard<std::mutex> lock(discord_map_mutex);
                seq_num = ++discord_latest_seq[std::make_pair(world_id, webhook_url)];
            }
            discord_workers.submit([&, world_id, action, seq_num, url = webhook_url, body = payload, card_snap, game_id, dns_content]() -> std::function<void()> {
                DiscordMessage message;
                const auto key = std::make_pair(world_id, url);
                if (world_id != 0) {
                    std::lock_guard<std::mutex> lock(discord_map_mutex);
                    if (action == OmegaServer::DiscordAction::Update) {
                        const auto sit = discord_latest_seq.find(key);
                        if (sit != discord_latest_seq.end() && sit->second > seq_num) return {};
                    }
                    if (action == OmegaServer::DiscordAction::Update || action == OmegaServer::DiscordAction::End) {
                        if (const auto it = discord_world_messages.find(key); it != discord_world_messages.end()) {
                            message = it->second;
                            if (action == OmegaServer::DiscordAction::End) discord_world_messages.erase(it);
                        }
                    }
                    if (action == OmegaServer::DiscordAction::End) discord_latest_seq.erase(key);
                }
                std::string response_body;
                std::string status = run_discord_http(url, message, body, card_snap, game_id, dns_content, &response_body);
                if (status == "ok" && message.id.empty()) {
                    message.id = extract_discord_message_id(response_body);
                    if (message.id.empty()) {
                        status = "Discord POST returned no valid message ID";
                    } else if (action == OmegaServer::DiscordAction::Test) {
                        return [&, id = message.id, container = message.container] {
                            log("discord test delivered: " + id + (container ? " (container)" : " (standard)"));
                        };
                    } else if (world_id != 0 && action != OmegaServer::DiscordAction::End) {
                        std::lock_guard<std::mutex> lock(discord_map_mutex);
                        discord_world_messages[key] = std::move(message);
                    }
                }
                return [&, world_id, status] {
                    if (status != "ok") log("discord webhook (world " + std::to_string(world_id) + "): " + status);
                };
            });
            return "queued";
        });
        web.attach(&server);  // 134web1: this life's server (a restart signs the web admins out)
        player_web.attach(&server);
        if (!s.sfco_missions_path.empty()) {
            server.sfco_missions().set_file(s.sfco_missions_path);
            server.sfco_missions().load();
        }
        if (!s.sfls_missions_path.empty()) {
            server.sfls_missions().set_file(s.sfls_missions_path);
            server.sfls_missions().load();
        }
        if (!s.stats_path.empty()) {
            server.set_psp_stats_file(s.stats_path);
        }
        if (sfco_svo) {
            sfco_svo->attach(&server);
            if (s.postgres_shared || multi_proc_stores) {
                sfco_svo->set_data_guard([&](const std::function<void()>& fn) { update_player_data(fn); });
            }
        }
        if (sfco_dme) {
            sfco_dme->set_on_player_disconnected(
                [&](std::uint32_t world_id, const std::string& session_key, bool any_left) {
                    update_player_data([&] { server.on_psp_dme_disconnect(world_id, session_key, any_left); });
                });
        }
        server.set_policy_file(s.policy_path, s.backups);
        server.stats() = std::move(stats);
        server.social() = std::move(social);
        update_player_data([&] { server.recover_deleted_accounts(); });
        server.chat_filter() = std::move(filter);
        std::optional<RelayCore> relay;
        if (udp.is_open()) {
            relay.emplace(
                server.relay_limits(),
                [&](std::uint32_t ip, std::uint16_t port, std::vector<std::uint8_t> bytes) { udp.send_to(ip, port, bytes); },
                [&](std::uint32_t conn) { return server.world_of(conn); }, RelayCore::TokenFn{}, log);
            server.set_relay(&*relay, udp.port());
        }
        log("omega_server (PORT-ONLY) listening on " + first_bind + ":" +
            std::to_string(sup_port_router ? sup_port_router->port() : tcp.port()) + "; accounts " +
            s.accounts_path + " (" + std::to_string(accounts.accounts().size()) + "), policy " + s.policy_path +
            " (version " + std::to_string(server.config().policy_version) + "), allow_cheats=" +
            (server.config().allow_cheats ? "1" : "0") + (life > 1 ? " (restart " + std::to_string(life - 1) + ")" : ""));
        if (s.cfg.port_behind_tls)
            log("port clients: 127.0.0.1:" + std::to_string(tcp.port()) + " only, through the TLS front on port " +
                std::to_string(s.cfg.port_public ? s.cfg.port_public : tcp.port()) + " (docs/SFOS_PORT_ENCRYPTION.md)");
        log(std::string("mod_policy=") + mod_policy_name(server.config().mod_policy));
        const std::string limits = server.admin_command("limits", "startup");
        log("stats " + s.stats_path + " (" + std::to_string(server.stats().records().size()) + " record(s), " +
            std::to_string(server.stats().results().size()) + " finished game(s)); backups=" + std::to_string(s.backups) +
            " every " + std::to_string(s.backup_interval) + " s; pbkdf2_iterations=" + std::to_string(s.iterations) +
            " (password_threads=" + std::to_string(passwords.threads()) + ")" +
            "; limits: " + limits.substr(0, limits.find('\n')));
        log("social " + s.social_path + "; chat_filter=" + (server.config().chat_filter ? "1" : "0") + " (" +
            std::to_string(server.chat_filter().size()) + " words" +
            (s.filter_words_path.empty() ? ", built-in" : ", " + s.filter_words_path) + "); log " + s.log_path +
            " (log_max_bytes=" + std::to_string(s.log_max_bytes) + " log_keep=" + std::to_string(s.log_keep) + ")" +
            (parent.active() ? "; watching parent process " + std::to_string(parent_pid) : ""));
        if (relay)
            log("relay: UDP port " + first_bind + ":" + std::to_string(udp.port()) + " (in-level relay for port clients; " +
                "relay_max_endpoints=" + std::to_string(cfg.relay_max_endpoints) + " relay_packet_rate=" +
                std::to_string(cfg.relay_packet_rate) + " relay_byte_rate=" + std::to_string(cfg.relay_byte_rate) +
                " relay_idle=" + std::to_string(cfg.relay_idle) + ")");
        else
            log("relay: off (relay_port=0)");
        if (original_open)
            log("original clients (SCE-RT, " + std::string(rt_key ? "encrypted or unencrypted" : "unencrypted only") +
                "): TCP " + first_bind + ":" + std::to_string(original.port()) + " (ONLINE.md 8.4, 8.7)");
        if (sfco_tcp_open)
            log("Combat Ops Medius (SCE-RT): TCP " + first_bind + ":" + std::to_string(sfco_tcp.port()));

        auto last_flush = std::chrono::steady_clock::now();
        auto last_relay_log = last_flush, last_parent_check = last_flush;
        std::uint64_t relay_logged = 0;
        bool run_out = false;
        std::size_t frames_this_tick = 0;
        server.set_process_info(process_info);
        TcpServer::Events events;
        events.connected = [&](std::uint32_t conn, std::uint32_t ip) { server.on_connect(conn, ip, ClientKind::Port); };
        events.frame = [&](std::uint32_t conn, const Frame& f) {
            ++frames_this_tick;
            update_player_data([&] { server.on_frame(conn, f); });
        };
        events.disconnected = [&](std::uint32_t conn) { update_player_data([&] { server.on_disconnect(conn); }); };
        if (sup_port_router) {
            sup_port_router->set_local_handlers(
                [&](std::uint32_t conn, std::uint32_t ip, bool first, const Frame& f) {
                    if (first) server.on_connect(conn, ip, ClientKind::Port);
                    ++frames_this_tick;
                    update_player_data([&] { server.on_frame(conn, f); });
                },
                [&](std::uint32_t conn) { update_player_data([&] { server.on_disconnect(conn); }); });
        }
        if (supervisor) {
#ifdef OPENMEDIUS_UMBRELLANET
            if (sup_outbreak_router) {
                server.set_outbreak_motd_hook([&sup_outbreak_router, &supervisor](std::string_view f1, std::string_view f2) {
                    sup_outbreak_router->update_motds(std::string(f1), std::string(f2));
                    if (supervisor) supervisor->broadcast_reload_policy();
                });
            }
#endif
            server.set_module_control_hook(
                [&](std::string_view op, std::string_view mod_id, std::string_view arg) -> std::optional<std::string> {
                    if (!supervisor) return std::nullopt;
                    if (op == "start") {
                        const auto msg = supervisor->start_module(mod_id);
                        supervisor->force_snapshot_refresh();
                        return msg;
                    }
                    if (op == "stop") {
                        const auto msg = supervisor->stop_module(mod_id);
                        supervisor->force_snapshot_refresh();
                        return msg;
                    }
                    if (op == "restart") {
                        const auto msg = supervisor->restart_module(mod_id);
                        supervisor->force_snapshot_refresh();
                        return msg;
                    }
                    if (op == "reload_policy") {
                        supervisor->broadcast_reload_policy();
                        supervisor->force_snapshot_refresh();
                        return std::string{};
                    }
                    if (op == "sync" || op == "sync_module" || op == "status" || op == "add") {
                        // Note: save_policy() already broadcast reload_policy immediately before status/sync_module/add.
                        if (op == "sync") supervisor->broadcast_reload_policy();
                        supervisor->sync_desired_modules(server.config().game_modules);
                        supervisor->force_snapshot_refresh();
                        return std::string{};
                    }
                    if (op == "command" || op == "forward" || op == "drain") {
                        const auto res = supervisor->send_command(mod_id, arg);
                        if (res) {
                            supervisor->force_snapshot_refresh();
                            return *res;
                        }
                        if (op == "drain") return std::nullopt;
                        return "error: module worker '" + std::string(mod_id) + "' is not running";
                    }
                    if (op == "broadcast" || op == "broadcast_command") {
                        supervisor->broadcast_command(arg);
                        return std::string{};
                    }
                    return std::nullopt;
                });
            supervisor->sync_desired_modules(server.config().game_modules);
            supervisor->refresh_snapshots(server);
        }

        const std::uint64_t worker_started_unix = unix_now();
        std::optional<modular::WorkerControlServer> worker_ctrl;
        const std::filesystem::path worker_ready_path =
            is_worker ? modular::WorkerReadyInfo::file_path(std::filesystem::current_path(), worker_mod)
                      : std::filesystem::path{};
        if (is_worker) {
            const char* sec_env = std::getenv("OMEGA_WORKER_SECRET");
            const std::string sec = sec_env ? sec_env : std::string{};
            std::string ctrl_err;
            if (!worker_ctrl.emplace().start(
                    sec,
                    [&]() -> std::vector<std::uint8_t> {
                        OmegaServer::ModuleWorkerInfo winfo;
                        winfo.supervised = true;
                        winfo.state = "running";
                        winfo.pid = modular::current_process_id();
                        winfo.started_at = worker_started_unix;
                        winfo.binary_path = self_exe.string();
                        winfo.memory = process_info();
                        return server.export_worker_snapshot(worker_mod, winfo);
                    },
                    [&](std::string_view cmd) -> std::string {
                        return server.admin_command(cmd, "supervisor");
                    },
                    [&]() {
                        server.reload_policy_from_disk();
                        if (!s.sfco_missions_path.empty()) server.sfco_missions().load();
                        if (!s.sfls_missions_path.empty()) server.sfls_missions().load();
                    },
                    [&]() {
                        server.request_stop(OmegaServer::Lifecycle::Shutdown, 0, "module worker stopped");
                    },
                    &ctrl_err)) {
                log("worker control listener failed: " + ctrl_err);
                return 1;
            }
            modular::WorkerReadyInfo rinfo;
            rinfo.module_id = worker_mod;
            rinfo.pid = modular::current_process_id();
            rinfo.started_at = worker_started_unix;
            rinfo.ctrl_port = worker_ctrl->port();
            rinfo.port = tcp.port();
            rinfo.rt_port = original_open ? original.port() : 0;
            rinfo.svo_port = sfco_svo ? sfco_svo->http_port() : 0;
            rinfo.dme_port = sfco_dme ? sfco_dme->tcp_port() : 0;
            rinfo.uya_dme_port = uya_dme ? uya_dme->tcp_port() : 0;
#ifdef OPENMEDIUS_UMBRELLANET
            if (outbreak_host) {
                const auto bp = outbreak_host->bound_ports();
                rinfo.ob_http_port = bp.http_port;
                rinfo.ob_snap_port = bp.snap_udp_port;
            }
#endif
            rinfo.binary_path = self_exe.string();
            write_file_atomic(worker_ready_path, rinfo.format());
            log("module worker '" + worker_mod + "' ready (pid " + std::to_string(rinfo.pid) +
                ", ctrl :" + std::to_string(rinfo.ctrl_port) + ")");
        }

        auto make_rt_events = [&](TcpServer& listener, std::uint32_t id_flag, bool allow_uya_gateway) {
            TcpServer::Events ev;
            ev.connected = [&, id_flag, allow_uya_gateway](std::uint32_t raw_conn, std::uint32_t ip) {
                const std::uint32_t rt_id = raw_conn | id_flag;
                rt_sessions.erase(rt_id);
                rt_live.erase(rt_id);
                const std::string from = std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 0xff) + "." +
                                         std::to_string((ip >> 8) & 0xff) + "." + std::to_string(ip & 0xff);
                std::uint16_t index = 0;
                for (std::uint16_t i = 1; i < 32 && !index; ++i)
                    if (std::none_of(rt_live.begin(), rt_live.end(), [i](const auto& e) { return e.second.index == i; }))
                        index = i;
                if (!index) index = static_cast<std::uint16_t>(1 + ((raw_conn - 1) % 31));
                rt_live[rt_id] = RtLive{index, ip, steady_ms(), false, false, 0, {}};
                rt_sessions.emplace(rt_id, RtSession(index, ip));
                rt_sessions.at(rt_id).set_security(rt_key, s.rt_encrypt_replies);
                rt_sessions.at(rt_id).set_sfco_keys(sfco_rt.rsa_keys);
                if (allow_uya_gateway && uya_mas_gateway) rt_sessions.at(rt_id).enable_uya_handoff();
                log("rt conn " + std::to_string(rt_id) + " connected from " + from + " (original client, index " +
                    std::to_string(index) + ")");
                server.on_connect(rt_id | kOriginalConn, ip, ClientKind::Original);
            };
            ev.raw = [&, id_flag, allow_uya_gateway](std::uint32_t raw_conn, std::span<const std::uint8_t> bytes) {
                const std::uint32_t rt_id = raw_conn | id_flag;
                if (allow_uya_gateway && uya_mas_gateway && uya_mas_gateway->contains(raw_conn)) {
                    if (!uya_mas_gateway->queue(raw_conn, bytes, steady_ms())) {
                        log("UYA gateway: backend send queue limit exceeded");
                        listener.abort(raw_conn);
                    }
                    return;
                }
                auto it = rt_sessions.find(rt_id);
                if (it == rt_sessions.end()) return;
                auto lv_it = rt_live.find(rt_id);
                if (lv_it != rt_live.end()) lv_it->second.last_ms = steady_ms();
                std::vector<std::uint8_t> seeded_tail;
                if (is_worker && lv_it != rt_live.end() && !lv_it->second.seed_checked) {
                    auto& sb = lv_it->second.seed_buf;
                    sb.insert(sb.end(), bytes.begin(), bytes.end());
                    static constexpr std::string_view kSeedMagic = "OMEGA_RC1 ";
                    const std::size_t cmp_len = std::min(sb.size(), kSeedMagic.size());
                    if (std::memcmp(sb.data(), kSeedMagic.data(), cmp_len) != 0) {
                        lv_it->second.seed_checked = true;
                        seeded_tail = std::move(sb);
                        sb.clear();
                        bytes = seeded_tail;
                    } else if (sb.size() < kSeedMagic.size()) {
                        return;
                    } else {
                        const auto nl = std::find(sb.begin(), sb.end(), static_cast<std::uint8_t>('\n'));
                        if (nl == sb.end()) {
                            if (sb.size() > 512) {
                                listener.abort(raw_conn);
                            }
                            return;
                        }
                        std::string line(reinterpret_cast<const char*>(sb.data()),
                                         static_cast<std::size_t>(nl - sb.begin()));
                        if (!line.empty() && line.back() == '\r') line.pop_back();
                        std::istringstream iss(line.substr(kSeedMagic.size()));
                        std::string hex_rc;
                        std::size_t skip_tx = 0;
                        iss >> hex_rc >> skip_tx;
                        const auto decoded_rc = from_hex(hex_rc);
                        if (decoded_rc.size() == rtcrypto::kBlock) {
                            rtcrypto::Block fixed_rc{};
                            std::copy(decoded_rc.begin(), decoded_rc.end(), fixed_rc.begin());
                            it->second.set_security(rt_key, s.rt_encrypt_replies, [fixed_rc]() { return fixed_rc; });
                        }
                        lv_it->second.skip_tx_bytes = skip_tx;
                        lv_it->second.seed_checked = true;
                        seeded_tail.assign(nl + 1, sb.end());
                        sb.clear();
                        bytes = seeded_tail;
                        if (bytes.empty()) return;
                    }
                }
                const bool hide_wire_bytes =
                    it->second.combat_ops() || (!bytes.empty() && bytes.front() == rtmsg::ClientHello);
                if ((!allow_uya_gateway || !uya_mas_gateway) && !hide_wire_bytes)
                    log("rt conn " + std::to_string(rt_id) + " -> " + std::to_string(bytes.size()) + " byte(s): " +
                        hex_preview(bytes, 64));
                auto out = it->second.feed(bytes);
                if (lv_it != rt_live.end() && lv_it->second.skip_tx_bytes > 0 && !out.to_client.empty()) {
                    const std::size_t drop = std::min(lv_it->second.skip_tx_bytes, out.to_client.size());
                    out.to_client.erase(out.to_client.begin(), out.to_client.begin() + static_cast<std::ptrdiff_t>(drop));
                    lv_it->second.skip_tx_bytes -= drop;
                }
                for (const auto& line : out.log) log("rt conn " + std::to_string(rt_id) + ": " + line);
                if (allow_uya_gateway && out.uya) {
                    const auto ip = rt_live.at(rt_id).peer_ip;
                    if (!uya_mas_gateway->attach(raw_conn, ip, std::move(*out.uya), steady_ms())) {
                        log("UYA gateway: could not open the private authentication backend");
                        listener.abort(raw_conn);
                        return;
                    }
                    if (!out.to_client.empty()) listener.send(raw_conn, std::move(out.to_client));
                    rt_sessions.erase(it);
                    rt_live.erase(rt_id);
                    update_player_data([&] { server.on_disconnect(rt_id | kOriginalConn); });
                    return;
                }
                if (out.connected && it->second.combat_ops()) {
                    if (games::is_sfdm(out.app_id) && sfco_rt.sfdm_key) {
                        server.set_conn_sfco_rsa_public_key(rt_id | kOriginalConn, sfco_rt.sfdm_key->n);
                    } else if (const auto* active_key = it->second.active_rsa_key()) {
                        server.set_conn_sfco_rsa_public_key(rt_id | kOriginalConn, active_key->n);
                    }
                }
                if (out.connected && !server.accept_original_client(rt_id | kOriginalConn, out.app_id,
                                                                    it->second.client_info(), out.connect_session_key)) {
                    listener.close(raw_conn);
                    return;
                }
                if (out.connected) log("rt conn " + std::to_string(rt_id) + ": connect accepted");
                if (!out.to_client.empty()) listener.send(raw_conn, std::move(out.to_client));
                for (const auto& f : out.medius) {
                    ++frames_this_tick;
                    log("rt conn " + std::to_string(rt_id) + " -> Medius " + std::to_string(f.type) + " (" +
                        std::to_string(f.body.size()) + " bytes)" + (it->second.combat_ops() ? "" : ": " + hex_preview(f.body, 32)));
                    update_player_data([&] { server.on_frame(rt_id | kOriginalConn, f); });
                }
                if (out.close) listener.close(raw_conn);
            };
            ev.frame = [](std::uint32_t, const Frame&) {};
            ev.disconnected = [&, id_flag, allow_uya_gateway](std::uint32_t raw_conn) {
                const std::uint32_t rt_id = raw_conn | id_flag;
                if (allow_uya_gateway && uya_mas_gateway && uya_mas_gateway->detach(raw_conn)) return;
                rt_sessions.erase(rt_id);
                if (!rt_live.erase(rt_id)) return;
                log("rt conn " + std::to_string(rt_id) + " closed");
                update_player_data([&] { server.on_disconnect(rt_id | kOriginalConn); });
            };
            return ev;
        };
        TcpServer::Events rt_events = make_rt_events(original, 0u, true);
        TcpServer::Events sfco_rt_events = make_rt_events(sfco_tcp, kSfcoListenerConn, false);
        TcpServer::Events uya_lobby_events;
        uya_lobby_events.connected = [&](std::uint32_t conn, std::uint32_t ip) {
            if (uya_lobby.connection_count() > 256) {
                uya_lobby.abort(conn);
                return;
            }
            auto& peer = uya_lobby_peers.emplace(conn, UyaLobbyPeer{RtSession(0), ip, steady_ms()}).first->second;
            peer.rt.set_security(rt_key);
            peer.rt.enable_uya_handoff(true);
        };
        uya_lobby_events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) {
            if (uya_mls_gateway->contains(conn)) {
                if (!uya_mls_gateway->queue(conn, bytes, steady_ms())) {
                    log("UYA gateway: lobby backend send queue limit exceeded");
                    uya_lobby.abort(conn);
                }
                return;
            }
            const auto peer = uya_lobby_peers.find(conn);
            if (peer == uya_lobby_peers.end()) return;
            auto out = peer->second.rt.feed(bytes);
            if (!out.to_client.empty()) uya_lobby.send(conn, std::move(out.to_client));
            if (out.uya) {
                if (!uya_mls_gateway->attach(conn, peer->second.peer_ip, std::move(*out.uya), steady_ms())) {
                    log("UYA gateway: could not open the private lobby backend");
                    uya_lobby.abort(conn);
                }
                uya_lobby_peers.erase(peer);
            } else if (out.close) {
                uya_lobby.abort(conn);
            }
        };
        uya_lobby_events.disconnected = [&](std::uint32_t conn) {
            uya_mls_gateway->detach(conn);
            uya_lobby_peers.erase(conn);
        };
        auto admin_events = web_events;
        auto portal_events = player_web_events;
        if (s.postgres_shared || multi_proc_stores) {
            admin_events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) {
                update_player_data([&] { web_events.raw(conn, bytes); });
            };
            portal_events.raw = [&](std::uint32_t conn, std::span<const std::uint8_t> bytes) {
                update_player_data([&] { player_web_events.raw(conn, bytes); });
            };
        }
        OmegaServer::Lifecycle ending = OmegaServer::Lifecycle::None;
        auto postgres_checked = std::chrono::steady_clock::now();
        auto shared_refreshed = postgres_checked;
        const auto request_shutdown = [&](const char* reason) {
            update_player_data([&] { server.request_stop(OmegaServer::Lifecycle::Shutdown, 0, reason); });
        };
        while (ending == OmegaServer::Lifecycle::None) {
            const auto tick_start = std::chrono::steady_clock::now();
            if (postgres && (postgres->failed() || tick_start - postgres_checked >= std::chrono::seconds(5))) {
                postgres->check_connection();
                postgres_checked = tick_start;
            }
            frames_this_tick = 0;
            // A signal, a service stop, the console's quit, --run-seconds or the parent's end: a shutdown now (the
            // sessions are still closed and the stores saved).
            const bool pending_now = server.lifecycle_pending() == OmegaServer::Lifecycle::Shutdown;
            if (g_stop && !pending_now) request_shutdown("the server is stopping");
            const bool any_rt_open = (original_open || sfco_tcp_open || sup_mas_router.has_value() ||
                                      sup_sfco_mls_router.has_value() || sup_psp_dme_router.has_value() ||
                                      sup_uya_dme_router.has_value());
            const bool fast_psp =
                (sfco_svo && sfco_svo->has_active_connections()) ||
                (sfco_dme && sfco_dme->has_active_clients()) ||
                (sup_svo_router && sup_svo_router->has_active_connections()) ||
                (sup_psp_dme_router && sup_psp_dme_router->has_active_sessions()) ||
                (sup_mas_router && sup_mas_router->has_active_sessions()) ||
                (sup_sfco_mls_router && sup_sfco_mls_router->has_active_sessions()) ||
                (sup_uya_dme_router && sup_uya_dme_router->has_active_sessions());
            const int poll_ms =
                (passwords.outstanding() || server.p2p_relay().active_world_count() > 0 || fast_psp ||
                 is_supervisor || worker_is_psp || sfco_svo.has_value())
                    ? 1
                    : ((any_rt_open || is_worker) ? 5 : 50);
            if (worker_ctrl) worker_ctrl->poll();
            if (sup_port_router) sup_port_router->poll(poll_ms);
            else tcp.poll(poll_ms, events, relay ? &udp : nullptr);
            if (worker_ctrl) worker_ctrl->poll();
            if (sup_mas_router) sup_mas_router->poll(0);
            if (sup_sfco_mls_router) sup_sfco_mls_router->poll(0);
            if (sup_uya_dme_router) sup_uya_dme_router->poll(0);
            if (sup_psp_dme_router) sup_psp_dme_router->poll(0);
            if (sup_svo_router) sup_svo_router->poll(0);
#ifdef OPENMEDIUS_UMBRELLANET
            if (sup_outbreak_router) sup_outbreak_router->poll();
#endif
            if (sfco_svo) sfco_svo->poll(0);
            if (original_open) original.poll(0, rt_events);
            if (sfco_tcp_open) sfco_tcp.poll(0, sfco_rt_events);
            if (uya_dme) uya_dme->poll(0);
            if (sfco_dme) sfco_dme->poll(0);
#ifdef OPENMEDIUS_UMBRELLANET
            if (outbreak_host) outbreak_host->poll(0);
#endif
            if (original_open && uya_mas_gateway) {
                const std::uint64_t now_ms = steady_ms();
                uya_mas_gateway->poll(original, now_ms, log);
                uya_lobby.poll(0, uya_lobby_events);
                const auto lobby_now = steady_ms();
                for (const auto& [conn, peer] : uya_lobby_peers)
                    if (lobby_now - peer.started >= 5000) uya_lobby.abort(conn);
                uya_mls_gateway->poll(uya_lobby, lobby_now, log);
            }
            if (any_rt_open) {
                const std::uint64_t now_ms = steady_ms();
                for (auto& [rt_id, lv] : rt_live) {
                    if (lv.closing || now_ms - lv.last_ms < kRtIdleMs) continue;
                    lv.closing = true;
                    log("rt conn " + std::to_string(rt_id) + " idle for " + std::to_string(kRtIdleMs / 1000) +
                        " s: closed (frees client index " + std::to_string(lv.index) + ")");
                    if (rt_id & kSfcoListenerConn) sfco_tcp.close(rt_id & ~kSfcoListenerConn);
                    else original.close(rt_id);
                }
            }
            if (web_open) {  // 134web1
                web_tcp.poll(0, admin_events);
                web.tick();
            }
            if (player_web_open) {
                player_web_tcp.poll(0, portal_events);
                player_web.tick();
            }
            passwords.drain();
            discord_workers.drain();
#ifndef _WIN32
            if (dnas_workers) dnas_workers->drain();
#endif
            if (dns_setup) {  // 134on5: the DNS responder (polled each tick; at most 50 ms late)
                for (int n = 0; n < 256; ++n) {
                    auto d = dns_socket.receive();
                    if (!d) break;
                    const auto r = dns_setup->rules.handle(d->bytes, dns_setup->upstream.has_value());
                    if (r.kind == DnsResponder::Kind::Forward) {
                        const auto q = dns_forwarder.outgoing(d->bytes, d->ip, d->port, steady_ms());
                        if (!q.empty())
                            dns_upstream_socket.send_to(dns_setup->upstream->first, dns_setup->upstream->second, q);
                    } else if (!r.reply.empty()) {
                        if (r.kind == DnsResponder::Kind::Answer &&
                            r.name.find(".dnas.playstation.org") != std::string::npos) {
                            const std::string hint = "HINT " + ip_text(d->ip) + " " + r.name;
                            dns_socket.send_to(0x7f000001u, 5353,
                                               std::span<const std::uint8_t>(
                                                   reinterpret_cast<const std::uint8_t*>(hint.data()), hint.size()));
                        }
                        dns_socket.send_to(d->ip, d->port, r.reply);
                        log("dns " + ip_text(d->ip) + ": " + r.name + " (type " + std::to_string(r.qtype) + ") " +
                            (r.kind == DnsResponder::Kind::Answer ? "answered" : "refused"));
                    }
                }
                for (int n = 0; dns_setup->upstream && n < 256; ++n) {
                    auto d = dns_upstream_socket.receive();
                    if (!d) break;
                    if (d->ip != dns_setup->upstream->first) continue;
                    if (auto back = dns_forwarder.incoming(d->bytes, steady_ms()))
                        dns_socket.send_to(back->ip, back->port, back->reply);
                }
            }
            if (nat_socket.is_open()) {  // 134on7: the NAT service (polled each tick, like the DNS responder)
                for (int n = 0; n < 256; ++n) {
                    auto d = nat_socket.receive();
                    if (!d) break;
                    if (const auto answer = nat_service_answer(d->bytes, d->ip, d->port)) {
                        server.on_nat_probe(d->ip, d->port);
                        nat_socket.send_to(d->ip, d->port, *answer);
                        log("nat: " + ip_text(d->ip) + ":" + std::to_string(d->port) + " resolved (" + hex_preview(d->bytes) + ")");
                    } else if (!(d->bytes.size() == 4 && d->bytes[3] == 0xd4)) {  // the 5 s heartbeat: not logged
                        log("nat: " + ip_text(d->ip) + ":" + std::to_string(d->port) + " sent " +
                            std::to_string(d->bytes.size()) + " byte(s), no answer (" + hex_preview(d->bytes) + ")");
                    }
                }
            }
            server.poll_p2p_relay();
            if (relay) {
                for (int n = 0; n < 4096; ++n) {
                    auto d = udp.receive();
                    if (!d) break;
                    relay->on_datagram(d->ip, d->port, d->bytes, steady_ms());
                }
                // The counters in the log every 10 seconds while they change.
                const std::uint64_t seen = relay->stats().received;
                if (seen != relay_logged && std::chrono::steady_clock::now() - last_relay_log > std::chrono::seconds(10)) {
                    const std::string st = relay->status(steady_ms());
                    log(st.substr(0, st.find('\n')));
                    relay_logged = seen;
                    last_relay_log = std::chrono::steady_clock::now();
                }
            }
            std::deque<std::string> lines;
            {
                std::lock_guard<std::mutex> lock(console_mutex);
                lines.swap(console_lines);
            }
            for (const auto& line : lines) {
                if (line == "quit" || line == "exit") {
                    request_shutdown("the server is stopping (console)");
                    break;
                }
                std::string out;
                update_player_data([&] { out = server.admin_command(line, "console"); });
                if (!out.empty()) std::cout << out << "\n" << std::flush;
            }
            const auto now = std::chrono::steady_clock::now();
            if (!run_out && run_seconds > 0 && now - start > std::chrono::seconds(run_seconds)) {
                run_out = true;
                log("omega_server: --run-seconds " + std::to_string(run_seconds) + " reached");
                request_shutdown("the server is stopping");
            }
            if (parent.active() && now - last_parent_check > std::chrono::milliseconds(500)) {
                last_parent_check = now;
                if (parent.gone() && server.lifecycle_pending() != OmegaServer::Lifecycle::Shutdown) {
                    log("omega_server: parent process " + std::to_string(parent_pid) + " gone, stopping");
                    request_shutdown("the server is stopping");
                }
            }
            if ((s.postgres_shared || multi_proc_stores) && now - shared_refreshed >= std::chrono::milliseconds(250)) {
                update_player_data([&] { server.tick(false); });
                shared_refreshed = now;
            } else {
                server.tick(!(s.postgres_shared || multi_proc_stores));
            }
            if (supervisor) supervisor->tick(server);
            if (sfco_svo) sfco_svo->poll(0);
            if (sfco_dme) sfco_dme->poll(0);
            ending = server.lifecycle_due();
            if (!(s.postgres_shared || multi_proc_stores) && now - last_flush > std::chrono::seconds(30)) {
                server.flush_stats();
                last_flush = now;
            }
#ifdef OPENMEDIUS_UMBRELLANET
            if (outbreak_host && now >= outbreak_next_sync) {
                outbreak_next_sync = now + (is_worker ? std::chrono::milliseconds(200) : std::chrono::milliseconds(1000));
                const auto src = outbreak_host->snapshot();
                OmegaServer::OutbreakSnapshot dst;
                dst.running = src.running;
                dst.registered_accounts = src.registered_accounts;
                auto copy_mod = [](const umbrellanet::GameModuleSnapshot& in, OmegaServer::OutbreakModuleView& out) {
                    out.module_id = in.module_id;
                    out.enabled = in.enabled;
                    out.online_players = in.online_players;
                    out.open_rooms = in.open_rooms;
                    out.active_matches = in.active_matches;
                    auto reg_str = [](umbrellanet::ClientRegion r) -> const char* {
                        return r == umbrellanet::ClientRegion::Pal   ? "PAL"
                             : r == umbrellanet::ClientRegion::NtscJ ? "NTSC-J"
                                                                     : "NTSC-U/C";
                    };
                    auto tr_str = [](umbrellanet::TransportKind t) -> const char* {
                        return t == umbrellanet::TransportKind::SnapUdp ? "SNAP" : "KDDI";
                    };
                    auto copy_slots = [](const std::vector<umbrellanet::InventorySlotTelemetry>& src_items) {
                        std::vector<OmegaServer::OutbreakInventorySlotView> dst_items;
                        dst_items.reserve(src_items.size());
                        for (const auto& s : src_items) {
                            dst_items.push_back({s.slot_index, s.item_id, s.item_name, s.item_category,
                                                 s.count, s.uses_observed, s.equipped, s.is_pack_slot});
                        }
                        return dst_items;
                    };
                    auto copy_telemetry = [&](const umbrellanet::LivePlayerTelemetry& t) {
                        OmegaServer::OutbreakTelemetryView tv;
                        tv.active = t.active;
                        tv.slot_index = t.slot_index;
                        tv.character_id = t.character_id;
                        tv.costume = t.costume;
                        tv.npc_model = t.npc_model;
                        tv.character_name = t.character_name;
                        tv.room_id = t.room_id;
                        tv.room_name = t.room_name;
                        tv.pos_x = t.pos_x;
                        tv.pos_y = t.pos_y;
                        tv.pos_z = t.pos_z;
                        tv.hp = t.hp;
                        tv.max_hp = t.max_hp;
                        tv.status_flags = t.status_flags;
                        tv.condition = t.condition;
                        tv.bleeding = t.bleeding;
                        tv.poisoned = t.poisoned;
                        tv.dying = t.dying;
                        tv.down = t.down;
                        tv.dead = t.dead;
                        tv.zombified = t.zombified;
                        tv.virus_stage = t.virus_stage;
                        tv.virus_min_pct = t.virus_min_pct;
                        tv.virus_max_pct = t.virus_max_pct;
                        tv.action = t.action;
                        tv.hand_slot = t.hand_slot;
                        tv.equipped_item_id = t.equipped_item_id;
                        tv.equipped_weapon = t.equipped_weapon;
                        tv.equipped_category = t.equipped_category;
                        tv.equipped_ammo = t.equipped_ammo;
                        tv.personal_item_id = t.personal_item_id;
                        tv.personal_item_name = t.personal_item_name;
                        tv.personal_item_icon = t.personal_item_icon;
                        tv.personal_item_note = t.personal_item_note;
                        tv.has_backpack = t.has_backpack;
                        tv.items = copy_slots(t.items);
                        tv.pack_items = copy_slots(t.pack_items);
                        return tv;
                    };
                    auto copy_member = [&](const umbrellanet::RoomMemberSummary& m) {
                        OmegaServer::OutbreakRoomMemberView mv;
                        mv.user_id = m.user_id;
                        mv.slot_index = m.slot_index;
                        mv.username = m.username;
                        mv.nickname = m.nickname;
                        mv.region = reg_str(m.region);
                        mv.transport = tr_str(m.transport);
                        mv.character_id = m.character_id;
                        mv.character_kind = m.character_kind;
                        mv.is_host = m.is_host;
                        mv.in_game_connected = m.in_game_connected;
                        mv.disconnected = m.disconnected;
                        mv.depart_reason = m.depart_reason;
                        mv.departed_elapsed_s = m.departed_elapsed_s;
                        mv.died_elapsed_s = m.died_elapsed_s;
                        mv.telemetry = copy_telemetry(m.telemetry);
                        return mv;
                    };
                    for (const auto& p : in.players) {
                        OmegaServer::OutbreakPlayerView pv;
                        pv.user_id = p.user_id;
                        pv.username = p.username;
                        pv.nickname = p.nickname;
                        pv.jp_handle_id = p.jp_handle_id;
                        pv.region = reg_str(p.region);
                        pv.transport = tr_str(p.transport);
                        pv.channel_oid = p.channel_oid;
                        pv.room_oid = p.room_oid;
                        pv.channel_name = p.channel_name;
                        pv.room_name = p.room_name;
                        pv.scenario_name = p.scenario_name;
                        pv.peer_ip = p.peer_ip;
                        pv.connected_s = p.connected_s;
                        pv.in_game = p.in_game;
                        pv.telemetry = copy_telemetry(p.telemetry);
                        out.players.push_back(std::move(pv));
                    }
                    for (const auto& r : in.rooms) {
                        OmegaServer::OutbreakRoomView rv;
                        rv.room_oid = r.room_oid;
                        rv.game_id = std::string(umbrellanet::game_module_id(r.game));
                        rv.plaza_id = r.plaza_id;
                        rv.area_id = r.area_id;
                        rv.slot_id = r.slot_id;
                        rv.name = r.name;
                        rv.town_name = r.town_name;
                        rv.area_name = r.area_name;
                        rv.scenario_name = r.scenario_name;
                        rv.host_region = reg_str(r.host_region);
                        rv.host_name = r.host_name;
                        rv.cur_players = r.cur_players;
                        rv.launched_players = r.launched_players;
                        rv.max_players = r.max_players;
                        rv.scenario_id = r.scenario_id;
                        rv.difficulty = r.difficulty;
                        rv.has_password = r.has_password;
                        rv.friendly_fire = r.friendly_fire;
                        rv.nightmare = r.nightmare;
                        rv.infinity = r.infinity;
                        rv.in_game = r.in_game;
                        rv.age_s = r.age_s;
                        rv.wait_limit_s = r.wait_limit_s;
                        rv.match_elapsed_s = r.match_elapsed_s;
                        for (const auto& m : r.members) rv.members.push_back(copy_member(m));
                        for (const auto& dm : r.departed_members) rv.departed_members.push_back(copy_member(dm));
                        out.rooms.push_back(std::move(rv));
                    }
                };
                copy_mod(src.reobf1, dst.reobf1);
                copy_mod(src.reobf2, dst.reobf2);
                server.set_outbreak_snapshot(std::move(dst));
            }
#endif
            const auto spent = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - tick_start).count());
            const auto waited = sup_port_router ? sup_port_router->last_wait_us() : tcp.last_wait_us();
            server.note_tick(spent > waited ? spent - waited : 0, frames_this_tick);
        }
        const bool restart = ending == OmegaServer::Lifecycle::Restart;
        const std::string reason = server.stop_reason();
        if (is_worker && !worker_ready_path.empty()) {
            std::error_code ec;
            std::filesystem::remove(worker_ready_path, ec);
        }
        if (supervisor && !restart) {
            supervisor->stop_all();
        }
        if (sup_port_router) sup_port_router->set_local_handlers({}, {});
#ifdef OPENMEDIUS_UMBRELLANET
        if (outbreak_host) outbreak_host->stop();
#endif
        update_player_data([&] {
            server.shutdown_sessions(std::string(restart ? "The server is restarting now" : "The server is shutting down now") +
                                     (reason.empty() ? "." : ": " + reason));
        });
        if (postgres) postgres->check_connection();
        // The goodbyes are written before the sockets close (TcpServer::close sends what is queued first); a new
        // connection meanwhile is closed at once.
        TcpServer::Events drain;
        drain.connected = [&](std::uint32_t conn, std::uint32_t) { tcp.close(conn); };
        drain.frame = [](std::uint32_t, const Frame&) {};
        drain.disconnected = events.disconnected;
        const auto drain_until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (tcp.connection_count() > 0 && std::chrono::steady_clock::now() < drain_until) tcp.poll(20, drain);
        web.attach(nullptr);  // 134web1: before this life's server is destroyed
        player_web.attach(nullptr);
        if (relay) log(relay->status(steady_ms()));
        if (!restart) {
            log("omega_server stopping");
            return 0;
        }
        log("omega_server restarting (in-process)");
        try {
            Settings next = load_settings(cl);
            if (next.uya_backend_mas != s.uya_backend_mas || next.uya_backend_mls != s.uya_backend_mls ||
                next.uya_lobby_port != s.uya_lobby_port) {
                log("omega_server: changing UYA gateway ports requires a process restart");
                next.uya_backend_mas = s.uya_backend_mas;
                next.uya_backend_mls = s.uya_backend_mls;
                next.uya_lobby_port = s.uya_lobby_port;
            }
            if (next.postgres_service != s.postgres_service || next.postgres_shared != s.postgres_shared) {
                log("omega_server: changing PostgreSQL settings requires a process restart");
                next.postgres_service = s.postgres_service;
                next.postgres_shared = s.postgres_shared;
            }
            if (next.bind_text != first_bind || (next.cfg.port != s.cfg.port && next.cfg.port != first_port) ||
                next.cfg.relay_port != first_relay_port)
                log("omega_server: bind / port / relay_port changes need a process restart; keeping " + first_bind + ":" +
                    std::to_string(first_port) + (udp.is_open() ? ", relay " + std::to_string(udp.port()) : ""));
            if (next.log_path != s.log_path || next.log_max_bytes != s.log_max_bytes || next.log_keep != s.log_keep) {
                std::lock_guard<std::mutex> lock(log_mutex);
                if (!log_file.open(next.log_path, next.log_max_bytes, next.log_keep))
                    std::cerr << "omega_server: cannot open the log " << next.log_path << "\n";
            }
            json_log = next.log_format == "json";
            s = std::move(next);
        } catch (const std::exception& e) {
            log(std::string("omega_server: the settings did not load again (") + e.what() + "); keeping the previous ones");
        }
        g_stop = false;
    }
} catch (const std::exception& e) {
    std::cerr << "omega_server: " << e.what() << "\n";
    return 1;
}

#ifdef _WIN32
// 132on2g (ONLINE_DEPLOY.md "Windows service"): `omega_server --service --data-dir DIR [server options]` run by the
// Service Control Manager (sc.exe create ... binPath= "...omega_server.exe --service --data-dir ..."). STOP and
// the system's shutdown set g_stop: the same graceful stop as Ctrl+C.
int g_service_argc = 0;
char** g_service_argv = nullptr;
SERVICE_STATUS_HANDLE g_service_handle = nullptr;
SERVICE_STATUS g_service_status{};

void set_service_state(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0) {
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_service_status.dwCurrentState = state;
    g_service_status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_service_status.dwWin32ExitCode = exit_code == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR;
    g_service_status.dwServiceSpecificExitCode = exit_code;
    g_service_status.dwWaitHint = wait_hint;
    if (g_service_handle) SetServiceStatus(g_service_handle, &g_service_status);
}

DWORD WINAPI service_control(DWORD control, DWORD, LPVOID, LPVOID) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        g_stop = true;
        set_service_state(SERVICE_STOP_PENDING, 0, 15000);
        return NO_ERROR;
    }
    return control == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_service_handle = RegisterServiceCtrlHandlerExW(L"omega_server", service_control, nullptr);
    if (!g_service_handle) return;
    set_service_state(SERVICE_RUNNING);
    const int code = run_server(g_service_argc, g_service_argv, true);
    set_service_state(SERVICE_STOPPED, static_cast<DWORD>(code));
}

int run_service(int argc, char** argv) {
    g_service_argc = argc;
    g_service_argv = argv;
    wchar_t name[] = L"omega_server";
    const SERVICE_TABLE_ENTRYW table[] = {{name, service_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        std::cerr << "omega_server --service: not started by the Service Control Manager (error " << GetLastError()
                  << "); run it without --service from a console\n";
        return 1;
    }
    return 0;
}
#endif

// ---- admin mode --------------------------------------------------------------------------------------------------

// The login sequence the game runs (ONLINE.md §3.2): session begin, the usage / privacy policy, then the login.
bool sign_in(OnlineClient& c, const std::string& name, const std::string& password, std::string* key_out,
             std::int32_t* status_out, std::uint32_t* account_out = nullptr) {
    c.send_medius(mid::SessionBegin, request::session_begin("sb"));
    const auto sb = c.wait_for(mid::SessionBeginResponse, 3000);
    if (!sb) return false;
    const std::string key = get_str(sb->body, kSessionKeyOffset, kSessionKeyLength);
    c.send_medius(mid::GetPolicy, request::policy(key, false));
    if (c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000).empty()) return false;
    c.send_medius(mid::GetPolicy, request::policy(key, true));
    if (c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000).empty()) return false;
    c.send_medius(mid::GetAnnouncements, request::announcements(key));
    if (c.wait_for_list(mid::GetAnnouncementsResponse, 0x408, 3000).empty()) return false;
    c.send_medius(mid::AccountLogin, request::login(key, name, password));
    const auto lr = c.wait_for(mid::AccountLoginResponse, 3000);
    if (!lr) return false;
    if (key_out) *key_out = key;
    if (status_out) *status_out = get_i32(lr->body, kStatusOffset);
    if (account_out) *account_out = static_cast<std::uint32_t>(get_i32(lr->body, 0x1c));
    return true;
}

int run_admin(int argc, char** argv) {
    if (argc < 3) return usage();
    const std::string server = argv[2];
    std::string token, user, password, command;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--token" && i + 1 < argc) token = argv[++i];
        else if (a == "--user" && i + 1 < argc) user = argv[++i];
        else if (a == "--password" && i + 1 < argc) password = argv[++i];
        else command += (command.empty() ? "" : " ") + a;
    }
    if (command.empty() || (token.empty() && user.empty())) return usage();
    OnlineClient c;
    std::string error;
    if (!c.connect(server, &error)) {
        std::cerr << "omega_server admin: " << error << "\n";
        return 1;
    }
    c.hello(this_platform(), 1, cap::Admin | cap::Notices);
    if (!user.empty()) {
        std::int32_t st = 0;
        if (!sign_in(c, user, password, nullptr, &st) || st != status::Success) {
            std::cerr << "omega_server admin: login failed (status " << st << ")\n";
            return 1;
        }
    }
    c.send_ext(ext::AdminCommand, ExtWriter().str(token.empty() ? command : "token " + token + " " + command).bytes());
    const auto reply = c.wait_admin_reply(5000);
    if (!reply) {
        std::cerr << "omega_server admin: no reply\n";
        return 1;
    }
    std::cout << *reply << "\n";
    return reply->rfind("denied", 0) == 0 ? 1 : 0;
}

// ---- demo mode (PORT-ONLY test clients, the loopback evidence) ---------------------------------------------------

struct Demo {
    std::string server;
    int failures = 0;
    void check(bool ok, const std::string& what) {
        std::cout << (ok ? "  ok   " : "  FAIL ") << what << "\n" << std::flush;
        if (!ok) ++failures;
    }
};

std::string policy_text(const std::vector<Frame>& rows) {
    std::string s;
    for (const auto& f : rows)
        if (get_i32(f.body, kStatusOffset) == status::Success) s += get_str(f.body, 0x1c, 256);
    return s;
}

// A statistics record in 002cbd40's layout (ONLINE.md §3.6) for the demo's scripted clients.
std::vector<std::uint8_t> demo_record(std::uint8_t rank, std::uint32_t shots, std::uint32_t hits, std::uint32_t kills,
                                      std::uint32_t deaths) {
    std::vector<std::uint8_t> r(kStatsBlobSize, 0);
    r[0] = kStatsBlobVersion;
    r[1] = rank;
    r[3] = static_cast<std::uint8_t>(shots ? 100 * hits / shots : 0);
    put_i32(r, 0x10, static_cast<std::int32_t>(shots));
    put_i32(r, 0x14, static_cast<std::int32_t>(hits));
    put_i32(r, 0x1c, static_cast<std::int32_t>(kills));
    put_i32(r, 0x20, static_cast<std::int32_t>(deaths));
    return r;
}

int run_demo(int argc, char** argv) {
    if (argc < 3) return usage();
    Demo d;
    d.server = argv[2];
    const std::string stamp = std::to_string(unix_now() % 100000);
    const std::string host_name = "Gabe" + stamp, join_name = "Lian" + stamp;
    auto connect = [&](OnlineClient& c, const char* who) {
        std::string error;
        const bool ok = c.connect(d.server, &error);
        d.check(ok, std::string(who) + " connects to " + d.server + (ok ? "" : ": " + error));
        if (ok) c.hello(Platform::Pc, 1, cap::All);
        return ok;
    };

    std::cout << "== 1. ONLINECN after DNAS: the policy pages, Decline (the client leaves for ONOFFSEL)\n";
    {
        OnlineClient c;
        if (!connect(c, "client C")) return 1;
        c.send_medius(mid::SessionBegin, request::session_begin("sb"));
        const auto sb = c.wait_for(mid::SessionBeginResponse, 3000);
        d.check(sb && get_i32(sb->body, 0x2c) == 0, "SessionBegin (27 -> 28) status 0, session key issued");
        const std::string key = sb ? get_str(sb->body, kSessionKeyOffset, kSessionKeyLength) : "";
        c.send_medius(mid::GetPolicy, request::policy(key, false));
        const auto usage_rows = c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000);
        std::cout << "  usage policy page (PolicyTitle1):\n    " << policy_text(usage_rows) << "\n";
        d.check(!usage_rows.empty() && get_str(usage_rows[0].body, 0, 21) == "USAGE", "GetPolicy USAGE echoed");
        std::cout << "  [Decline] -> LOBBY_STR 0xe quit popup -> yes -> 0x0029de70 -> ONOFFSEL; the client disconnects\n";
        c.disconnect();
    }

    std::cout << "== 2. Host: sign-up, policy -> Accept, announcements, login, lobby, create game\n";
    OnlineClient a;
    if (!connect(a, "client A (host)")) return 1;
    a.pump(200);
    d.check(a.welcomed(), "ext Welcome: server '" + a.server_name() + "', caps " + std::to_string(a.caps()) +
                              ", allow_cheats " + (a.cheats_allowed() ? "1" : "0"));
    a.send_medius(mid::SessionBegin, request::session_begin("sb"));
    const auto sba = a.wait_for(mid::SessionBeginResponse, 3000);
    const std::string key_a = sba ? get_str(sba->body, kSessionKeyOffset, kSessionKeyLength) : "";
    a.send_medius(mid::GetPolicy, request::policy(key_a, false));
    const auto pa = a.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000);
    std::cout << "  usage policy page:\n    " << policy_text(pa) << "\n  [Accept]\n";
    a.send_medius(mid::GetPolicy, request::policy(key_a, true));
    const auto pp = a.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000);
    std::cout << "  privacy policy page (PolicyTitle2):\n    " << policy_text(pp) << "\n  [Accept]\n";
    a.send_medius(mid::GetAnnouncements, request::announcements(key_a));
    const auto an = a.wait_for_list(mid::GetAnnouncementsResponse, 0x408, 3000);
    for (const auto& f : an)
        if (get_i32(f.body, kStatusOffset) == 0)
            std::cout << "  announcement page " << get_i32(f.body, 0x1c) << ": " << get_str(f.body, 0x20, 1000) << "\n  [OK]\n";
    d.check(!an.empty(), "GetAnnouncements (75 -> 77) answered, EndOfList set");
    a.send_medius(mid::AccountRegistration, request::registration(key_a, host_name, "omega-pass-1"));
    const auto ra = a.wait_for(mid::AccountRegistrationResponse, 5000);
    d.check(ra && get_i32(ra->body, kStatusOffset) == 0, "ACNTLOGN create account '" + host_name + "' (9 -> 10) status 0");
    a.send_medius(mid::AccountRegistration, request::registration(key_a, host_name, "other"));
    const auto ra2 = a.wait_for(mid::AccountRegistrationResponse, 5000);
    d.check(ra2 && get_i32(ra2->body, kStatusOffset) == status::AccountAlreadyExists, "the same name again: status -999 (exists)");
    a.send_medius(mid::AccountLogin, request::login(key_a, host_name, "wrong"));
    const auto la0 = a.wait_for(mid::AccountLoginResponse, 5000);
    d.check(la0 && get_i32(la0->body, kStatusOffset) == status::InvalidPassword, "login with a wrong password: status -978");
    a.send_medius(mid::AccountLogin, request::login(key_a, host_name, "omega-pass-1"));
    const auto la = a.wait_for(mid::AccountLoginResponse, 5000);
    const auto id_a = la ? static_cast<std::uint32_t>(get_i32(la->body, 0x1c)) : 0u;
    d.check(la && get_i32(la->body, kStatusOffset) == 0, "login (7 -> 8) status 0, account id " + std::to_string(id_a));
    // 0044ce60's tail: GetAccountStats (49 -> 50) for the own record, 002cbd40 builds it, AccountUpdateStats uploads.
    a.send_medius(mid::GetAccountStats, request::get_account_stats(key_a, static_cast<std::int32_t>(id_a)));
    const auto ga = a.wait_for(mid::GetAccountStatsResponse, 3000);
    d.check(ga && get_i32(ga->body, kStatusOffset) == 0 && get_str(ga->body, 0x1c, 32) == host_name,
            "GetAccountStats (49 -> 50) status 0, name '" + (ga ? get_str(ga->body, 0x1c, 32) : std::string()) +
                "', no record yet");
    const auto rec_a = demo_record(2, 120, 49, 12, 1);
    a.send_medius(mid::AccountUpdateStats, request::account_update_stats(key_a, rec_a));
    const auto ca = a.wait_for(mid::AccountUpdateStatsResponse, 3000);
    d.check(ca && get_i32(ca->body, kStatusOffset) == 0,
            "AccountUpdateStats (17 -> 18) status 0: " + describe_stats(rec_a));
    a.send_medius(mid::CreateGame, request::create_game(key_a, "Gabe's game\t4\t0\t1\t0"));
    const auto cg = a.wait_for(mid::CreateGameResponse, 3000);
    const auto world = cg ? static_cast<std::uint32_t>(get_i32(cg->body, 0x1c)) : 0u;
    d.check(cg && get_i32(cg->body, kStatusOffset) == 0 && world != 0, "MSNSETUP CreateGame (253 -> 34) world " + std::to_string(world));
    a.send_ext(ext::HostEndpoint, ExtWriter().u32(world).u16(47525).bytes());

    std::cout << "== 3. Joiner: sign-up, login, game list, join (the host address hand-off), chat\n";
    OnlineClient b;
    if (!connect(b, "client B (joiner)")) return 1;
    std::string key_b;
    {
        b.send_medius(mid::SessionBegin, request::session_begin("sb"));
        const auto sbb = b.wait_for(mid::SessionBeginResponse, 3000);
        key_b = sbb ? get_str(sbb->body, kSessionKeyOffset, kSessionKeyLength) : "";
        b.send_medius(mid::AccountRegistration, request::registration(key_b, join_name, "omega-pass-2"));
        const auto rb = b.wait_for(mid::AccountRegistrationResponse, 5000);
        d.check(rb && get_i32(rb->body, kStatusOffset) == 0, "create account '" + join_name + "'");
    }
    std::int32_t st = -1;
    std::uint32_t id_b = 0;
    const bool signed_in = sign_in(b, join_name, "omega-pass-2", &key_b, &st, &id_b);
    d.check(signed_in && st == 0,
            "policy -> Accept -> announcements -> login status 0, account id " + std::to_string(id_b));
    b.send_medius(mid::AccountUpdateStats, request::account_update_stats(key_b, demo_record(1, 30, 9, 2, 3)));
    b.wait_for(mid::AccountUpdateStatsResponse, 3000);
    b.send_medius(mid::GetAccountStats, request::get_account_stats(key_b, static_cast<std::int32_t>(id_a)));
    const auto gb = b.wait_for(mid::GetAccountStatsResponse, 3000);
    d.check(gb && get_i32(gb->body, kStatusOffset) == 0 && gb->body[0x48] == kStatsBlobVersion &&
                gb->body[0x49] == 2,
            "JOINMIS rank column: the host's record via GetAccountStats, rank row " +
                std::to_string(gb ? gb->body[0x49] : 0));
    b.send_medius(mid::GameList, request::game_list(key_b));
    const auto rows = b.wait_for_list(mid::GameListResponse, 0x6c, 3000);
    bool seen = false;
    for (const auto& f : rows) {
        if (get_i32(f.body, kStatusOffset) != 0) continue;
        const auto fields = parse_game_name(get_str(f.body, 0x20, 64));
        std::cout << "  JOINMIS row: world " << get_i32(f.body, 0x1c) << " '" << (fields ? fields->name : "?") << "' "
                  << "status " << get_i32(f.body, 0x60) << ", " << get_i32(f.body, 0x68) << " player(s), host badge ["
                  << platform_badge(b.platform_of(id_a)) << "]\n";
        if (static_cast<std::uint32_t>(get_i32(f.body, 0x1c)) == world) seen = true;
    }
    d.check(seen, "GameList (41 -> 42) shows the host's world");
    b.send_medius(mid::JoinGame, request::join_game(key_b, world));
    const auto jg = b.wait_for(mid::JoinGameResponse, 3000);
    const ConnectInfo ci = jg ? read_connect_info(jg->body, 0x20) : ConnectInfo{};
    d.check(jg && get_i32(jg->body, kStatusOffset) == 0 && ci.port == 47525 && ci.world == world,
            "JoinGame (35 -> 36): host " + ci.ip + ":" + std::to_string(ci.port) + " world " + std::to_string(ci.world) +
                " -> 0x0042a960 (the game's net connect; the in-level net core takes over)");
    b.pump(200);
    a.pump(200);
    d.check(b.platform_of(id_a) == Platform::Pc && a.platform_of(id_b) == Platform::Pc,
            "ext Roster: both players carry the [" + std::string(platform_badge(Platform::Pc)) + "] badge");
    a.send_medius(mid::ChatMessage, request::chat(key_a, "ready when you are"));
    const auto chat = b.wait_for(mid::ChatFwdMessage, 3000);
    d.check(chat && get_str(chat->body, 0x40, 64) == "ready when you are",
            "chat (59 -> 60): " +
                badged_name(chat ? get_str(chat->body, 0x1c, 32) : "", b.platform_of(chat ? get_i32(chat->body, 0x18) : 0), true) +
                ": " + (chat ? get_str(chat->body, 0x40, 64) : ""));
    d.check(a.cheats_allowed() && b.cheats_allowed(), "allow_cheats reaches both port clients (each applies its own)");
    std::cout << "== 4. In the level: PlayerReport (1) from both, the host's WorldReport (0); the host leaves\n";
    b.send_medius(mid::PlayerReport,
                  request::player_report(key_b, static_cast<std::int32_t>(world), demo_record(1, 42, 15, 4, 3)));
    a.send_medius(mid::PlayerReport,
                  request::player_report(key_a, static_cast<std::int32_t>(world), demo_record(2, 150, 63, 15, 1)));
    WorldReportFields wr;
    wr.world = static_cast<std::int32_t>(world);
    wr.player_count = 2;
    wr.game_name = "Gabe's game\t4\t0\t1\t0";
    wr.world_status = kWorldClosed;
    a.send_medius(mid::WorldReport, request::world_report(key_a, wr));
    a.send_ext(ext::LeaveGame, {});
    a.pump(300);
    b.pump(300);
    a.send_medius(mid::GetAccountStats, request::get_account_stats(key_a, static_cast<std::int32_t>(id_b)));
    const auto gr = a.wait_for(mid::GetAccountStatsResponse, 3000);
    d.check(gr && get_i32(gr->body, kStatusOffset) == 0 && get_i32(gr->body, 0x48 + 0x10) == 42,
            "the joiner's in-game record is the server's: " +
                (gr ? describe_stats(std::span<const std::uint8_t>(gr->body).subspan(0x48, kStatsBlobSize)) : std::string()));
    std::cout << "  (the server log's 'result:' lines list each player's change in the finished game)\n";
    std::cout << "== 5. Contacts (the original's buddy flows, ONLINE.md §3.7); PORT-ONLY: recent players, chat filter\n";
    a.send_medius(mid::AddToBuddyListConfirmation, request::buddy_add(key_a, static_cast<std::int32_t>(id_b)));
    const auto ab = a.wait_for(mid::AddToBuddyListConfirmationResponse, 3000);
    d.check(ab && get_i32(ab->body, kStatusOffset) == 0, "AddToBuddyListConfirmation (258 -> 68): " + host_name + " invites " +
                                                             join_name + ", status 0");
    const auto fwd = b.wait_for(mid::AddToBuddyListFwdConfirmation, 3000);
    d.check(fwd && static_cast<std::uint32_t>(get_i32(fwd->body, 0x18)) == id_a && get_str(fwd->body, 0x1c, 32) == host_name,
            "AddToBuddyListFwdConfirmation (259) to the online invitee: from '" +
                (fwd ? get_str(fwd->body, 0x1c, 32) : std::string()) + "' (NETMESS: a type 1 message)");
    b.send_medius(mid::GetBuddyInvitations, request::buddy_invitations());
    const auto inv = b.wait_for_list(mid::GetBuddyInvitationsResponse, 0x44, 3000);
    bool listed = false;
    for (const auto& f : inv)
        if (get_i32(f.body, kStatusOffset) == 0 && get_str(f.body, 0x20, 32) == host_name) listed = true;
    d.check(!inv.empty() && !listed && get_i32(inv.back().body, kStatusOffset) == status::NoResult,
            "GetBuddyInvitations (261 -> 262): NoResult, the forwarded invitation is not listed twice");
    b.send_medius(mid::AddToBuddyListFwdConfirmationResponse, request::buddy_answer(key_b, static_cast<std::int32_t>(id_a), true));
    b.pump(200);
    const auto confirmation = a.wait_for(rt::SystemMessage, 3000);
    const auto system_message = confirmation ? decode_system_message(confirmation->body) : std::nullopt;
    const auto event = system_message ? sysmsg::parse(system_message->text) : sysmsg::Parsed{};
    d.check(event.code == sysmsg::BuddyConfirmation && event.fields == std::vector<std::string>{join_name, "ACCEPT"},
            "AddToBuddyListFwdConfirmationResponse (260, accept): the inviter told by RT system message");
    a.send_medius(mid::GetBuddyListExtraInfo, request::buddy_list());
    const auto bl = a.wait_for_list(mid::GetBuddyListExtraInfoResponse, 0xcc, 3000);
    std::string row;
    for (const auto& f : bl)
        if (get_i32(f.body, kStatusOffset) == 0 && get_str(f.body, 0x20, 32) == join_name)
            row = join_name + " state " + std::to_string(get_i32(f.body, 0x40)) + " (2 lobby, 3 in a game)";
    d.check(!row.empty(), "GetBuddyListExtraInfo (214 -> 215): " + (row.empty() ? std::string("no row") : row));
    a.send_ext(ext::RecentPlayers, {});
    a.pump(300);
    const auto recent = a.take_recent_players();
    bool met = false;
    if (recent)
        for (const auto& r : *recent)
            if (r.name == join_name) met = true;
    d.check(met, "ext RecentPlayers -> RecentPlayersList (PORT-ONLY): " + host_name + " played with " + join_name);
    a.send_ext(ext::ChatFilter, ExtWriter().u8(1).bytes());
    a.pump(100);
    b.send_medius(mid::ChatMessage, request::chat(key_b, "that was a shit landing"));
    std::string seen_text;  // the joiner's line (the host's own earlier chat may still be queued)
    for (int n = 0; n < 4 && seen_text.find("landing") == std::string::npos; ++n) {
        const auto f = a.wait_for(mid::ChatFwdMessage, 3000);
        if (!f) break;
        seen_text = get_str(f->body, 0x40, 64);
    }
    d.check(seen_text.find('*') != std::string::npos && seen_text.find("shit") == std::string::npos,
            "ext ChatFilter on (PORT-ONLY): " + host_name + " reads '" + seen_text + "'");
    std::cout << "== demo " << (d.failures ? "FAILED" : "passed") << " (" << d.failures << " failure(s))\n";
    return d.failures ? 1 : 0;
}

int run_login(int argc, char** argv) {
    if (argc < 5) return usage();
    const bool original = argc >= 6 && std::string(argv[5]) == "--original";
    OnlineClient c;
    std::string error;
    if (!c.connect(argv[2], &error)) {
        std::cerr << "omega_server login: " << error << "\n";
        return 1;
    }
    if (!original) c.hello(this_platform(), 1, cap::All);
    std::cout << "client kind: " << (original ? "original (no hello)" : "port (hello, caps " + std::to_string(cap::All) + ")")
              << "\n";
    c.send_medius(mid::SessionBegin, request::session_begin("sb"));
    const auto sb = c.wait_for(mid::SessionBeginResponse, 3000);
    if (!sb) {
        std::cerr << "omega_server login: no SessionBegin response\n";
        return 1;
    }
    const std::string key = get_str(sb->body, kSessionKeyOffset, kSessionKeyLength);
    c.send_medius(mid::GetPolicy, request::policy(key, false));
    std::cout << "usage policy page:\n  " << policy_text(c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000)) << "\n  [Accept]\n";
    c.send_medius(mid::GetPolicy, request::policy(key, true));
    std::cout << "privacy policy page:\n  " << policy_text(c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000))
              << "\n  [Accept]\n";
    c.send_medius(mid::GetAnnouncements, request::announcements(key));
    for (const auto& f : c.wait_for_list(mid::GetAnnouncementsResponse, 0x408, 3000))
        if (get_i32(f.body, kStatusOffset) == status::Success)
            std::cout << "announcement " << get_i32(f.body, 0x1c) << ": " << get_str(f.body, 0x20, 1000) << "\n";
    c.send_medius(mid::AccountLogin, request::login(key, argv[3], argv[4]));
    const auto lr = c.wait_for(mid::AccountLoginResponse, 3000);
    c.pump(200);
    const std::int32_t st = lr ? get_i32(lr->body, kStatusOffset) : -1;
    std::cout << "login (7 -> 8) '" << argv[3] << "': status " << st;
    if (st == status::Success) std::cout << ", account id " << get_i32(lr->body, 0x1c);
    std::cout << "\n";
    for (const auto& n : c.take_notices()) std::cout << "notice " << n.code << ": " << n.text << "\n";
    std::cout << "extension frames received: " << c.ext_frames_received() << "\n";
    return st == status::Success ? 0 : 1;
}

}  // namespace

int run_load(int argc, char** argv);  // omega_server_load.cpp

int main(int argc, char** argv) {
    if (argc >= 2 && std::string_view(argv[1]) == "sfco-prelogin")
        return run_sfco_prelogin(argc, argv);
    if (argc >= 2 && std::string_view(argv[1]) == "shared-transport-probe")
        return run_server(argc - 1, argv + 1, false, ServerMode::SharedProbe);
    if (argc >= 2 && std::string_view(argv[1]) == "uya-transport-probe")
        return run_server(argc - 1, argv + 1, false, ServerMode::UyaProbe);
    if (argc >= 2 && std::string_view(argv[1]) == "check")
        return run_server(argc - 1, argv + 1, false, ServerMode::Check);
    if (argc >= 2 && std::string_view(argv[1]) == "import-player-data")
        return run_server(argc - 1, argv + 1, false, ServerMode::Import);
    if (argc >= 2 && std::string_view(argv[1]) == "export-player-data")
        return run_server(argc - 1, argv + 1, false, ServerMode::Export);
    if (argc >= 2 && std::string_view(argv[1]) == "export-web") return export_web(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "load") return run_load(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "admin") return run_admin(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "demo") return run_demo(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "login") return run_login(argc, argv);
    if (argc >= 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) return usage();
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == "--service") {
#ifdef _WIN32
            return run_service(argc, argv);
#else
            std::cerr << "omega_server: --service is for Windows; use the systemd unit (tools/deploy/omega_server.service)\n";
            return 2;
#endif
        }
    return run_server(argc, argv, false);
}
