#include "online_web_players.hpp"

#include "game_modules_registry.hpp"
#include "online_hash.hpp"
#include "online_stats.hpp"
#include "online_web_players_page.hpp"
#include "online_web_uya.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <optional>
#include <set>
#include <stdexcept>

namespace omega::online {
namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}
bool digits(std::string_view s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}
std::optional<std::uint32_t> ipv4(std::string_view s) {
    std::uint32_t out = 0;
    for (int part = 0; part < 4; ++part) {
        const auto dot = s.find('.');
        const auto piece = s.substr(0, dot);
        if (!digits(piece) || piece.size() > 3) return std::nullopt;
        const auto n = std::strtoul(std::string(piece).c_str(), nullptr, 10);
        if (n > 255 || (part < 3 && dot == std::string_view::npos) ||
            (part == 3 && dot != std::string_view::npos)) return std::nullopt;
        out = (out << 8) | static_cast<std::uint32_t>(n);
        if (dot != std::string_view::npos) s.remove_prefix(dot + 1);
    }
    return out;
}
bool loopback(std::uint32_t ip) { return (ip >> 24) == 127; }
HttpResponse json(int status, std::string body) { HttpResponse r; r.status = status; r.body = std::move(body); return r; }
HttpResponse error(int status, std::string_view message) {
    JsonWriter w;
    return json(status, w.begin_object().key("ok").boolean(false).key("error").str(message).end_object().text());
}
std::string token() { return to_hex(random_bytes(32)); }
bool uya_credential(std::string_view text) {
    return !text.empty() && text.size() <= 31 && text.front() != ' ' && text.back() != ' ' &&
           std::all_of(text.begin(), text.end(), [](unsigned char c) { return c >= 0x20 && c <= 0x7e; });
}
std::string cookie_header(std::string_view value, bool clear = false) {
    return std::string(WebPlayers::kCookie) + "=" + std::string(value) +
           "; Path=/; HttpOnly; SameSite=Strict" + (clear ? "; Max-Age=0" : "");
}
bool number(std::string_view text, std::size_t max_len, std::size_t max_value, std::size_t& out) {
    if (!digits(text) || text.size() > max_len) return false;
    const auto value = std::strtoull(std::string(text).c_str(), nullptr, 10);
    if (value > max_value) return false;
    out = static_cast<std::size_t>(value);
    return true;
}
std::string_view status_of(const std::map<std::uint32_t, std::string_view>& presence, std::uint32_t id) {
    const auto it = presence.find(id);
    return it == presence.end() ? std::string_view("offline") : it->second;
}
std::map<std::uint32_t, std::string_view> presence_of(const OmegaServer& server) {
    std::map<std::uint32_t, std::string_view> out;
    for (const auto& p : server.players()) if (p.account_id) out[p.account_id] = p.world_id ? "in_game" : "online";
    return out;
}
}  // namespace

WebPlayers::WebPlayers(WebPlayersConfig cfg, SendFn send, CloseFn close, LogFn log, ClockFn clock)
    : cfg_(std::move(cfg)), send_(std::move(send)), close_(std::move(close)), log_(std::move(log)), clock_(std::move(clock)) {
    if (!is_loopback_bind(cfg_.bind)) throw std::invalid_argument("player portal bind must be loopback");
}

void WebPlayers::attach(OmegaServer* server) {
    if (server_ == server) return;
    server_ = server;
    ++attach_serial_;
    uya_requests_.clear();
    sessions_.clear();
    std::vector<std::pair<std::uint32_t, std::uint64_t>> pending;
    for (const auto& [id, c] : conns_) if (c.waiting) pending.emplace_back(id, c.serial);
    for (const auto& [id, serial] : pending) finish(id, serial, error(503, "server restarted; sign in again"));
}
void WebPlayers::on_connect(std::uint32_t conn, std::uint32_t peer_ip) {
    if (conns_.size() >= cfg_.max_connections) { if (close_) close_(conn); return; }
    Conn c;
    c.ip = peer_ip;
    c.opened = clock_ ? clock_() : 0;
    c.serial = next_serial_++;
    conns_.emplace(conn, std::move(c));
}
void WebPlayers::on_disconnect(std::uint32_t conn) { conns_.erase(conn); }
void WebPlayers::finish(std::uint32_t conn, std::uint64_t serial, const HttpResponse& response) {
    const auto it = conns_.find(conn);
    if (it == conns_.end() || it->second.serial != serial) return;
    const bool head = it->second.head;
    conns_.erase(it);
    if (send_) send_(conn, response.bytes(head));
    if (close_) close_(conn);
}
void WebPlayers::on_bytes(std::uint32_t conn, std::span<const std::uint8_t> bytes) {
    const auto it = conns_.find(conn);
    if (it == conns_.end() || it->second.waiting) return;
    Conn& c = it->second;
    const auto state = c.parser.feed(bytes);
    if (state == HttpParser::State::Incomplete) return;
    const auto serial = c.serial;
    if (state == HttpParser::State::Error) return finish(conn, serial, error(c.parser.error_status(), http_reason(c.parser.error_status())));
    c.waiting = true;
    c.head = c.parser.request().method == "HEAD";
    const HttpRequest req = c.parser.request();
    handle(req, c.ip, [this, conn, serial](HttpResponse r) { finish(conn, serial, r); });
}
void WebPlayers::tick() {
    const auto now = clock_ ? clock_() : 0;
    const auto elapsed = std::chrono::steady_clock::now();
    for (auto it = uya_requests_.begin(); it != uya_requests_.end();) {
        auto reply = it->socket.receive();
        if (!reply && elapsed < it->expires) { ++it; continue; }
        auto done = std::move(it->done);
        it = uya_requests_.erase(it);
        done(reply.value_or(std::string{}));
    }
    std::erase_if(uya_attempts_, [now](const auto& item) { return now / 3600 != item.second.hour; });
    std::erase_if(uya_name_attempts_, [now](const auto& item) { return now / 60 != item.second.minute; });
    std::vector<std::pair<std::uint32_t, std::uint64_t>> timed_out;
    for (const auto& [id, c] : conns_)
        if (now >= c.opened + (c.waiting ? 3 * cfg_.request_timeout : cfg_.request_timeout))
            timed_out.emplace_back(id, c.serial);
    for (const auto& [id, serial] : timed_out) finish(id, serial, error(408, "request timeout"));
    for (auto it = sessions_.begin(); it != sessions_.end();)
        if (now >= it->second.last + cfg_.session_idle || now >= it->second.created + cfg_.session_max)
            it = sessions_.erase(it);
        else ++it;
}
bool WebPlayers::host_allowed(const HttpRequest& req) const {
    const auto* host = req.header("host");
    if (!host) return false;
    const std::string h = lower(*host), suffix = ":" + std::to_string(cfg_.port);
    return h == "127.0.0.1" + suffix || h == "localhost" + suffix || h == lower(cfg_.bind) + suffix;
}
WebPlayers::Session* WebPlayers::session_of(const HttpRequest& req, std::uint32_t ip) {
    const auto* header = req.header("cookie");
    if (!header) return nullptr;
    const auto key = cookie_value(*header, kCookie);
    if (key.size() != 64) return nullptr;
    const auto it = sessions_.find(key);
    if (it == sessions_.end()) return nullptr;
    const auto now = clock_ ? clock_() : 0;
    Session& s = it->second;
    if (s.ip != ip || now >= s.last + cfg_.session_idle || now >= s.created + cfg_.session_max ||
        (s.account_id && (!server_ || !server_->accounts_view().find(s.account_id) ||
                          server_->accounts_view().find(s.account_id)->banned_at(now)))) {
        sessions_.erase(it);
        return nullptr;
    }
    s.last = now;
    return &s;
}

HttpResponse WebPlayers::signed_in(std::string_view old_key, Session auth) {
    sessions_.erase(std::string(old_key));
    auth.created = auth.last = clock_ ? clock_() : 0;
    auth.csrf = token();
    const auto key = token();
    sessions_.emplace(key, std::move(auth));
    auto response = json(200, "{\"ok\":true}");
    response.headers.emplace_back("Set-Cookie", cookie_header(key));
    return response;
}

void WebPlayers::uya_auth(const HttpRequest& req, std::uint32_t ip, bool registration, std::string_view name,
                         std::string_view password, bool accepted, std::string_view policy,
                         std::function<void(HttpResponse)> respond) {
    if (!uya_credential(name) || !uya_credential(password))
        return respond(error(400, "Use 1-31 printable ASCII characters without leading or trailing spaces."));
    const auto& config = server_->config();
    const auto dir = web_uya::directory();
    if (registration) {
        if (!config.player_registration_enabled) return respond(error(403, "registration is disabled"));
        const auto menu = web_uya::load_menu(dir);
        if (!menu) return respond(error(503, "UYA registration is unavailable; the EULA could not be loaded."));
        if (!accepted || policy != menu->eula_revision())
            return respond(error(400, "Review and accept the current UYA EULA before registering."));
    }
    const auto now = clock_ ? clock_() : 0;
    const auto limited = [&] {
        if (log_) log_("UYA player web authentication attempt limited");
        respond(error(429, "Too many attempts. Try again later."));
    };
    if (uya_attempts_.size() >= 4096 && !uya_attempts_.contains(ip)) return limited();
    auto& attempts = uya_attempts_[ip];
    if (attempts.minute != now / 60) { attempts.minute = now / 60; attempts.attempts = 0; }
    if (attempts.hour != now / 3600) { attempts.hour = now / 3600; attempts.registrations = 0; }
    if (config.login_attempts_per_ip > 0 && attempts.attempts >= config.login_attempts_per_ip) return limited();
    ++attempts.attempts;
    if (registration) {
        if (config.registrations_per_hour > 0 && attempts.registrations >= config.registrations_per_hour) return limited();
        ++attempts.registrations;
    } else {
        const auto account = lower(name);
        if (uya_name_attempts_.size() >= 4096 && !uya_name_attempts_.contains(account)) return limited();
        auto& by_name = uya_name_attempts_[account];
        if (by_name.minute != now / 60) { by_name.minute = now / 60; by_name.attempts = 0; }
        if (config.login_attempts_per_account > 0 && by_name.attempts >= config.login_attempts_per_account) return limited();
        ++by_name.attempts;
    }
    UyaRequest pending;
    std::string request = registration ? "R\n" : "L\n";
    request.append(name).append("\n").append(password);
    if (!web_uya::local_directory(dir) || uya_requests_.size() >= 8 ||
        !pending.socket.submit((dir / web_uya::auth_socket_path).string(), request))
        return respond(error(503, "UYA account service is temporarily unavailable."));
    pending.expires = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    const auto old_key = cookie_value(*req.header("cookie"), kCookie);
    pending.done = [this, old_key, ip, registration, respond = std::move(respond)](std::string reply) {
        if (!sessions_.contains(old_key)) return respond(error(401, "session expired; try again"));
        if (registration && reply == "created") return respond(json(200, "{\"ok\":true}"));
        if (registration && reply == "taken") return respond(error(409, "UYA account name is taken."));
        if (registration && reply == "disabled") return respond(error(403, "UYA account registration is disabled."));
        if (registration && reply == "invalid") return respond(error(400, "That name cannot be used for a UYA account."));
        if (!registration && reply == "denied") return respond(error(403, "Incorrect UYA credentials or account unavailable."));
        if (!registration && reply.starts_with("ok\n")) {
            std::string_view result(reply);
            result.remove_prefix(3);
            const auto split = result.find('\n');
            std::size_t id = 0;
            if (split != std::string_view::npos && number(result.substr(0, split), 10, 2147483647, id) &&
                id && uya_credential(result.substr(split + 1))) {
                Session auth;
                auth.uya_id = static_cast<std::uint32_t>(id);
                auth.uya_name = result.substr(split + 1);
                auth.ip = ip;
                return respond(signed_in(old_key, std::move(auth)));
            }
        }
        if (log_) log_("UYA player web authentication backend returned an unavailable or invalid reply");
        respond(error(503, "UYA account service is temporarily unavailable."));
    };
    uya_requests_.push_back(std::move(pending));
}

void WebPlayers::handle(const HttpRequest& req, std::uint32_t peer_ip, std::function<void(HttpResponse)> respond) {
    if (!loopback(peer_ip)) return respond(error(403, "player portal accepts loopback connections only"));
    if (!host_allowed(req)) return respond(error(403, "bad Host header"));
    const bool get = req.method == "GET" || req.method == "HEAD", post = req.method == "POST";
    if (!get && !post) return respond(error(405, "method not allowed"));
    if (cfg_.api_only && !req.path.starts_with("/api/")) return respond(error(404, "not found"));
    if (req.path == "/" || req.path == "/index.html") {
        if (!get) return respond(error(405, "GET expected"));
        const std::string nonce = to_hex(random_bytes(16));
        HttpResponse r;
        r.content_type = "text/html; charset=utf-8";
        r.body = player_portal_page(nonce);
        r.headers.emplace_back("Content-Security-Policy", "default-src 'none'; script-src 'nonce-" + nonce +
            "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        return respond(r);
    }
    if (!server_) return respond(error(503, "server unavailable"));
    std::uint32_t ip = peer_ip;
    if (const auto* real = req.header("x-real-ip")) {
        if (!loopback(peer_ip)) return respond(error(403, "untrusted forwarded address"));
        const auto parsed = ipv4(*real);
        if (!parsed) return respond(error(400, "bad forwarded address"));
        ip = *parsed;
    }
    if (post) {
        const auto* origin = req.header("origin");
        const auto* marker = req.header("x-omega-player");
        const auto* type = req.header("content-type");
        if (!origin || lower(*origin) != "http://" + lower(*req.header("host")))
            return respond(error(403, "cross-origin request refused"));
        if (!marker || *marker != "1") return respond(error(403, "missing player request marker"));
        if (!type || lower(*type).rfind("application/x-www-form-urlencoded", 0) != 0)
            return respond(error(400, "form body expected"));
    }
    if (req.path == "/api/uya/menu") {
        if (!get) return respond(error(405, "GET expected"));
        return respond(uya_public_menu(server_));
    }
    Session* s = session_of(req, ip);
    const auto now = clock_ ? clock_() : 0;
    if (req.path == "/api/session") {
        if (!get) return respond(error(405, "GET expected"));
        std::string key;
        if (!s) {
            while (sessions_.size() >= cfg_.max_sessions) {
                const auto oldest = std::min_element(sessions_.begin(), sessions_.end(),
                    [](const auto& a, const auto& b) { return a.second.last < b.second.last; });
                sessions_.erase(oldest);
            }
            Session fresh;
            fresh.ip = ip;
            fresh.created = fresh.last = now;
            fresh.csrf = token();
            key = token();
            s = &sessions_.emplace(key, std::move(fresh)).first->second;
        }
        JsonWriter w;
        w.begin_object().key("authenticated").boolean(s->authenticated()).key("csrf").str(s->csrf).key("account");
        if (s->account_id) {
            const auto* a = server_->accounts_view().find(s->account_id);
            const std::string gid = a->game_id.empty() ? "sfos" : a->game_id;
            w.begin_object().key("id").num(a->id).key("name").str(a->name)
                .key("game_id").str(gid)
                .key("mfa_enabled").boolean(!a->totp_secret.empty());
            if (gid == "rcuya") {
                std::string uya_status = "offline", uya_where, uya_plat = "PS2 / PCSX2 / PS3", uya_reg = "NTSC-U/C", uya_game;
                for (const auto& vs : server_->admin_sessions()) {
                    if (vs.account_id == a->id) {
                        uya_status = vs.world_id ? "in_game" : "online";
                        uya_plat = vs.platform_label;
                        uya_reg = vs.region.empty() ? "NTSC-U/C" : vs.region;
                        if (vs.world_id) {
                            if (const auto git = server_->games().find(vs.world_id); git != server_->games().end()) {
                                uya_game = server_->uya_match_from_game(git->second).name;
                                uya_where = "In match: " + uya_game;
                            } else {
                                uya_where = "In match #" + std::to_string(vs.world_id);
                            }
                        } else {
                            uya_where = "Online Lobby";
                        }
                        break;
                    }
                }
                w.key("status").str(uya_status).key("where").str(uya_where)
                    .key("platform").str(uya_plat).key("region").str(uya_reg)
                    .key("game").str(uya_game);
            }
            w.end_object();
        } else if (s->uya_id) {
            std::string uya_status = "offline", uya_where, uya_plat = "PS2", uya_reg = "NTSC-U/C", uya_game;
            if (const auto uya_snap = web_uya::load_snapshot(web_uya::directory())) {
                for (const auto& up : uya_snap->players) {
                    if (up.id == s->uya_id || lower(up.name) == lower(s->uya_name)) {
                        uya_status = up.stale ? "offline" : (up.world_id ? "in_game" : "online");
                        uya_where = up.where;
                        uya_plat = up.platform;
                        uya_reg = up.region;
                        uya_game = up.game;
                        break;
                    }
                }
            }
            w.begin_object().key("id").num(s->uya_id).key("name").str(s->uya_name)
                .key("game_id").str("rcuya").key("mfa_enabled").boolean(false)
                .key("status").str(uya_status).key("where").str(uya_where)
                .key("platform").str(uya_plat).key("region").str(uya_reg)
                .key("game").str(uya_game).end_object();
        } else w.null();
        std::size_t online_count = 0, in_game_count = 0, active_matches = 0;
        std::map<std::string, std::size_t> game_players, game_matches;
        for (const auto& p : server_->players()) {
            if (!p.account_id) continue;
            ++online_count;
            if (p.world_id) ++in_game_count;
            game_players[p.game_id.empty() ? "sfos" : p.game_id]++;
        }
        for (const auto& [wid, g] : server_->games()) {
            (void)wid;
            ++active_matches;
            game_matches[server_->game_id_for_app(g.app_id)]++;
        }
        const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
        if (env_dir && *env_dir) {
            if (const auto uya_snap = web_uya::load_snapshot(web_uya::directory())) {
                std::size_t uya_online = 0, uya_in_game = 0;
                for (const auto& p : uya_snap->players) {
                    if (p.stale) continue;
                    ++uya_online;
                    if (p.world_id) ++uya_in_game;
                }
                game_players["rcuya"] = uya_online;
                game_matches["rcuya"] = static_cast<std::size_t>(uya_snap->matches);
                online_count += uya_online;
                in_game_count += uya_in_game;
                active_matches += static_cast<std::size_t>(uya_snap->matches);
            }
        }
        const auto& ob_snap = server_->outbreak_snapshot();
        if (ob_snap.running) {
            auto add_ob = [&](const OmegaServer::OutbreakModuleView& ov) {
                game_players[ov.module_id] += ov.online_players;
                const std::size_t rooms = ov.open_rooms + ov.active_matches;
                game_matches[ov.module_id] += rooms;
                online_count += ov.online_players;
                for (const auto& p : ov.players)
                    if (p.in_game) ++in_game_count;
                active_matches += rooms;
            };
            add_ob(ob_snap.reobf1);
            add_ob(ob_snap.reobf2);
        }
        w.key("server").begin_object()
            .key("name").str(server_->config().server_name)
            .key("online_players").num(online_count)
            .key("in_game_players").num(in_game_count)
            .key("active_matches").num(active_matches)
            .key("completed_matches").num(server_->stats_view().results().size())
            .end_object();
        w.key("modules").begin_array();
        for (const auto& m : server_->config().game_modules) {
            w.begin_object()
                .key("id").str(m.id)
                .key("name").str(m.name)
                .key("platform_family").str(m.platform_family)
                .key("status").str(m.status)
                .key("pool_mode").str(m.pool_mode)
                .key("pool_endpoint").str(m.pool_endpoint)
                .key("separate_users").boolean(m.separate_users)
                .key("regions_label").str(m.regions_label)
                .key("cover_url").str(m.cover_url)
                .key("online_players").num(game_players[m.id])
                .key("active_matches").num(game_matches[m.id])
                .key("app_ids").begin_array();
            for (std::int32_t aid : m.app_ids) w.num(static_cast<std::uint64_t>(aid));
            w.end_array().end_object();
        }
        w.end_array();
        w.end_object();
        HttpResponse r = json(200, w.text());
        if (!key.empty()) r.headers.emplace_back("Set-Cookie", cookie_header(key));
        return respond(r);
    }
    if (req.path == "/api/policy") {
        if (!get) return respond(error(405, "GET expected"));
        const auto& c = server_->config();
        JsonWriter w;
        w.begin_object().key("version").num(c.policy_version).key("usage").str(c.usage_policy)
            .key("privacy").str(c.privacy_policy).key("announcement")
            .str(c.announcements.empty() ? std::string_view{} : std::string_view(c.announcements.front())).end_object();
        return respond(json(200, w.text()));
    }
    if (post) {
        if (!s) return respond(error(401, "open a session first"));
        const auto* csrf = req.header("x-csrf-token");
        if (!csrf || *csrf != s->csrf) return respond(error(403, "bad CSRF token"));
    }
    if (req.path == "/api/login" || req.path == "/api/register") {
        if (!post) return respond(error(405, "POST expected"));
        bool valid = true;
        const auto f = parse_form(req.body, &valid);
        if (!valid) return respond(error(400, "bad form"));
        const auto field = [&](const char* k) { const auto it = f.find(k); return it == f.end() ? std::string() : it->second; };
        const auto name = field("name"), password = field("password"), totp = field("totp"), game_id = field("game_id");
        const bool registration = req.path == "/api/register";
        const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
        const bool legacy_uya = (env_dir && *env_dir);
        if (lower(game_id) == "rcuya" && legacy_uya)
            return uya_auth(req, ip, registration, name, password, field("accept") == "yes", field("uya_policy"), std::move(respond));
        if (!AccountStore::valid_name(name) || !AccountStore::valid_password(password) || totp.size() > 16)
            return respond(error(400, "invalid name or password"));
        std::uint32_t policy_version = 0;
        if (registration) {
            if (lower(game_id) == "rcuya") {
                if (field("accept") != "yes")
                    return respond(error(400, "Review and accept the current UYA EULA before registering."));
                policy_version = server_->config().policy_version;
            } else {
                std::size_t version = 0;
                const auto text = field("policy_version");
                if (field("accept") != "yes" || !number(text, 10, std::numeric_limits<std::uint32_t>::max(), version) ||
                    version != server_->config().policy_version)
                    return respond(error(400, "accept the current policy first"));
                policy_version = static_cast<std::uint32_t>(version);
            }
        }
        const auto serial = attach_serial_;
        const auto old_key = cookie_value(*req.header("cookie"), kCookie);
        auto done = [this, serial, old_key, ip, registration, respond](OmegaServer::PlayerSignIn result) {
            if (serial != attach_serial_) return;
            if (!sessions_.contains(old_key)) return respond(error(401, "session expired; try again"));
            if (!result.ok) {
                JsonWriter w;
                w.begin_object().key("ok").boolean(false).key("mfa_required").boolean(result.mfa_required)
                    .key("error").str(result.error.empty() ? "denied" : result.error).end_object();
                return respond(json(result.throttled ? 429 : 403, w.text()));
            }
            if (registration) return respond(json(200, "{\"ok\":true}"));
            Session auth;
            auth.account_id = result.account_id;
            auth.ip = ip;
            respond(signed_in(old_key, std::move(auth)));
        };
        if (registration) server_->player_register(ip, name, password, policy_version, std::move(done), game_id);
        else server_->player_sign_in(ip, name, password, std::move(done), totp, game_id);
        return;
    }
    if (req.path == "/api/reset-password-mfa") {
        if (!post) return respond(error(405, "POST expected"));
        bool valid = true;
        const auto f = parse_form(req.body, &valid);
        if (!valid) return respond(error(400, "bad form"));
        const auto field = [&](const char* k) { const auto it = f.find(k); return it == f.end() ? std::string() : it->second; };
        const auto name = field("name"), password = field("password"), totp = field("totp"), game_id = field("game_id");
        if (!AccountStore::valid_name(name) || !AccountStore::valid_password(password) || totp.empty() || totp.size() > 16)
            return respond(error(400, "valid agent name, new password (1-31 chars), and 6-digit MFA code required"));
        const auto serial = attach_serial_;
        const auto old_key = cookie_value(*req.header("cookie"), kCookie);
        server_->player_reset_password_mfa(ip, name, totp, password,
            [this, serial, old_key, respond](OmegaServer::PlayerSignIn result) {
                if (serial != attach_serial_) return;
                if (!sessions_.contains(old_key)) return respond(error(401, "session expired; try again"));
                if (!result.ok) return respond(error(result.throttled ? 429 : 403, result.error.empty() ? "denied" : result.error));
                JsonWriter w;
                w.begin_object().key("ok").boolean(true).end_object();
                respond(json(200, w.text()));
            }, game_id);
        return;
    }
    if (req.path == "/api/mfa") {
        if (!post) return respond(error(405, "POST expected"));
        if (!s || !s->account_id) return respond(error(401, "sign in first"));
        const Account* acct = server_->accounts_view().find(s->account_id);
        if (!acct) return respond(error(401, "account not found"));
        bool valid = true;
        const auto f = parse_form(req.body, &valid);
        if (!valid) return respond(error(400, "bad form"));
        const auto field = [&](const char* k) { const auto it = f.find(k); return it == f.end() ? std::string() : it->second; };
        const auto op = field("operation");
        if (op == "setup") {
            const std::string secret = to_base32(random_bytes(20));
            const std::string uri = "otpauth://totp/OmegaStrain:" + acct->name + "?secret=" + secret + "&issuer=OmegaStrain";
            JsonWriter w;
            w.begin_object().key("ok").boolean(true).key("secret").str(secret).key("uri").str(uri)
                .key("qr_path").str(totp_qr_path(uri)).end_object();
            return respond(json(200, w.text()));
        } else if (op == "enable") {
            std::string err;
            if (!server_->account_enable_mfa(s->account_id, field("secret"), field("code"), &err))
                return respond(error(400, err));
            return respond(json(200, "{\"ok\":true}"));
        } else if (op == "disable") {
            std::string err;
            if (!server_->account_disable_mfa(s->account_id, field("code"), &err))
                return respond(error(400, err));
            return respond(json(200, "{\"ok\":true}"));
        }
        return respond(error(400, "unknown mfa operation"));
    }
    if (req.path == "/api/match-chat") {
        if (!post) return respond(error(405, "POST expected"));
        if (!s || !s->account_id) return respond(error(401, "sign in first"));
        const Account* acct = server_->accounts_view().find(s->account_id);
        if (!acct) return respond(error(401, "account not found"));
        bool valid = true;
        const auto f = parse_form(req.body, &valid);
        if (!valid) return respond(error(400, "bad form"));
        const auto field = [&](const char* k) { const auto it = f.find(k); return it == f.end() ? std::string() : it->second; };
        std::size_t wid = 0;
        if (!number(field("world_id"), 10, std::numeric_limits<std::uint32_t>::max(), wid) || wid == 0)
            return respond(error(400, "valid world_id expected"));
        const auto git = server_->games().find(static_cast<std::uint32_t>(wid));
        if (git == server_->games().end() ||
            std::find(git->second.players.begin(), git->second.players.end(), s->account_id) == git->second.players.end()) {
            return respond(error(403, "you must be connected to this match lobby to send chat messages"));
        }
        std::string err;
        if (!server_->send_match_chat(static_cast<std::uint32_t>(wid), acct->name, field("text"), &err))
            return respond(error(400, err));
        return respond(json(200, "{\"ok\":true}"));
    }
    if (req.path == "/api/logout") {
        if (!post) return respond(error(405, "POST expected"));
        if (const auto* c = req.header("cookie")) sessions_.erase(cookie_value(*c, kCookie));
        HttpResponse r = json(200, "{\"ok\":true}");
        r.headers.emplace_back("Set-Cookie", cookie_header({}, true));
        return respond(r);
    }
    if (!get) return respond(error(405, "GET expected"));
    if (req.path != "/api/me" && req.path != "/api/activity" && req.path != "/api/leaderboard" &&
        req.path != "/api/player" && req.path != "/api/players" && req.path != "/api/cells")
        return respond(error(404, "not found"));
    if (req.path == "/api/activity") return respond(json(200, activity_json()));
    if (req.path == "/api/leaderboard") {
        bool valid = true;
        const auto q = parse_form(req.query, &valid);
        if (!valid) return respond(error(400, "bad query"));
        const std::string g = q.contains("game") ? lower(q.at("game")) : "sfco";
        if (g != "sfco" && g != "sfls" && g != "sfdm") return respond(error(400, "unsupported leaderboard game"));
        return respond(json(200, leaderboard_json(g)));
    }
    if (!s || !s->authenticated()) return respond(error(401, "sign in first"));
    if (!s->account_id) return respond(error(401, "sign in first"));
    if (req.path == "/api/me") return respond(json(200, player_json(s->account_id)));
    bool valid = true;
    const auto q = parse_form(req.query, &valid);
    if (!valid) return respond(error(400, "bad query"));
    if (req.path == "/api/player") {
        const auto it = q.find("id");
        std::size_t id = 0;
        if (it == q.end() || !number(it->second, 10, std::numeric_limits<std::uint32_t>::max(), id))
            return respond(error(400, "bad player id"));
        if (!server_->accounts_view().find(static_cast<std::uint32_t>(id))) return respond(error(404, "player not found"));
        return respond(json(200, player_json(static_cast<std::uint32_t>(id))));
    }
    const auto field = [&](const char* k) { const auto it = q.find(k); return it == q.end() ? std::string() : it->second; };
    const auto search = field("q"), offset_text = field("offset"), limit_text = field("limit"), game = lower(field("game"));
    std::size_t offset = 0, limit = 25;
    if (search.size() > 64 || game.size() > 24 || (!offset_text.empty() && !number(offset_text, 8, 10000000, offset)) ||
        (!limit_text.empty() && !number(limit_text, 2, 50, limit)) || limit == 0)
        return respond(error(400, "bad page query"));
    return respond(json(200, req.path == "/api/players" ? players_json(search, offset, limit, game)
                                                        : cells_json(search, offset, limit, game)));
}

std::string WebPlayers::activity_json() const {
    const std::uint64_t now = clock_ ? clock_() : 0;
    auto account_name = [&](std::uint32_t id) -> std::string {
        if (const Account* a = server_->accounts_view().find(id)) return a->name;
        return id ? ("#" + std::to_string(id)) : "Unknown";
    };
    JsonWriter w;
    w.begin_object();
    std::size_t online_players = 0;
    std::size_t in_game_players = 0;
    for (const auto& s : server_->admin_sessions()) {
        if (s.account_id) {
            ++online_players;
            if (s.world_id != 0) ++in_game_players;
        }
    }
    const auto& ob_snap = server_->outbreak_snapshot();
    if (ob_snap.running) {
        auto count_ob = [&](const OmegaServer::OutbreakModuleView& ov) {
            online_players += ov.online_players;
            for (const auto& p : ov.players)
                if (p.in_game) ++in_game_players;
        };
        count_ob(ob_snap.reobf1);
        count_ob(ob_snap.reobf2);
    }
    const std::size_t active_matches = server_->games().size() +
        (ob_snap.running ? (ob_snap.reobf1.open_rooms + ob_snap.reobf1.active_matches +
                            ob_snap.reobf2.open_rooms + ob_snap.reobf2.active_matches)
                         : 0);
    w.key("server").begin_object()
        .key("name").str(server_->config().server_name)
        .key("online_players").num(online_players)
        .key("in_game_players").num(in_game_players)
        .key("active_matches").num(active_matches)
        .key("completed_matches").num(server_->stats_view().results().size())
        .end_object();
    w.key("games").begin_array();
    for (const auto& [wid, g] : server_->games()) {
        const std::string gid = server_->game_id_for_app(g.app_id);
        if (gid == "rcuya") {
            const UyaMatchState ug = server_->uya_match_from_game(g);
            const bool in_prog = ug.status == "in_progress" || ug.status == "progress";
            const bool is_full = !in_prog && (ug.status == "full" || (ug.max_players > 0 && ug.player_count >= ug.max_players));
            const bool is_open = !in_prog && !is_full;
            const std::string title = ug.map.empty() ? ug.name : (ug.map + (ug.mode.empty() ? "" : (" · " + ug.mode)));
            w.begin_object()
                .key("world_id").num(ug.world_id)
                .key("game_id").str("rcuya")
                .key("app_id").num(g.app_id == 10683 ? 10683u : 10684u)
                .key("name").str(ug.name)
                .key("status").str(is_open ? "open" : (is_full ? "full" : "in_progress"))
                .key("status_label").str(is_open ? "Open to join" : (is_full ? "Full (In Staging)" : "Playing"))
                .key("mission").str(title)
                .key("map").str(ug.map)
                .key("mode").str(ug.mode)
                .key("filter").str(ug.rules.empty() ? "Standard Rules" : ug.rules)
                .key("region").str(ug.region + (ug.city.empty() ? "" : (" · " + ug.city)))
                .key("weapons").str(ug.weapons)
                .key("host").str(ug.host)
                .key("player_count").num(ug.player_count)
                .key("max_players").num(ug.max_players ? ug.max_players : 8)
                .key("password").boolean(ug.password)
                .key("age_s").num(ug.age_s)
                .key("players").begin_array();
            for (const auto& sp : ug.players) {
                w.begin_object().key("id").num(0).key("name").str(sp.name)
                    .key("platform").str(sp.platform)
                    .key("codename").null().key("cell").null()
                    .key("rank").null().key("kills").null().key("deaths").null().end_object();
            }
            w.end_array().key("chat").begin_array().end_array().end_object();
            continue;
        }
        const auto parsed = parse_game_name(g.game_name);
        int mission_idx = parsed ? parsed->b : -1;
        int filter_idx = parsed ? parsed->c : -1;
        if (const auto hr = g.results.find(g.host_account); hr != g.results.end() && valid_stats(hr->second.entry)) {
            const StatsFields hf = decode_stats(hr->second.entry);
            if (hf.filter != kStatsFilterNone || mission_idx < 0) mission_idx = static_cast<int>(hf.mission);
            if (hf.filter != kStatsFilterNone || filter_idx < 0) filter_idx = static_cast<int>(hf.filter);
        }
        const std::size_t max_p = g.max_players > 0 ? static_cast<std::size_t>(g.max_players) : 4u;
        const bool in_prog = g.in_progress || (g.mgcl_conn == 0 && g.world_status == kWorldClosed);
        const bool is_full = !in_prog && g.players.size() >= max_p;
        const bool is_open = !in_prog && !is_full;
        w.begin_object()
            .key("world_id").num(wid)
            .key("game_id").str(server_->game_id_for_app(g.app_id))
            .key("app_id").num(static_cast<std::uint64_t>(g.app_id > 0 ? g.app_id : 10411))
            .key("status").str(is_open ? "open" : (is_full ? "full" : "in_progress"))
            .key("status_label").str(is_open ? "Open to join" : (is_full ? "Full (In Loadout)" : "Playing"))
            .key("mission").str(online_mission_name(mission_idx))
            .key("filter").str(online_filter_name(filter_idx))
            .key("region").str(OmegaServer::location_name(g.location_id))
            .key("host").str(account_name(g.host_account))
            .key("player_count").num(g.players.size())
            .key("max_players").num(max_p)
            .key("password").boolean(!g.password.empty())
            .key("age_s").num(now > g.created ? now - g.created : 0)
            .key("players").begin_array();
        std::size_t p_idx = 0;
        for (const std::uint32_t pid : g.players) {
            int slot = static_cast<int>(p_idx < 4 ? p_idx : 3);
            for (int s = 0; s < 4; ++s) {
                if (g.player_slots[static_cast<std::size_t>(s)] == pid) { slot = s; break; }
            }
            ++p_idx;
            w.begin_object().key("id").num(pid).key("name").str(account_name(pid))
                .key("codename").str(online_slot_codename(slot));
            if (const auto* cell = server_->social_view().clan_for(pid)) w.key("cell").str(cell->name.substr(0, 64));
            else w.key("cell").null();
            if (const auto* rec = server_->stats_view().find(pid); rec && valid_stats(rec->blob)) {
                const StatsFields sf = decode_stats(rec->blob);
                const std::string rlabel = std::string(online_rank_name(sf.rank)) + " - " + std::string(online_rank_title(sf.rank));
                w.key("rank").num(sf.rank).key("rank_label").str(rlabel).key("kills").num(sf.kills).key("deaths").num(sf.deaths);
            } else {
                w.key("rank").null().key("rank_label").null().key("kills").null().key("deaths").null();
            }
            w.end_object();
        }
        w.end_array().key("chat").begin_array();
        for (const auto& ch : g.chat_log) {
            w.begin_object().key("when").num(ch.when).key("sender").str(ch.sender).key("text").str(ch.text)
                .key("name_color").str(ch.name_color).key("text_color").str(ch.text_color).end_object();
        }
        w.end_array().end_object();
    }
    const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
    const bool legacy_uya = (env_dir && *env_dir);
    const auto uya_snap = legacy_uya ? web_uya::load_snapshot(web_uya::directory()) : std::nullopt;
    if (uya_snap) {
        for (const auto& ug : uya_snap->games) {
            const bool in_prog = ug.status == "in_progress" || ug.status == "progress";
            const bool is_full = !in_prog && (ug.status == "full" || (ug.max_players > 0 && ug.player_count >= ug.max_players));
            const bool is_open = !in_prog && !is_full;
            const std::string title = ug.map.empty() ? ug.name : (ug.map + (ug.mode.empty() ? "" : (" · " + ug.mode)));
            w.begin_object()
                .key("world_id").num(ug.world_id)
                .key("game_id").str("rcuya")
                .key("app_id").num(ug.region.find("PAL") != std::string::npos ? 10683u : 10684u)
                .key("name").str(ug.name)
                .key("status").str(is_open ? "open" : (is_full ? "full" : "in_progress"))
                .key("status_label").str(is_open ? "Open to join" : (is_full ? "Full (In Staging)" : "Playing"))
                .key("mission").str(title)
                .key("map").str(ug.map)
                .key("mode").str(ug.mode)
                .key("filter").str(ug.rules.empty() ? "Standard Rules" : ug.rules)
                .key("region").str(ug.region + (ug.city.empty() ? "" : (" · " + ug.city)))
                .key("weapons").str(ug.weapons)
                .key("host").str(ug.host)
                .key("player_count").num(ug.player_count)
                .key("max_players").num(ug.max_players ? ug.max_players : 8)
                .key("password").boolean(ug.password)
                .key("age_s").num(ug.age_s)
                .key("players").begin_array();
            for (const auto& sp : ug.players) {
                w.begin_object().key("id").num(0).key("name").str(sp.name)
                    .key("platform").str(sp.platform)
                    .key("codename").null().key("cell").null()
                    .key("rank").null().key("kills").null().key("deaths").null().end_object();
            }
            w.end_array().key("chat").begin_array().end_array().end_object();
        }
    }
    auto write_ob_slots = [&](const std::vector<OmegaServer::OutbreakInventorySlotView>& items) {
        w.begin_array();
        for (const auto& it : items) {
            w.begin_object()
                .key("slot_index").num(it.slot_index)
                .key("item_id").num(it.item_id)
                .key("item_name").str(it.item_name)
                .key("item_category").str(it.item_category)
                .key("count").num(it.count)
                .key("uses_observed").num(it.uses_observed)
                .key("equipped").boolean(it.equipped)
                .key("is_pack_slot").boolean(it.is_pack_slot)
                .end_object();
        }
        w.end_array();
    };
    auto write_ob_telemetry = [&](const OmegaServer::OutbreakTelemetryView& t) {
        w.begin_object()
            .key("active").boolean(t.active)
            .key("slot_index").num(t.slot_index)
            .key("character_id").num(t.character_id)
            .key("costume").num(t.costume)
            .key("npc_model").num(t.npc_model)
            .key("character_name").str(t.character_name)
            .key("room_id").num(t.room_id)
            .key("room_name").str(t.room_name)
            .key("pos_x").real(t.pos_x)
            .key("pos_y").real(t.pos_y)
            .key("pos_z").real(t.pos_z)
            .key("hp").num(t.hp)
            .key("max_hp").num(t.max_hp)
            .key("status_flags").num(t.status_flags)
            .key("condition").str(t.condition)
            .key("bleeding").boolean(t.bleeding)
            .key("poisoned").boolean(t.poisoned)
            .key("dying").boolean(t.dying)
            .key("down").boolean(t.down)
            .key("dead").boolean(t.dead)
            .key("zombified").boolean(t.zombified)
            .key("virus_stage").num(t.virus_stage)
            .key("virus_min_pct").num(t.virus_min_pct)
            .key("virus_max_pct").num(t.virus_max_pct)
            .key("action").num(t.action)
            .key("hand_slot").num(t.hand_slot)
            .key("equipped_item_id").num(t.equipped_item_id)
            .key("equipped_weapon").str(t.equipped_weapon)
            .key("equipped_category").str(t.equipped_category)
            .key("equipped_ammo").num(t.equipped_ammo)
            .key("personal_item_id").num(t.personal_item_id)
            .key("personal_item_name").str(t.personal_item_name)
            .key("personal_item_icon").str(t.personal_item_icon)
            .key("personal_item_note").str(t.personal_item_note)
            .key("has_backpack").boolean(t.has_backpack)
            .key("items");
        write_ob_slots(t.items);
        w.key("pack_items");
        write_ob_slots(t.pack_items);
        w.end_object();
    };
    auto write_ob_member = [&](const OmegaServer::OutbreakRoomMemberView& m) {
        w.begin_object()
            .key("user_id").num(m.user_id)
            .key("slot_index").num(m.slot_index)
            .key("username").str(m.username)
            .key("nickname").str(m.nickname)
            .key("region").str(m.region)
            .key("transport").str(m.transport)
            .key("character_id").num(m.character_id)
            .key("character_kind").num(m.character_kind)
            .key("is_host").boolean(m.is_host)
            .key("in_game_connected").boolean(m.in_game_connected)
            .key("disconnected").boolean(m.disconnected)
            .key("depart_reason").str(m.depart_reason)
            .key("departed_elapsed_s").num(m.departed_elapsed_s)
            .key("died_elapsed_s").num(m.died_elapsed_s)
            .key("telemetry");
        write_ob_telemetry(m.telemetry);
        w.end_object();
    };
    if (ob_snap.running) {
        auto emit_ob_rooms = [&](const OmegaServer::OutbreakModuleView& ov) {
            static const char* const kDiffs[] = {"Easy", "Normal", "Hard", "Very Hard"};
            for (const auto& rm : ov.rooms) {
                const bool is_full = !rm.in_game && rm.cur_players >= rm.max_players;
                const bool is_open = !rm.in_game && !is_full;
                const char* diff_str = rm.difficulty < 4 ? kDiffs[rm.difficulty] : "Normal";
                std::string host_name = !rm.host_name.empty() ? rm.host_name : "Host";
                if (host_name == "Host") {
                    for (const auto& p : ov.players) {
                        if (p.room_oid == rm.room_oid) {
                            host_name = p.nickname.empty() ? p.username : p.nickname;
                            break;
                        }
                    }
                }
                const std::string scen = !rm.scenario_name.empty()
                    ? rm.scenario_name
                    : (rm.name.empty() ? ("Scenario #" + std::to_string(rm.scenario_id)) : rm.name);
                const std::string area_lbl = !rm.area_name.empty() ? rm.area_name : ("Area " + std::to_string(rm.area_id));
                w.begin_object()
                    .key("world_id").num(rm.room_oid)
                    .key("game_id").str(ov.module_id)
                    .key("app_id").num(ov.module_id == "reobf2" ? 51737u : 51936u)
                    .key("name").str(rm.name.empty() ? ("Room #" + std::to_string(rm.room_oid)) : rm.name)
                    .key("status").str(is_open ? "open" : (is_full ? "full" : "in_progress"))
                    .key("status_label").str(is_open ? "Open to join" : (is_full ? "Full" : "Playing"))
                    .key("mission").str(scen)
                    .key("filter").str(diff_str)
                    .key("region").str(rm.town_name.empty() ? area_lbl : (rm.town_name + " / " + area_lbl))
                    .key("host").str(host_name)
                    .key("player_count").num(rm.cur_players)
                    .key("max_players").num(rm.max_players ? rm.max_players : 4u)
                    .key("password").boolean(rm.has_password)
                    .key("age_s").num(rm.in_game ? rm.match_elapsed_s : rm.age_s)
                    .key("players").begin_array();
                if (!rm.members.empty()) {
                    for (const auto& m : rm.members) {
                        w.begin_object().key("id").num(m.user_id)
                            .key("name").str(m.nickname.empty() ? m.username : m.nickname)
                            .key("platform").str(m.transport + " · " + m.region)
                            .key("codename").null().key("cell").null()
                            .key("rank").null().key("kills").null().key("deaths").null().end_object();
                    }
                } else {
                    for (const auto& p : ov.players) {
                        if (p.room_oid != rm.room_oid) continue;
                        w.begin_object().key("id").num(p.user_id)
                            .key("name").str(p.nickname.empty() ? p.username : p.nickname)
                            .key("platform").str(p.transport + " · " + p.region)
                            .key("codename").null().key("cell").null()
                            .key("rank").null().key("kills").null().key("deaths").null().end_object();
                    }
                }
                w.end_array().key("chat").begin_array().end_array().end_object();
            }
        };
        emit_ob_rooms(ob_snap.reobf1);
        emit_ob_rooms(ob_snap.reobf2);
    }
    w.end_array();
    w.key("outbreak_rooms").begin_array();
    if (ob_snap.running) {
        auto emit_ob_full_rooms = [&](const OmegaServer::OutbreakModuleView& ov) {
            for (const auto& rm : ov.rooms) {
                w.begin_object()
                    .key("room_oid").num(rm.room_oid)
                    .key("game_id").str(ov.module_id)
                    .key("plaza_id").num(rm.plaza_id)
                    .key("area_id").num(rm.area_id)
                    .key("slot_id").num(rm.slot_id)
                    .key("name").str(rm.name)
                    .key("town_name").str(rm.town_name)
                    .key("area_name").str(rm.area_name)
                    .key("scenario_name").str(rm.scenario_name)
                    .key("host_region").str(rm.host_region)
                    .key("host_name").str(rm.host_name)
                    .key("cur_players").num(rm.cur_players)
                    .key("launched_players").num(rm.launched_players)
                    .key("max_players").num(rm.max_players ? rm.max_players : 4u)
                    .key("scenario_id").num(rm.scenario_id)
                    .key("difficulty").num(rm.difficulty)
                    .key("has_password").boolean(rm.has_password)
                    .key("friendly_fire").boolean(rm.friendly_fire)
                    .key("nightmare").boolean(rm.nightmare)
                    .key("infinity").boolean(rm.infinity)
                    .key("in_game").boolean(rm.in_game)
                    .key("age_s").num(rm.age_s)
                    .key("wait_limit_s").num(rm.wait_limit_s)
                    .key("match_elapsed_s").num(rm.match_elapsed_s)
                    .key("members").begin_array();
                for (const auto& m : rm.members) write_ob_member(m);
                w.end_array().key("departed_members").begin_array();
                for (const auto& dm : rm.departed_members) write_ob_member(dm);
                w.end_array().end_object();
            }
        };
        emit_ob_full_rooms(ob_snap.reobf1);
        emit_ob_full_rooms(ob_snap.reobf2);
    }
    w.end_array();
    w.key("outbreak_players").begin_array();
    if (ob_snap.running) {
        auto emit_ob_players = [&](const OmegaServer::OutbreakModuleView& ov) {
            for (const auto& p : ov.players) {
                std::string where_str = p.room_oid
                    ? (!p.room_name.empty() ? p.room_name : ("Room #" + std::to_string(p.room_oid)))
                    : (!p.channel_name.empty() ? p.channel_name : "Online Lobby");
                w.begin_object()
                    .key("game_id").str(ov.module_id)
                    .key("id").num(p.user_id)
                    .key("user_id").num(p.user_id)
                    .key("username").str(p.username)
                    .key("nickname").str(p.nickname)
                    .key("name").str(p.nickname.empty() ? p.username : p.nickname)
                    .key("status").str(p.in_game ? "in_game" : "online")
                    .key("in_game").boolean(p.in_game)
                    .key("platform").str("PS2 / PCSX2")
                    .key("transport").str(p.transport)
                    .key("region").str(p.region)
                    .key("channel_oid").num(p.channel_oid)
                    .key("room_oid").num(p.room_oid)
                    .key("channel_name").str(p.channel_name)
                    .key("room_name").str(p.room_name)
                    .key("scenario_name").str(p.scenario_name)
                    .key("connected_s").num(p.connected_s)
                    .key("where").str(where_str)
                    .key("telemetry");
                write_ob_telemetry(p.telemetry);
                w.end_object();
            }
        };
        emit_ob_players(ob_snap.reobf1);
        emit_ob_players(ob_snap.reobf2);
    }
    w.end_array();
    w.key("uya_channels").begin_array();
    if (uya_snap) {
        for (const auto& ch : uya_snap->channels) {
            w.begin_object()
                .key("id").num(ch.id)
                .key("name").str(ch.name)
                .key("display_name").str(ch.display_name)
                .key("kind").str(ch.kind)
                .key("player_count").num(ch.player_count)
                .key("max_players").num(ch.max_players)
                .key("game_count").num(ch.game_count)
                .key("password").boolean(ch.password)
                .end_object();
        }
    } else if (!legacy_uya) {
        for (const auto& [cid, ch] : server_->channels_view()) {
            if (server_->game_id_for_app(ch.app_id) != "rcuya" || ch.generic_field_1 == 0) continue;
            std::string dname = ch.name;
            if (ch.name.size() >= 12 && ch.name.starts_with("CY") && ch.name[10] == '-') {
                switch (ch.name[11] - '0') {
                case 0: dname = "Aquatos"; break;
                case 1: dname = "Metropolis"; break;
                case 2: dname = "Marcadia"; break;
                case 3: dname = "Tyhrranosis"; break;
                case 4: dname = "Veldin"; break;
                default: break;
                }
            }
            std::size_t ch_games = 0;
            for (const auto& [wid, g] : server_->games()) {
                (void)wid;
                if (static_cast<std::uint32_t>(g.game_level) == cid && g.world_status != kWorldClosed) ++ch_games;
            }
            w.begin_object()
                .key("id").num(cid)
                .key("name").str(ch.name)
                .key("display_name").str(dname)
                .key("kind").str(ch.generic_field_1 == 1 ? "city" : (ch.generic_field_1 == 6 ? "lobby" : "custom"))
                .key("player_count").num(server_->channel_member_count(cid))
                .key("max_players").num(ch.max_players > 0 ? static_cast<std::uint64_t>(ch.max_players) : 64u)
                .key("game_count").num(ch_games)
                .key("password").boolean(!ch.password.empty())
                .end_object();
        }
    }
    w.end_array();
    w.key("uya_players").begin_array();
    if (uya_snap) {
        auto up_list = uya_snap->players;
        std::sort(up_list.begin(), up_list.end(), [](const auto& a, const auto& b) {
            const std::string la = lower(a.name), lb = lower(b.name);
            if (la != lb) return la < lb;
            return a.id < b.id;
        });
        for (const auto& up : up_list) {
            if (up.stale) continue;
            w.begin_object()
                .key("id").num(up.id)
                .key("name").str(up.name)
                .key("status").str(up.world_id ? "in_game" : "online")
                .key("platform").str(up.platform)
                .key("region").str(up.region)
                .key("where").str(up.where)
                .key("game").str(up.game)
                .end_object();
        }
    } else if (!legacy_uya) {
        std::vector<OmegaServer::AdminSessionView> uya_online;
        for (const auto& vs : server_->admin_sessions()) {
            if (vs.account_id && vs.game_id == "rcuya") uya_online.push_back(vs);
        }
        std::sort(uya_online.begin(), uya_online.end(), [](const auto& a, const auto& b) {
            const std::string la = lower(a.name), lb = lower(b.name);
            if (la != lb) return la < lb;
            return a.account_id < b.account_id;
        });
        for (const auto& vs : uya_online) {
            std::string where = "Online Lobby", game;
            if (vs.world_id) {
                if (const auto git = server_->games().find(vs.world_id); git != server_->games().end()) {
                    game = server_->uya_match_from_game(git->second).name;
                    where = "In match: " + game;
                } else {
                    where = "In match #" + std::to_string(vs.world_id);
                }
            }
            w.begin_object()
                .key("id").num(vs.account_id)
                .key("name").str(vs.name)
                .key("status").str(vs.world_id ? "in_game" : "online")
                .key("platform").str(vs.platform_label)
                .key("region").str(vs.region.empty() ? "NTSC-U/C" : vs.region)
                .key("where").str(where)
                .key("game").str(game)
                .end_object();
        }
    }
    w.end_array();
    w.key("public_players").begin_array();
    {
        const auto presence = presence_of(*server_);
        std::vector<const Account*> all_accts;
        for (const auto& a : server_->accounts_view().accounts()) all_accts.push_back(&a);
        std::sort(all_accts.begin(), all_accts.end(), [&](const Account* a, const Account* b) {
            const bool a_on = status_of(presence, a->id) != "offline";
            const bool b_on = status_of(presence, b->id) != "offline";
            if (a_on != b_on) return a_on > b_on;
            const std::string la = lower(a->name), lb = lower(b->name);
            if (la != lb) return la < lb;
            return a->id < b->id;
        });
        for (const Account* a : all_accts) {
            const std::string gid(a->effective_game());
            const auto* cell = server_->social_view().clan_for(a->id);
            w.begin_object()
                .key("id").num(a->id)
                .key("name").str(a->name)
                .key("game_id").str(gid)
                .key("status").str(status_of(presence, a->id))
                .key("cell");
            if (cell && (cell->game_id.empty() ? gid == "sfos" : cell->game_id == gid))
                w.begin_object().key("id").num(cell->id).key("name").str(cell->name.substr(0, 64)).end_object();
            else w.null();
            w.key("stats");
            if (const auto* r = server_->stats_view().find(a->id); r && valid_stats(r->blob)) {
                const auto f = decode_stats(r->blob);
                const std::string rlabel = std::string(online_rank_name(f.rank)) + " - " + std::string(online_rank_title(f.rank));
                w.begin_object().key("rank").num(f.rank).key("rank_label").str(rlabel)
                    .key("kills").num(f.kills).key("deaths").num(f.deaths)
                    .key("games").num(r->games).end_object();
            } else w.null();
            if (games::is_psp_syphon_game(gid)) {
                w.key("psp_stats");
                if (const auto pst = server_->psp_player_stats(a->id)) {
                    w.begin_object().key("level").num(pst->level).key("games").num(pst->games)
                        .key("wins").num(pst->wins).key("losses").num(pst->losses)
                        .key("kills").num(pst->kills).key("deaths").num(pst->deaths)
                        .key("headshots").num(pst->headshots).key("cell_tag").str(pst->cell_tag)
                        .end_object();
                } else w.null();
            }
            w.end_object();
        }
    }
    w.end_array();
    w.key("results").begin_array();
    const auto& results = server_->stats_view().results();
    std::size_t shown = 0;
    for (auto it = results.rbegin(); it != results.rend() && shown < 10; ++it, ++shown) {
        const auto parsed = parse_game_name(it->game_name);
        const std::string mission = parsed ? std::string(online_mission_name(parsed->b)) : format_game_display(it->game_name);
        const std::string filter = parsed ? std::string(online_filter_name(parsed->c)) : std::string();
        w.begin_object()
            .key("world_id").num(it->world)
            .key("ended").num(it->ended)
            .key("seconds").num(it->seconds)
            .key("mission").str(mission)
            .key("filter").str(filter)
            .key("host").str(account_name(it->host))
            .key("players").begin_array();
        for (const auto& p : it->players) {
            w.begin_object()
                .key("id").num(p.account)
                .key("name").str(p.name)
                .key("summary").str(describe_stats_change(p.entry, p.final))
                .end_object();
        }
        w.end_array().end_object();
    }
    w.end_array();
    w.end_object();
    return w.text();
}

std::string WebPlayers::leaderboard_json(std::string_view game) const {
    const std::string gid = (game == "sfdm") ? "sfdm" : ((game == "sfls") ? "sfls" : "sfco");
    JsonWriter w;
    w.begin_object().key("game_id").str(gid).key("players").begin_array();
    std::size_t rank_idx = 0;
    for (const auto& p : server_->psp_player_leaderboard(gid, 50)) {
        const double kd = p.deaths > 0 ? static_cast<double>(p.kills) / static_cast<double>(p.deaths)
                                       : static_cast<double>(p.kills);
        w.begin_object()
            .key("rank").num(++rank_idx)
            .key("id").num(p.account_id)
            .key("name").str(p.name)
            .key("status").str(p.status)
            .key("codename").str(p.codename)
            .key("cell_tag").str(p.cell_tag)
            .key("cell_id").num(p.cell_id)
            .key("cell_name").str(p.cell_name)
            .key("level").num(p.level)
            .key("games").num(p.games)
            .key("wins").num(p.wins)
            .key("losses").num(p.losses)
            .key("ties").num(p.ties)
            .key("kills").num(p.kills)
            .key("deaths").num(p.deaths)
            .key("kd").real(kd)
            .key("headshots").num(p.headshots)
            .key("suicides").num(p.suicides)
            .key("revives").num(p.revives)
            .key("heals").num(p.heals)
            .key("team_kills").num(p.team_kills)
            .key("objectives").num(p.objectives)
            .key("updated").num(p.updated)
            .end_object();
    }
    w.end_array().key("cells").begin_array();
    std::size_t cell_rank = 0;
    for (const auto& c : server_->psp_cell_leaderboard(gid, 50)) {
        w.begin_object()
            .key("rank").num(++cell_rank)
            .key("id").num(c.cell_id)
            .key("name").str(c.name)
            .key("tag").str(c.tag)
            .key("leader_id").num(c.leader_id)
            .key("leader").str(c.leader_name)
            .key("members").num(c.member_count)
            .key("wins").num(c.wins)
            .key("losses").num(c.losses)
            .key("discos").num(c.discos)
            .key("sabotage_plays").num(c.sabotage_plays)
            .key("sabotage_wins").num(c.sabotage_wins)
            .key("retrieval_plays").num(c.retrieval_plays)
            .key("retrieval_wins").num(c.retrieval_wins)
            .key("tdm_plays").num(c.tdm_plays)
            .key("tdm_wins").num(c.tdm_wins)
            .end_object();
    }
    w.end_array().end_object();
    return w.text();
}

std::string WebPlayers::player_json(std::uint32_t id) const {
    const Account* a = server_->accounts_view().find(id);
    const std::string gid(a->effective_game());
    const auto presence = presence_of(*server_);
    const auto* cell = server_->social_view().clan_for(id);
    JsonWriter w;
    w.begin_object().key("id").num(a->id).key("name").str(a->name)
        .key("status").str(status_of(presence, id)).key("cell");
    if (cell && (cell->game_id.empty() ? gid == "sfos" : cell->game_id == gid))
        w.begin_object().key("id").num(cell->id).key("name").str(cell->name.substr(0, 64)).end_object();
    else w.null();
    w.key("stats");
    if (const auto* record = server_->stats_view().find(id); record && valid_stats(record->blob)) {
        const auto f = decode_stats(record->blob);
        const std::string rlabel = std::string(online_rank_name(f.rank)) + " - " + std::string(online_rank_title(f.rank));
        w.begin_object().key("rank").num(f.rank).key("kills").num(f.kills).key("deaths").num(f.deaths)
            .key("shots").num(f.shots).key("hits").num(f.hits).key("accuracy").num(f.accuracy)
            .key("aim_accuracy").num(f.aim_accuracy).key("ratings").num(f.ratings)
            .key("updated").num(record->updated).key("games").num(record->games)
            .key("rank_label").str(rlabel).end_object();
    } else w.null();
    w.key("game_id").str(gid);
    if (gid == "rcuya") {
        w.key("uya_stats");
        if (const auto* uw = server_->stats_view().find_uya_wide(id)) {
            w.begin_object()
                .key("games").num(static_cast<std::uint64_t>(std::max(0, (*uw)[2])))
                .key("wins").num(static_cast<std::uint64_t>(std::max(0, (*uw)[3])))
                .key("losses").num(static_cast<std::uint64_t>(std::max(0, (*uw)[4])))
                .key("kills").num(static_cast<std::uint64_t>(std::max(0, (*uw)[5])))
                .key("deaths").num(static_cast<std::uint64_t>(std::max(0, (*uw)[6])))
                .key("suicides").num(static_cast<std::uint64_t>(std::max(0, (*uw)[8])))
                .key("nodes").num(static_cast<std::uint64_t>(std::max(0, (*uw)[13])))
                .key("base_dmg").num(static_cast<std::uint64_t>(std::max(0, (*uw)[17])))
                .end_object();
        } else w.null();
    }
    if (games::is_psp_syphon_game(gid)) {
        w.key("psp_stats");
        if (const auto pst = server_->psp_player_stats(id)) {
            const double kd = pst->deaths > 0 ? static_cast<double>(pst->kills) / static_cast<double>(pst->deaths)
                                              : static_cast<double>(pst->kills);
            w.begin_object()
                .key("level").num(pst->level)
                .key("games").num(pst->games)
                .key("wins").num(pst->wins)
                .key("losses").num(pst->losses)
                .key("ties").num(pst->ties)
                .key("kills").num(pst->kills)
                .key("deaths").num(pst->deaths)
                .key("kd").real(kd)
                .key("headshots").num(pst->headshots)
                .key("suicides").num(pst->suicides)
                .key("revives").num(pst->revives)
                .key("heals").num(pst->heals)
                .key("team_kills").num(pst->team_kills)
                .key("objectives").num(pst->objectives)
                .key("codename").str(pst->codename)
                .key("cell_tag").str(pst->cell_tag)
                .key("updated").num(pst->updated)
                .end_object();
        } else w.null();
    }
    w.end_object();
    return w.text();
}
std::string WebPlayers::players_json(std::string_view query, std::size_t offset, std::size_t limit, std::string_view game) const {
    const auto needle = lower(query);
    const auto presence = presence_of(*server_);
    std::vector<const Account*> matched;
    for (const auto& a : server_->accounts_view().accounts()) {
        const std::string agid(a.effective_game());
        if (!game.empty() && agid != game) continue;
        if (needle.empty() || lower(a.name).find(needle) != std::string::npos) matched.push_back(&a);
    }
    std::sort(matched.begin(), matched.end(), [&](const Account* a, const Account* b) {
        const bool a_on = status_of(presence, a->id) != "offline";
        const bool b_on = status_of(presence, b->id) != "offline";
        if (a_on != b_on) return a_on > b_on;
        const std::string la = lower(a->name), lb = lower(b->name);
        if (la != lb) return la < lb;
        return a->id < b->id;
    });
    JsonWriter w;
    w.begin_object().key("total").num(matched.size()).key("offset").num(offset).key("limit").num(limit)
        .key("players").begin_array();
    for (std::size_t i = std::min(offset, matched.size()), end = std::min(matched.size(), i + limit); i < end; ++i) {
        const Account& a = *matched[i];
        const std::string agid(a.effective_game());
        const auto* cell = server_->social_view().clan_for(a.id);
        w.begin_object().key("id").num(a.id).key("name").str(a.name).key("game_id").str(agid)
            .key("status").str(status_of(presence, a.id)).key("cell");
        if (cell && (cell->game_id.empty() ? agid == "sfos" : cell->game_id == agid))
            w.begin_object().key("id").num(cell->id).key("name").str(cell->name.substr(0, 64)).end_object();
        else w.null();
        w.key("stats");
        if (const auto* r = server_->stats_view().find(a.id); r && valid_stats(r->blob)) {
            const auto f = decode_stats(r->blob);
            const std::string rlabel = std::string(online_rank_name(f.rank)) + " - " + std::string(online_rank_title(f.rank));
            w.begin_object().key("rank").num(f.rank).key("kills").num(f.kills).key("deaths").num(f.deaths)
                .key("shots").num(f.shots).key("hits").num(f.hits).key("accuracy").num(f.accuracy)
                .key("aim_accuracy").num(f.aim_accuracy).key("ratings").num(f.ratings)
                .key("updated").num(r->updated).key("games").num(r->games)
                .key("rank_label").str(rlabel).end_object();
        } else w.null();
        if (games::is_psp_syphon_game(agid)) {
            w.key("psp_stats");
            if (const auto pst = server_->psp_player_stats(a.id)) {
                w.begin_object().key("level").num(pst->level).key("games").num(pst->games)
                    .key("wins").num(pst->wins).key("losses").num(pst->losses)
                    .key("kills").num(pst->kills).key("deaths").num(pst->deaths)
                    .key("headshots").num(pst->headshots).key("cell_tag").str(pst->cell_tag)
                    .end_object();
            } else w.null();
        }
        w.end_object();
    }
    w.end_array().end_object();
    return w.text();
}
std::string WebPlayers::cells_json(std::string_view query, std::size_t offset, std::size_t limit, std::string_view game) const {
    const auto needle = lower(query);
    std::map<std::uint32_t, const SocialStore::Clan*> found;
    for (const auto& [cid, c] : server_->social_view().clans()) {
        const std::string_view cgid = c.game_id.empty() ? std::string_view("sfos") : std::string_view(c.game_id);
        if (!game.empty() && cgid != game) continue;
        if (needle.empty() || lower(c.name).find(needle) != std::string::npos) found[cid] = &c;
    }
    const auto presence = presence_of(*server_);
    JsonWriter w;
    w.begin_object().key("total").num(found.size()).key("offset").num(offset).key("limit").num(limit)
        .key("cells").begin_array();
    auto it = found.begin();
    std::advance(it, static_cast<std::ptrdiff_t>(std::min(offset, found.size())));
    for (std::size_t n = 0; it != found.end() && n < limit; ++it, ++n) {
        const auto& c = *it->second;
        const std::string_view cgid = c.game_id.empty() ? std::string_view("sfos") : std::string_view(c.game_id);
        const auto* leader = server_->accounts_view().find(c.leader);
        w.begin_object().key("id").num(c.id).key("name").str(c.name.substr(0, 64))
            .key("game_id").str(cgid).key("leader");
        if (leader) w.begin_object().key("id").num(leader->id).key("name").str(leader->name).end_object();
        else w.null();
        if (games::is_psp_syphon_game(cgid)) {
            const auto cs = server_->psp_cell_stats(c.id, cgid);
            w.key("tag").str(cs.tag).key("wins").num(cs.wins).key("losses").num(cs.losses);
        }
        w.key("members").begin_array();
        std::vector<const Account*> sorted_members;
        for (const auto member : c.members) {
            if (const auto* a = server_->accounts_view().find(member)) sorted_members.push_back(a);
        }
        std::sort(sorted_members.begin(), sorted_members.end(), [&](const Account* a, const Account* b) {
            const bool a_on = status_of(presence, a->id) != "offline";
            const bool b_on = status_of(presence, b->id) != "offline";
            if (a_on != b_on) return a_on > b_on;
            const std::string la = lower(a->name), lb = lower(b->name);
            if (la != lb) return la < lb;
            return a->id < b->id;
        });
        std::size_t members = 0;
        for (const Account* a : sorted_members) {
            if (members++ >= 200) break;  // a single imported Cell cannot make a response unbounded
            w.begin_object().key("id").num(a->id).key("name").str(a->name)
                .key("status").str(status_of(presence, a->id)).end_object();
        }
        w.end_array().key("message").str(c.message.substr(0, 1024)).end_object();
    }
    w.end_array().end_object();
    return w.text();
}
}  // namespace omega::online
