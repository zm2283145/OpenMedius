// PORT-ONLY (checkpoint 132on1): see online_server.hpp. Field offsets: research/ONLINE.md §4 (each with the address
// of the client code that writes or reads it).
#include "online_server.hpp"

#include "game_modules_registry.hpp"
#include "online_files.hpp"
#include "online_hash.hpp"
#include "online_rt.hpp"
#include "online_sfos_fixes.hpp"
#include "online_web_uya.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace omega::online {
namespace {

std::string trim(std::string_view s) {
    std::size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return std::string(s.substr(a, b - a));
}

std::vector<std::string> words(std::string_view line) {
    std::vector<std::string> out;
    std::istringstream in{std::string(line)};
    std::string w;
    while (in >> w) out.push_back(w);
    return out;
}

// The rest of `line` after `n` words.
std::string rest_after(std::string_view line, std::size_t n) {
    std::size_t pos = 0;
    for (std::size_t i = 0; i < n; ++i) {
        while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
        while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
    }
    return trim(line.substr(std::min(pos, line.size())));
}

// Admin console text: "\n" becomes a new line, "\\" a backslash.
std::string unescape_text(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && (s[i + 1] == 'n' || s[i + 1] == '\\')) {
            out += s[i + 1] == 'n' ? '\n' : '\\';
            ++i;
        } else {
            out += s[i];
        }
    }
    return out;
}

bool flag_word(const std::string& v, bool& out) {
    if (v == "1" || v == "on" || v == "true") return out = true, true;
    if (v == "0" || v == "off" || v == "false") return out = false, true;
    return false;
}

// The failed-login throttle's keys (132on2d): one name from one address, and one address.
std::string lower_name(std::string_view name) {
    std::string out(name);
    for (char& ch : out) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return out;
}
std::string name_key(std::string_view name, std::uint32_t ip) { return lower_name(name) + "@" + ipv4_text(ip); }
std::string address_key(std::uint32_t ip) { return "@" + ipv4_text(ip); }

// The port of the lobby listener that a connection of this kind comes back to: a PS2 to the SCE-RT one, a port to its own
// (or to the TLS front before it).
std::uint16_t lobby_port(const ServerConfig& cfg, ClientKind kind) {
    if (kind == ClientKind::Original) {
        if (cfg.advertised_original_port != 0) return cfg.advertised_original_port;
        return cfg.original_port ? cfg.original_port : cfg.port;
    }
    if (cfg.advertised_port != 0) return cfg.advertised_port;
    return cfg.port_public ? cfg.port_public : cfg.port;
}

std::uint16_t sfco_listen_port(const ServerConfig& cfg) {
    if (cfg.advertised_sfco_port != 0) return cfg.advertised_sfco_port;
    return cfg.sfco_port ? cfg.sfco_port : (cfg.advertised_original_port ? cfg.advertised_original_port : cfg.original_port);
}

std::uint16_t nat_service_port(const ServerConfig& cfg) {
    return cfg.advertised_nat_port != 0 ? cfg.advertised_nat_port : cfg.nat_port;
}

// NetConnectionInfo as the login (+0x28) and join (+0x20) responses carry it: Type, two 24-byte addresses
// {AddressType, Address[16], Port} (the login callback copies the second one, 0x00467d18), WorldID, ServerKey[64],
// SessionKey[17], AccessKey[17].
void put_connect_info(std::span<std::uint8_t> s, std::size_t base, const std::string& ip, std::uint16_t port,
                      std::uint32_t world, const std::string& session_key, const std::string& access_key) {
    put_i32(s, base + 0x00, 1);
    for (std::size_t i = 0; i < 2; ++i) {
        const std::size_t a = base + 0x04 + i * 0x18;
        put_i32(s, a, 1);
        put_str(s, a + 4, 16, ip);
        put_i32(s, a + 0x14, port);
    }
    put_i32(s, base + 0x34, static_cast<std::int32_t>(world));
    put_str(s, base + 0x78, 17, session_key);
    put_str(s, base + 0x89, 17, access_key);
}

}  // namespace

std::optional<std::uint32_t> parse_ipv4_literal(std::string_view s) {
    if (s.empty() || s.size() > 15) return std::nullopt;
    std::uint32_t out = 0;
    std::size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return std::nullopt;
        std::uint32_t oct = 0;
        std::size_t digits = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            oct = oct * 10u + static_cast<std::uint32_t>(s[pos] - '0');
            if (++digits > 3 || oct > 255u) return std::nullopt;
            ++pos;
        }
        if (i < 3) {
            if (pos >= s.size() || s[pos] != '.') return std::nullopt;
            ++pos;
        } else if (pos != s.size()) {
            return std::nullopt;
        }
        out = (out << 8) | oct;
    }
    return out;
}

// RFC 1918, loopback, link-local and the shared (carrier-grade NAT) range 100.64.0.0/10.
bool is_private_ipv4(std::uint32_t ip) {
    return (ip >> 24) == 10 || (ip >> 24) == 127 || (ip & 0xFFF00000u) == 0xAC100000u || (ip & 0xFFFF0000u) == 0xC0A80000u ||
           (ip & 0xFFFF0000u) == 0xA9FE0000u || (ip & 0xFFC00000u) == 0x64400000u;
}

std::string ipv4_text(std::uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." + std::to_string((ip >> 8) & 255) +
           "." + std::to_string(ip & 255);
}

std::optional<std::uint64_t> parse_ban_duration(std::string_view text) {
    const std::string low = lower_name(trim(text));
    if (low == "perm" || low == "permanent" || low == "forever" || low == "indefinite" || low == "inf")
        return kBanForever;
    if (low.empty()) return std::nullopt;
    // Support compound durations such as "1h30m15s", as well as single tokens like "2h", "7d", "30m", "45s", or plain seconds.
    std::uint64_t total = 0;
    std::size_t pos = 0;
    bool any = false;
    while (pos < low.size()) {
        while (pos < low.size() && (low[pos] == ' ' || low[pos] == ':')) ++pos;
        if (pos >= low.size()) break;
        if (low[pos] < '0' || low[pos] > '9') return std::nullopt;
        std::uint64_t value = 0;
        while (pos < low.size() && low[pos] >= '0' && low[pos] <= '9') {
            value = value * 10 + static_cast<std::uint64_t>(low[pos] - '0');
            if (value > 100000000ull) return std::nullopt;
            ++pos;
        }
        std::size_t ustart = pos;
        while (pos < low.size() && low[pos] >= 'a' && low[pos] <= 'z') ++pos;
        const std::string_view suf(low.data() + ustart, pos - ustart);
        std::uint64_t unit = 1;
        if (suf.empty() || suf == "s" || suf == "sec" || suf == "secs" || suf == "second" || suf == "seconds") {
            unit = 1;
        } else if (suf == "m" || suf == "min" || suf == "mins" || suf == "minute" || suf == "minutes") {
            unit = 60;
        } else if (suf == "h" || suf == "hr" || suf == "hrs" || suf == "hour" || suf == "hours") {
            unit = 3600;
        } else if (suf == "d" || suf == "day" || suf == "days") {
            unit = 86400;
        } else if (suf == "w" || suf == "wk" || suf == "wks" || suf == "week" || suf == "weeks") {
            unit = 7ull * 86400;
        } else if (suf == "y" || suf == "yr" || suf == "yrs" || suf == "year" || suf == "years") {
            unit = 365ull * 86400;
        } else {
            return std::nullopt;
        }
        total += value * unit;
        any = true;
    }
    if (!any || total == 0) return std::nullopt;
    return total;
}

std::string format_ban_message(std::uint64_t ban_until, std::uint64_t now, std::string_view reason) {
    std::string why = trim(reason);
    for (char& ch : why) {
        if (ch == '\r' || ch == '\n' || ch == '\t') ch = ' ';
    }
    std::string time_part;
    if (ban_until == kBanForever) {
        time_part = "Duration: Indefinite (Permanent).";
    } else {
        const std::uint64_t rem = ban_until > now ? (ban_until - now) : 0;
        std::string rem_str;
        std::uint64_t left = rem;
        const std::uint64_t years = left / (365ull * 86400);
        left %= (365ull * 86400);
        const std::uint64_t weeks = left / (7ull * 86400);
        left %= (7ull * 86400);
        const std::uint64_t days = left / 86400;
        left %= 86400;
        const std::uint64_t hours = left / 3600;
        left %= 3600;
        const std::uint64_t mins = left / 60;
        const std::uint64_t secs = left % 60;
        auto add_part = [&](std::uint64_t v, const char* u) {
            if (v == 0) return;
            if (!rem_str.empty()) rem_str += ' ';
            rem_str += std::to_string(v) + u;
        };
        add_part(years, "y");
        add_part(weeks, "w");
        add_part(days, "d");
        add_part(hours, "h");
        add_part(mins, "m");
        add_part(secs, "s");
        if (rem_str.empty()) rem_str = "0s";

        const std::time_t ret_t = static_cast<std::time_t>(ban_until);
        std::tm utc{};
#if defined(_WIN32)
        gmtime_s(&utc, &ret_t);
#else
        gmtime_r(&ret_t, &utc);
#endif
        char date_buf[64]{};
        std::snprintf(date_buf, sizeof(date_buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
                      utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
        time_part = "Remaining: " + rem_str + " (" + std::to_string((rem + 59) / 60) + " more minute(s)). Return: " + date_buf + ".";
    }
    // Keep total payload within 179 chars so "<SFO_CheatDetection>" (20 chars) + payload fits in 200-byte Medius text.
    std::string prefix = "You have been banned for breaking the rules.";
    if (!why.empty()) {
        const std::size_t avail = 179 > (prefix.size() + 2 + time_part.size())
                                      ? (179 - prefix.size() - 2 - time_part.size())
                                      : 24;
        if (why.size() > avail) why.resize(avail);
        return prefix + " " + why + ". " + time_part;
    }
    return prefix + " " + time_part;
}

bool valid_discord_webhook_url(std::string_view url) {
    constexpr std::string_view kPrefixes[] = {
        "https://discord.com/api/webhooks/",
        "https://discordapp.com/api/webhooks/",
        "https://ptb.discord.com/api/webhooks/",
        "https://canary.discord.com/api/webhooks/",
    };
    std::string_view rest;
    for (std::string_view p : kPrefixes) {
        if (url.rfind(p, 0) == 0) {
            rest = url.substr(p.size());
            break;
        }
    }
    if (rest.empty() || url.size() > 512) return false;
    const std::size_t slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size()) return false;
    for (unsigned char c : rest.substr(0, slash))
        if (!std::isdigit(c)) return false;
    for (unsigned char c : rest.substr(slash + 1))
        if (!std::isalnum(c) && c != '_' && c != '-' && c != '.') return false;
    return true;
}

std::vector<std::string> parse_discord_webhook_list(std::string_view text) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find_first_of(",;\n\r \t", pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view tok = text.substr(pos, end - pos);
        pos = end + 1;
        if (tok.empty()) continue;
        if (valid_discord_webhook_url(tok)) {
            std::string u(tok);
            if (seen.insert(u).second) out.push_back(std::move(u));
        }
    }
    return out;
}

std::string join_discord_webhook_list(const std::vector<std::string>& urls) {
    std::string out;
    std::set<std::string> seen;
    for (const auto& u : urls) {
        if (!valid_discord_webhook_url(u) || !seen.insert(u).second) continue;
        if (!out.empty()) out.push_back(',');
        out += u;
    }
    return out;
}

namespace {

struct DefaultFieldSpec {
    const char* id;
    const char* label;
    bool enabled;
    bool is_inline;
};

constexpr DefaultFieldSpec kDefaultDiscordFields[] = {
    {"status", "Status", true, true},
    {"server_region", "Server Region", true, true},
    {"filter", "Join Filter", true, true},
    {"par_time", "Team Par Time", true, true},
    {"max_agents", "Max Agents", true, true},
    {"platform", "Platform", true, true},
    {"runtime", "Session Duration", false, true},
    {"agency_cell", "Agency Cell", true, false},
    {"roster", "Players", true, false},
    {"mission", "Mission", false, true},
    {"mission_location", "Mission Location", false, false},
    {"game_region", "Game Region", false, true},
    {"agents_count", "Agents (Current / Max)", false, true},
    {"host", "Host", false, false},
    {"players_only", "Joined Players Only", false, false},
    {"room_name", "Room Name", false, true},
    {"world_id", "World ID", false, true},
    {"password", "Password", false, true},
    {"cheats", "Cheats", false, true},
    {"mod_policy", "Mod Policy", false, true},
    {"end_reason", "End Reason", false, true},
    {"host_kd", "Host Kills / Deaths", false, true},
    {"host_accuracy", "Host Accuracy", false, true},
    {"host_combat", "Host Combat Breakdown", false, false},
    {"host_missions", "Host Missions Completed", false, true},
    {"match_deltas", "Match Combat Summary", false, false},
};

constexpr DefaultFieldSpec kDefaultUyaDiscordFields[] = {
    {"status", "Status", true, true},
    {"game_mode", "Game Mode", true, true},
    {"city", "City / Lobby", true, true},
    {"max_agents", "Max Players", true, true},
    {"time_limit", "Time Limit", true, true},
    {"platform", "Platform", true, true},
    {"runtime", "Match Time", false, true},
    {"weapons", "Weapons", true, false},
    {"rules", "Match Rules", true, false},
    {"roster", "Players", true, false},
    {"mission", "Map", false, true},
    {"score_limit", "Score / Cap Limit", false, true},
    {"vehicles", "Vehicles", false, true},
    {"friendly_fire", "Friendly Fire", false, true},
    {"nodes", "Nodes & Base Defenses", false, true},
    {"game_region", "Game Region", false, true},
    {"agents_count", "Players (Current / Max)", false, true},
    {"host", "Host", false, false},
    {"players_only", "Joined Players Only", false, false},
    {"room_name", "Room Name", false, true},
    {"world_id", "World ID", false, true},
    {"password", "Password", false, true},
    {"end_reason", "End Reason", false, true},
};

constexpr DefaultFieldSpec kDefaultOutbreakDiscordFields[] = {
    {"status", "Status", true, true},
    {"town", "Town / Plaza", true, true},
    {"area", "Area", true, true},
    {"room_name", "Room", true, true},
    {"scenario", "Scenario", true, true},
    {"difficulty", "Difficulty", true, true},
    {"friendly_fire", "Friendly Fire", false, true},
    {"nightmare", "Nightmare", false, true},
    {"infinity", "Infinity", false, true},
    {"server_region", "Server Region", false, true},
    {"game_region", "Game Region", false, true},
    {"max_agents", "Max Survivors", false, true},
    {"agents_count", "Survivors", true, true},
    {"host", "Host", false, false},
    {"players_only", "Survivors List", false, false},
    {"roster", "Roster", true, false},
    {"password", "Password", false, true},
    {"runtime", "Session Time", true, true},
    {"end_reason", "Match Result", false, true},
};

std::string pct_encode(std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

bool pct_decode(std::string_view s, std::string& out) {
    out.clear();
    out.reserve(s.size());
    auto hex = [](unsigned char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            if (i + 2 >= s.size()) return false;
            const int hi = hex(static_cast<unsigned char>(s[i + 1]));
            const int lo = hex(static_cast<unsigned char>(s[i + 2]));
            if (hi < 0 || lo < 0) return false;
            const unsigned char b = static_cast<unsigned char>((hi << 4) | lo);
            if (b < 0x20 || b == 0x7f) return false;
            out.push_back(static_cast<char>(b));
            i += 2;
        } else {
            const unsigned char b = static_cast<unsigned char>(s[i]);
            if (b <= 0x20 || b == 0x7f) return false;
            out.push_back(static_cast<char>(b));
        }
    }
    return true;
}

bool valid_section_order(std::string_view s) {
    return s == "title,subtitle,fields" || s == "title,fields,subtitle" ||
           s == "subtitle,title,fields" || s == "subtitle,fields,title" ||
           s == "fields,title,subtitle" || s == "fields,subtitle,title";
}

}  // namespace

std::string_view default_discord_logo_data_uri() {
    static constexpr std::string_view kLogo =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAKAAAABACAMAAACqVYydAAAAYFBMVEUBAQGcp5327/hsolxWpyIwlhBZXlyrq6zi5OZtbW0fHyPW0NwlJyyfn6PQ0dVZWV1bW2Gvx6GKsnKgnqTcse+fyV0uLzLGuNONyCUpdRd3eIO6scZ5ioi4pt07OkJ6wRieVRQAAAAAIHRSTlMB7Q79+/rqEOoLXV+cp51hnfD9Xh392V398+lg/SHe++OZH8MAAAsWSURBVHjavVqJduMoEAQkS0K3LF+Jc/z/X25VNVKcGXvG8a6XF1sBGij6Btm5n5fQlC64R0qI7ukl7Bpfza58dPjT8blmm1fOxYew9eF/QOjzrHp0aFbtQngyA4PfTA9JKmpo87By3FdKSHgzdY+sEjS0f7KMATDbPGYjNrR7MgexfazykI2UrsfQwT3b0/hNXsV7V4mBRQ/szec5AcYYnmsjdxtx/NWIN4/a/3OMGPjEwNKV4qMNZaV8uhGH+zbTZSgw3D7LKtkIhrop89UTY97dlgi98xsWgJqktzb0uYIOP7FEkPqiKHwXfJF51GUjFHQVHuFgKGMsJbtYlmQR1Saw3UoQQFoi6OLFsDIJPKTyZe9ZVdd1O8T2cBjN/gfqSOYp5R967HDd8n5Rqi8BfQup5e/WK9Lt5dwcajqCkhnZ195KY8qf8IWm6xoxrWwaZHxfD2PMTkQmoC94ITRL5f2Sg8gYYU7+gk0Y6r0En0Hu/pIh4R6Lg6VhYz5IzzLIwvXbDEENKYgVxHmFU1W2zqA07PWN1MEItwQV3WK0mk9AUn3KM39o29GBH92SfoWmMW7cwhfgEV42m/wl925RFtflGyn1Cwqkkvv3wFWstu8ooD5TLZsJZCuj3eSfhGiBbaRWpwQN9WmUoI17meY8mlyy/I9JXOm6LHewuGKTNYuy4JH76I7ZplDZbBuBViXPwWs3Zy+pa8fK0pUppwKpHzj7LhMmq6cKQL/keS5lDOTBRovFWwLeQaExbNhutr3bbVXZYeNe6/qibYtMEQRG7Nq29flmKm3U4YAuYifhKEKIvJzPZNU4zyUxQeU41PbrO7Izpwt63WRH587mj97+lKntqdDSa7dUjvZwn5K3A4s7gaYk6GxAoajiZqV54FBOxgHBNIMCQsspt4HrT92y394RoCpwQdiEjQRZXSONuBnAfFFpKYcHjaOj/js5/mQxmXnZ3JuA9tQqnE6AhYeUM0IYscdIQkdbMIBu0NCRLdxv/5lD0GGPeZDVyBNRR5NJ33RyY/FRYFjd1uPoBrB7YJsrRleObqRyjGiM6PpAm4t4dKQo/Lw8SgYNZ7WomgqVD9+DmxlTAMaxe85YcbN3YifJZPq3vTDYfelv67XtwnvX10ahq4bXsEodVnrWamhrG0NtZGgbsARaUUEH9UaPiP4xKoLdTgGaZl5jAip0T3os3loO2SXnB/+y26XYRv+S8qddSC4rKfb7dY+2ovgWOqI1hBvHrek0+TMA7YDwnRXa/mkP+TTuxCTufdrTHvr9Xk4MjyG1hZ3fU7nOqIlwS8Lguq1MDB4C3+TWxPY0j/05+q3ozsKANBsA43WAMCqsiTLBF+/2+fYV/NjmDKU91HmkSecT4/3JCeCJmv6+z/fmjrST/ScJd/vPPQWx85/7VzNAdBTAdzrBj5w13Y6bnxuY4cnXWOJEhxlvcpA5ytaM7qSVDNI2n7BCLyzgmRoNCxYjzrOBxk722omWsdGltlkI4FHI36dP1ntVdtuTisv3pDkRZozuZroAvsriMkdXmnh23mqv06eiX2c888ZcexD0oJ2QfjqJsFdjJMvRGjX003YjwKocEz9ytYG3hUDMf8xnasYHTj7pm96Tkcl8VPKyCQsBcrFckODCSQ8KgnbaUCmgKS0EWU3ObrkNjcE82eKHwAObDdHndloT01SZQlIKlpyX0ezVLY1Hw9Jsk7wV9r92wmUmNUahry2Kaot9dkmVqdN8V9B2leXdAhjfS55VLdFI6UZ6MHQCS8iUP3SJuZnCfspLvJjCAN65tXFnDMWszA4KG6pYulSGJYohYGYjfXT551vHUig8Eyr/6lKFSZEUEo+U37jf8hI9zpYEsJFJYILF9TUDqV5FlamSm4XTN7Nt4D+3rkXhUZvmbBkmprJvPVYsiWdLLmc4j0aRdmIUKVnRqpQbMWi+90wA3Yq2+Mr0bIngbiWsTAYzuVKDZiv161QXPLOk/YJng+2kW3dyVlZWWu6lxNrEeTa5WKUxQcfjsSlDUpHIo8UN4UpvasuXhmR0UHLj2QuxlKtCKkoYTkEK4bgopEkfJMMXW1alPF7udxESDnddsr+A+4abNrKaRb5djdgZ6Ma/JJ7tbeLJpE+cq0Lmv1mMdcr57vwq25Wq/+L9sqxdzd+MIxiGAuchr4R9dd2yVwDsOriFSTzLp6Rng20BmQQ29KYtWBZuOJNN2NmO4pzMaW0vBJ08j7JeXt4oGbnuA+3AhFFFKx7Y4Ycr9DrZsJjjW3lmpx6e4vL87UDXuPGrMMJqBrK8jAFJ0yWnRYNikU8kH32PUvU4413NFoLjSYeMaJVw8jADxJyqz18Me3GoF2EsShALl7rsOC6p+Y13q0MIyUEzwRZgszwXs1z7zoo2BCwBVXYMdE3V38hnlER/HNol5rmDWTQlhuRZfUjk+C+WL16KIgVwfD5qCUFZM1LkQqlCk4yYZxNqAFLnt0K5dRrJYyZmJYEl4qFkQtr7qwhDSo8vmpLjpyopNb5yKZnSZh0lmBQzUR4sRV61QNs96HtJunXyqNsP7Jljy+Lw4SLShHKGJWMn5bX3FCnLVVfQtS2QvbnFYdnRv7y8w4lfNzJXriPT8OiuLBYvFS2WHZ1RnGc382YeCO+8fDQrTA7LlX2FwuN4ySy4/HZdFJad8W8O6YXIEipu5HiR90Zg5TxoHKDN0aKG//UVQsO1ezzK9FEthVIBLCPbgJETlRVvZCpi6kUabAY7nDjMEFffEgN3BsUPpKg42KoQE+fBLeFYVbwpRt8wgwMQ31D8ooUJYA8a+7DGvGqUJr7VJOH1Ty8WNlWDyStmH8ZVjuAgZsRGE5NvUR3+I6Y1ogE1QZASWwBAHK7QHuumUuh2hW5AohVB1PIg1IcglbC9mdslI7hLcsfouBnd89h3qMRTKc5ciYa+JUt9iQ32DzEI2EJZj3pgA13dJ9q2/nYIhNh4+HbynIyMKDNd8lu9qFL08m2zn+t2RPeAD+2RpEPd4TPMw6AWRCCaKoa/tomkYw+mZ3vnOwzhAVuUADMy0XBsH7pk97J30tRuSD6Qz6IYR14aMAuPpSE7J00spPBFAWcBMlHSb/CfumUzB6HhULQffLYczicuKqynLUYbgclro8RfzZEDrjOwMHpGHfZxDaBvbt9RY3nFAbRAaZ8xXS8XtUJSAWKNxReYgP8At2BrW2imwhYaa1ufcMYV4Be0sbUtaWsr5aEoUu+hWEYc7HuUSJWMeh6oqjky0YR0fbe6CcWvSPnjnN3BhjuQoR91OGORQvIUlxfV7AZvN3bmZbwpDGRbzaYC0elSy4mS5zR+jdXQHoDlEiCC1mth3OrNVZgRzzJiBii7lqcRl2XTx6qhowdJQEjXkN6M2BwTXaPZek/3mb/Z1FWyEloHbaZXf1gpo+9Tb+uq5KAPf73Nt+uuYUnlBKBJPu/aDU8M8s70DXY91ckHXLv/X5ddXmQcloupcXHp9eE3+rB8BbdeDy3hpNBdUmOX3C4ksrC+F/n2a46lk3lUfTnppdNw3zrG0WAMQ0hxsBiWu8L4txeVOP7q4PO3322EbxEXGKasONz3I48YeS2J7Y1Dem0yFve+6mXOpNuLEH59hfSXd5xIUA7tvS9sI70wrA/RhTLu/N3vooPCyfDIG732UN//+nSmKyi9ziNIFcof/EjDwskj703jT17wIrLPJePJjGBX3v+TBtN19/SfGABQM88K8NXs3E84OBTr+f+ZhRzoG2cZ8U/ZMbr/owQC/PUN6n+rSf9WzJa9PlXZ/90vNfrbK/0Dg9GLPuNpijkAAAAASUVORK5CYII=";
    return kLogo;
}

std::string_view default_discord_field_label(std::string_view id) {
    for (const auto& f : kDefaultDiscordFields)
        if (id == f.id) return f.label;
    return {};
}

std::string_view default_module_discord_field_label(std::string_view game_id, std::string_view id) {
    if (game_id == "rcuya") {
        for (const auto& f : kDefaultUyaDiscordFields)
            if (id == f.id) return f.label;
        return {};
    }
    if (game_id == "reobf1" || game_id == "reobf2") {
        for (const auto& f : kDefaultOutbreakDiscordFields)
            if (id == f.id) return f.label;
        return {};
    }
    return default_discord_field_label(id);
}

ServerConfig::DiscordCardConfig ServerConfig::default_discord_card_config() {
    DiscordCardConfig c;
    c.show_top_logo = false;
    for (const auto& f : kDefaultDiscordFields)
        c.fields.push_back({f.id, f.label, f.enabled, f.is_inline});
    return c;
}

ServerConfig::DiscordCardConfig ServerConfig::default_uya_discord_card_config() {
    DiscordCardConfig c;
    c.title_us = "Ratchet & Clank: Up Your Arsenal (NTSC-U/C)";
    c.title_pal = "Ratchet & Clank 3 (PAL)";
    c.title_jp = "Ratchet & Clank: Up Your Arsenal (NTSC-J)";
    c.image_us = "";
    c.image_pal = "";
    c.image_jp = "";
    c.mission_subtitle_prefix = "Map: ";
    c.player_show_codename = false;
    c.player_show_host_prefix = true;
    c.player_show_cell = false;
    c.player_show_rank = false;
    c.player_show_full_rank = false;
    c.player_show_platform = true;
    for (const auto& f : kDefaultUyaDiscordFields)
        c.fields.push_back({f.id, f.label, f.enabled, f.is_inline});
    return c;
}

ServerConfig::DiscordCardConfig ServerConfig::default_module_discord_card_config(std::string_view game_id) {
    if (game_id == "rcuya") return default_uya_discord_card_config();
    if (game_id == "reobf1" || game_id == "reobf2") {
        DiscordCardConfig c;
        const bool is_f2 = (game_id == "reobf2");
        c.bot_username = "UmbrellaNet";
        c.title_us = is_f2 ? "Resident Evil Outbreak File #2 (NTSC-U/C)" : "Resident Evil Outbreak (NTSC-U/C)";
        c.title_pal = is_f2 ? "Resident Evil Outbreak File #2 (PAL)" : "Resident Evil Outbreak (PAL)";
        c.title_jp = is_f2 ? "Biohazard Outbreak File 2 (NTSC-J)" : "Biohazard Outbreak (NTSC-J)";
        c.mission_subtitle_prefix = "Scenario: ";
        c.host_prefix = "Host: ";
        c.player_show_codename = false;
        c.player_show_rank = false;
        for (const auto& f : kDefaultOutbreakDiscordFields)
            c.fields.push_back({f.id, f.label, f.enabled, f.is_inline});
        return c;
    }
    return default_discord_card_config();
}

std::map<std::int32_t, std::set<std::string>> ServerConfig::default_sfos_region_fixes() {
    return {
        {OmegaServer::kLocationExperimental, {"tokyo_hazmat", "carthage3_swat", "ukraine_ivankov", "audio_dialogue"}},
    };
}

std::string format_discord_card_config(const ServerConfig::DiscordCardConfig& card) {
    std::ostringstream out;
    auto kv = [&](std::string_view k, std::string_view v) {
        out << k << '=' << pct_encode(v) << ';';
    };
    auto kb = [&](std::string_view k, bool v) {
        out << k << '=' << (v ? '1' : '0') << ';';
    };
    kv("bot_username", card.bot_username);
    kv("title_us", card.title_us);
    kv("title_pal", card.title_pal);
    kv("title_jp", card.title_jp);
    kv("image_us", card.image_us);
    kv("image_pal", card.image_pal);
    kv("image_jp", card.image_jp);
    kv("logo_url", card.logo_url);
    kb("show_title_region", card.show_title_region);
    kb("show_title_status_prefix", card.show_title_status_prefix);
    kb("always_green_border", card.always_green_border);
    kb("show_mission_subtitle", card.show_mission_subtitle);
    kb("show_top_logo", card.show_top_logo);
    kv("mission_subtitle_prefix", card.mission_subtitle_prefix);
    kv("thumbnail_mode", card.thumbnail_mode);
    kb("show_timestamp", card.show_timestamp);
    kb("show_runtime_on_end", card.show_runtime_on_end);
    kb("grid_lock", card.grid_lock);
    kb("render_card_image", card.render_card_image);
    out << "cover_w=" << card.cover_w << ";cover_h=" << card.cover_h
        << ";logo_w=" << card.logo_w << ";logo_h=" << card.logo_h << ';';
    kv("free_layout", card.free_layout);
    kv("section_order", card.section_order);
    kv("status_open", card.status_open);
    kv("status_full", card.status_full);
    kv("status_in_progress", card.status_in_progress);
    kv("status_ended", card.status_ended);
    kv("rank_separator", card.rank_separator);
    kv("host_prefix", card.host_prefix);
    kb("player_show_codename", card.player_show_codename);
    kb("player_show_host_prefix", card.player_show_host_prefix);
    kb("player_show_cell", card.player_show_cell);
    kb("player_show_rank", card.player_show_rank);
    kb("player_show_full_rank", card.player_show_full_rank);
    kb("player_show_platform", card.player_show_platform);
    kb("player_show_kd", card.player_show_kd);
    kb("player_show_accuracy", card.player_show_accuracy);
    kb("player_show_deltas", card.player_show_deltas);
    kv("icon_ps2", card.icon_ps2);
    kv("icon_pcsx2", card.icon_pcsx2);
    kv("icon_ps3", card.icon_ps3);
    kv("icon_pc", card.icon_pc);
    kv("icon_linux", card.icon_linux);
    kv("icon_macos", card.icon_macos);
    kv("icon_xbox", card.icon_xbox);
    kv("icon_ps5", card.icon_ps5);
    kv("icon_ps4", card.icon_ps4);
    kv("icon_vita", card.icon_vita);
    kv("icon_switch", card.icon_switch);
    kv("icon_switch2", card.icon_switch2);
    kv("icon_img_ps2", card.icon_img_ps2);
    kv("icon_img_pcsx2", card.icon_img_pcsx2);
    kv("icon_img_ps3", card.icon_img_ps3);
    kv("icon_img_pc", card.icon_img_pc);
    kv("icon_img_linux", card.icon_img_linux);
    kv("icon_img_macos", card.icon_img_macos);
    kv("icon_img_xbox", card.icon_img_xbox);
    kv("icon_img_ps5", card.icon_img_ps5);
    kv("icon_img_ps4", card.icon_img_ps4);
    kv("icon_img_vita", card.icon_img_vita);
    kv("icon_img_switch", card.icon_img_switch);
    kv("icon_img_switch2", card.icon_img_switch2);
    for (const auto& ep : card.extra_platforms) {
        if (ep.id.empty()) continue;
        out << "plat=" << pct_encode(ep.id) << ':' << pct_encode(ep.label) << ':'
            << pct_encode(ep.icon) << ':' << pct_encode(ep.icon_img) << ';';
    }
    for (const auto& f : card.fields) {
        if (default_discord_field_label(f.id).empty() &&
            default_module_discord_field_label("rcuya", f.id).empty() &&
            default_module_discord_field_label("reobf1", f.id).empty()) continue;
        out << "field=" << pct_encode(f.id) << ':' << (f.enabled ? '1' : '0') << ':'
            << (f.is_inline ? '1' : '0') << ':' << pct_encode(f.label) << ';';
    }
    return out.str();
}

bool parse_module_discord_card_config(std::string_view game_id, std::string_view text,
                                      ServerConfig::DiscordCardConfig& out) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\n' || text.front() == '\r'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\n' || text.back() == '\r'))
        text.remove_suffix(1);
    if (text.empty() || text.size() > 65536) return false;
    ServerConfig::DiscordCardConfig parsed = ServerConfig::default_module_discord_card_config(game_id);
    std::vector<ServerConfig::DiscordCardField> fields;
    std::set<std::string> seen_fields;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find_first_of(";\n\r", pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view item = text.substr(pos, end - pos);
        pos = end + 1;
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
        if (item.empty()) continue;
        const std::size_t eq = item.find('=');
        if (eq == std::string_view::npos) return false;
        const std::string_view key = item.substr(0, eq);
        const std::string_view val = item.substr(eq + 1);
        auto set_str = [&](std::string& dst, std::size_t max_len) -> bool {
            std::string dec;
            if (!pct_decode(val, dec) || dec.size() > max_len) return false;
            dst = std::move(dec);
            return true;
        };
        auto set_bool = [&](bool& dst) -> bool {
            if (val != "0" && val != "1") return false;
            dst = (val == "1");
            return true;
        };
        if (key == "bot_username") { if (!set_str(parsed.bot_username, 80)) return false; }
        else if (key == "title_us") { if (!set_str(parsed.title_us, 120) || parsed.title_us.empty()) return false; }
        else if (key == "title_pal") { if (!set_str(parsed.title_pal, 120) || parsed.title_pal.empty()) return false; }
        else if (key == "title_jp") { if (!set_str(parsed.title_jp, 120) || parsed.title_jp.empty()) return false; }
        else if (key == "image_us") { if (!set_str(parsed.image_us, 12288)) return false; }
        else if (key == "image_pal") { if (!set_str(parsed.image_pal, 12288)) return false; }
        else if (key == "image_jp") { if (!set_str(parsed.image_jp, 12288)) return false; }
        else if (key == "logo_url") { if (!set_str(parsed.logo_url, 12288)) return false; }
        else if (key == "show_title_region") { if (!set_bool(parsed.show_title_region)) return false; }
        else if (key == "show_title_status_prefix") { if (!set_bool(parsed.show_title_status_prefix)) return false; }
        else if (key == "always_green_border") { if (!set_bool(parsed.always_green_border)) return false; }
        else if (key == "show_mission_subtitle") { if (!set_bool(parsed.show_mission_subtitle)) return false; }
        else if (key == "show_top_logo") { if (!set_bool(parsed.show_top_logo)) return false; }
        else if (key == "mission_subtitle_prefix") { if (!set_str(parsed.mission_subtitle_prefix, 64)) return false; }
        else if (key == "thumbnail_mode") {
            if (!set_str(parsed.thumbnail_mode, 32)) return false;
            if (parsed.thumbnail_mode == "split_logo" || parsed.thumbnail_mode == "bottom_right")
                parsed.thumbnail_mode = "right_bottom";
            if (parsed.thumbnail_mode != "right_bottom" && parsed.thumbnail_mode != "right_both" &&
                parsed.thumbnail_mode != "right" && parsed.thumbnail_mode != "logo_only" &&
                parsed.thumbnail_mode != "logo_top_cover_bottom" && parsed.thumbnail_mode != "bottom" &&
                parsed.thumbnail_mode != "none")
                return false;
        }
        else if (key == "show_timestamp") { if (!set_bool(parsed.show_timestamp)) return false; }
        else if (key == "show_runtime_on_end") { if (!set_bool(parsed.show_runtime_on_end)) return false; }
        else if (key == "grid_lock") { if (!set_bool(parsed.grid_lock)) return false; }
        else if (key == "render_card_image") { if (!set_bool(parsed.render_card_image)) return false; }
        else if (key == "cover_w") { parsed.cover_w = std::clamp(std::atoi(std::string(val).c_str()), 40, 360); }
        else if (key == "cover_h") { parsed.cover_h = std::clamp(std::atoi(std::string(val).c_str()), 40, 480); }
        else if (key == "logo_w") { parsed.logo_w = std::clamp(std::atoi(std::string(val).c_str()), 40, 320); }
        else if (key == "logo_h") { parsed.logo_h = std::clamp(std::atoi(std::string(val).c_str()), 24, 240); }
        else if (key == "free_layout") { if (!set_str(parsed.free_layout, 4096)) return false; }
        else if (key == "section_order") {
            if (!set_str(parsed.section_order, 32) || !valid_section_order(parsed.section_order)) return false;
        }
        else if (key == "status_open") { if (!set_str(parsed.status_open, 80) || parsed.status_open.empty()) return false; }
        else if (key == "status_full") { if (!set_str(parsed.status_full, 80) || parsed.status_full.empty()) return false; }
        else if (key == "status_in_progress") { if (!set_str(parsed.status_in_progress, 80) || parsed.status_in_progress.empty()) return false; }
        else if (key == "status_ended") { if (!set_str(parsed.status_ended, 80) || parsed.status_ended.empty()) return false; }
        else if (key == "rank_separator") { if (!set_str(parsed.rank_separator, 16)) return false; }
        else if (key == "host_prefix") { if (!set_str(parsed.host_prefix, 32)) return false; }
        else if (key == "player_show_codename") { if (!set_bool(parsed.player_show_codename)) return false; }
        else if (key == "player_show_host_prefix") { if (!set_bool(parsed.player_show_host_prefix)) return false; }
        else if (key == "player_show_cell") { if (!set_bool(parsed.player_show_cell)) return false; }
        else if (key == "player_show_rank") { if (!set_bool(parsed.player_show_rank)) return false; }
        else if (key == "player_show_full_rank") { if (!set_bool(parsed.player_show_full_rank)) return false; }
        else if (key == "player_show_platform") { if (!set_bool(parsed.player_show_platform)) return false; }
        else if (key == "player_show_kd") { if (!set_bool(parsed.player_show_kd)) return false; }
        else if (key == "player_show_accuracy") { if (!set_bool(parsed.player_show_accuracy)) return false; }
        else if (key == "player_show_deltas") { if (!set_bool(parsed.player_show_deltas)) return false; }
        else if (key == "icon_ps2") { if (!set_str(parsed.icon_ps2, 160)) return false; }
        else if (key == "icon_pcsx2") { if (!set_str(parsed.icon_pcsx2, 160)) return false; }
        else if (key == "icon_ps3") { if (!set_str(parsed.icon_ps3, 160)) return false; }
        else if (key == "icon_pc") { if (!set_str(parsed.icon_pc, 160)) return false; }
        else if (key == "icon_linux") { if (!set_str(parsed.icon_linux, 160)) return false; }
        else if (key == "icon_macos") { if (!set_str(parsed.icon_macos, 160)) return false; }
        else if (key == "icon_xbox") { if (!set_str(parsed.icon_xbox, 160)) return false; }
        else if (key == "icon_ps5") { if (!set_str(parsed.icon_ps5, 160)) return false; }
        else if (key == "icon_ps4") { if (!set_str(parsed.icon_ps4, 160)) return false; }
        else if (key == "icon_vita") { if (!set_str(parsed.icon_vita, 160)) return false; }
        else if (key == "icon_switch") { if (!set_str(parsed.icon_switch, 160)) return false; }
        else if (key == "icon_switch2") { if (!set_str(parsed.icon_switch2, 160)) return false; }
        else if (key == "icon_img_ps2") { if (!set_str(parsed.icon_img_ps2, 6144)) return false; }
        else if (key == "icon_img_pcsx2") { if (!set_str(parsed.icon_img_pcsx2, 6144)) return false; }
        else if (key == "icon_img_ps3") { if (!set_str(parsed.icon_img_ps3, 6144)) return false; }
        else if (key == "icon_img_pc") { if (!set_str(parsed.icon_img_pc, 6144)) return false; }
        else if (key == "icon_img_linux") { if (!set_str(parsed.icon_img_linux, 6144)) return false; }
        else if (key == "icon_img_macos") { if (!set_str(parsed.icon_img_macos, 6144)) return false; }
        else if (key == "icon_img_xbox") { if (!set_str(parsed.icon_img_xbox, 6144)) return false; }
        else if (key == "icon_img_ps5") { if (!set_str(parsed.icon_img_ps5, 6144)) return false; }
        else if (key == "icon_img_ps4") { if (!set_str(parsed.icon_img_ps4, 6144)) return false; }
        else if (key == "icon_img_vita") { if (!set_str(parsed.icon_img_vita, 6144)) return false; }
        else if (key == "icon_img_switch") { if (!set_str(parsed.icon_img_switch, 6144)) return false; }
        else if (key == "icon_img_switch2") { if (!set_str(parsed.icon_img_switch2, 6144)) return false; }
        else if (key == "plat") {
            const std::size_t c1 = val.find(':');
            if (c1 == std::string_view::npos) return false;
            const std::size_t c2 = val.find(':', c1 + 1);
            if (c2 == std::string_view::npos) return false;
            const std::size_t c3 = val.find(':', c2 + 1);
            if (c3 == std::string_view::npos) return false;
            ServerConfig::DiscordPlatformEntry ep;
            if (!pct_decode(val.substr(0, c1), ep.id) || ep.id.empty() || ep.id.size() > 32) return false;
            if (!pct_decode(val.substr(c1 + 1, c2 - c1 - 1), ep.label) || ep.label.size() > 48) return false;
            if (!pct_decode(val.substr(c2 + 1, c3 - c2 - 1), ep.icon) || ep.icon.size() > 160) return false;
            if (!pct_decode(val.substr(c3 + 1), ep.icon_img) || ep.icon_img.size() > 6144) return false;
            if (ep.label.empty()) ep.label = ep.id;
            if (parsed.extra_platforms.size() < 24) parsed.extra_platforms.push_back(std::move(ep));
        }
        else if (key == "field") {
            const std::size_t c1 = val.find(':');
            if (c1 == std::string_view::npos) return false;
            const std::size_t c2 = val.find(':', c1 + 1);
            if (c2 == std::string_view::npos) return false;
            const std::size_t c3 = val.find(':', c2 + 1);
            if (c3 == std::string_view::npos) return false;
            std::string fid, flabel;
            if (!pct_decode(val.substr(0, c1), fid)) return false;
            const std::string_view def_label = default_module_discord_field_label(game_id, fid);
            if (def_label.empty() || seen_fields.count(fid)) return false;
            const std::string_view en_str = val.substr(c1 + 1, c2 - c1 - 1);
            const std::string_view in_str = val.substr(c2 + 1, c3 - c2 - 1);
            if ((en_str != "0" && en_str != "1") || (in_str != "0" && in_str != "1")) return false;
            if (!pct_decode(val.substr(c3 + 1), flabel) || flabel.size() > 64) return false;
            if (flabel.empty()) flabel = std::string(def_label);
            seen_fields.insert(fid);
            fields.push_back({std::move(fid), std::move(flabel), en_str == "1", in_str == "1"});
        } else {
            return false;
        }
    }
    const auto def_card = ServerConfig::default_module_discord_card_config(game_id);
    for (const auto& def : def_card.fields) {
        if (!seen_fields.count(def.id)) {
            if (def.id == "agency_cell") {
                auto it = std::find_if(fields.begin(), fields.end(), [](const auto& f) { return f.id == "roster"; });
                fields.insert(it, {def.id, def.label, def.enabled, def.is_inline});
            } else {
                fields.push_back({def.id, def.label, def.enabled, def.is_inline});
            }
        }
    }
    parsed.fields = std::move(fields);
    out = std::move(parsed);
    return true;
}

bool parse_discord_card_config(std::string_view text, ServerConfig::DiscordCardConfig& out) {
    return parse_module_discord_card_config("sfos", text, out);
}

std::vector<ServerConfig::GameModuleConfig> ServerConfig::default_game_modules() {
    return games::builtin_game_modules();
}

std::string format_game_modules_config(const std::vector<ServerConfig::GameModuleConfig>& modules) {
    std::ostringstream out;
    for (const auto& m : modules) {
        if (m.id.empty()) continue;
        std::string apps;
        for (std::size_t i = 0; i < m.app_ids.size(); ++i) {
            if (i > 0) apps.push_back(',');
            apps += std::to_string(m.app_ids[i]);
        }
        out << "mod=" << pct_encode(m.id) << ':' << pct_encode(m.name) << ':'
            << pct_encode(m.platform_family) << ':' << pct_encode(m.status) << ':'
            << pct_encode(m.pool_mode) << ':' << pct_encode(m.pool_endpoint) << ':'
            << (m.separate_users ? '1' : '0') << ':' << pct_encode(apps) << ':'
            << pct_encode(m.regions_label) << ':' << pct_encode(m.cover_url) << ':'
            << pct_encode(m.discord_webhook_url) << ':' << pct_encode(m.supported_fields) << ';';
    }
    return out.str();
}

bool parse_game_modules_config(std::string_view text, std::vector<ServerConfig::GameModuleConfig>& out) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\n' || text.front() == '\r'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\n' || text.back() == '\r'))
        text.remove_suffix(1);
    if (text.empty()) {
        out = ServerConfig::default_game_modules();
        return true;
    }
    if (text.size() > 65536) return false;
    std::vector<ServerConfig::GameModuleConfig> parsed;
    std::set<std::string> seen;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find_first_of(";\n\r", pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view item = text.substr(pos, end - pos);
        pos = end + 1;
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
        if (item.empty()) continue;
        if (item.rfind("mod=", 0) != 0) return false;
        std::string_view val = item.substr(4);
        std::vector<std::string_view> parts;
        std::size_t p = 0;
        while (parts.size() < 11) {
            const std::size_t c = val.find(':', p);
            if (c == std::string_view::npos) break;
            parts.push_back(val.substr(p, c - p));
            p = c + 1;
        }
        parts.push_back(val.substr(p));
        if (parts.size() < 12) return false;
        ServerConfig::GameModuleConfig m;
        std::string apps_str;
        if (!pct_decode(parts[0], m.id) || m.id.empty() || seen.count(m.id)) return false;
        if (!pct_decode(parts[1], m.name) || m.name.empty()) return false;
        if (!pct_decode(parts[2], m.platform_family)) return false;
        if (!pct_decode(parts[3], m.status)) return false;
        if (m.status != "online" && m.status != "maintenance" && m.status != "disabled") m.status = "online";
        if (!pct_decode(parts[4], m.pool_mode)) return false;
        if (m.pool_mode != "local" && m.pool_mode != "remote") m.pool_mode = "local";
        if (!pct_decode(parts[5], m.pool_endpoint)) return false;
        m.separate_users = (parts[6] != "0");
        if (!pct_decode(parts[7], apps_str)) return false;
        if (!pct_decode(parts[8], m.regions_label)) return false;
        if (!pct_decode(parts[9], m.cover_url)) return false;
        if (!pct_decode(parts[10], m.discord_webhook_url)) return false;
        if (!pct_decode(parts[11], m.supported_fields)) return false;
        std::size_t ap = 0;
        while (ap < apps_str.size()) {
            const std::size_t comma = apps_str.find(',', ap);
            const std::string tok = apps_str.substr(ap, comma == std::string::npos ? std::string::npos : comma - ap);
            const int aid = std::atoi(tok.c_str());
            if (aid > 0) m.app_ids.push_back(aid);
            if (comma == std::string::npos) break;
            ap = comma + 1;
        }
        seen.insert(m.id);
        parsed.push_back(std::move(m));
    }
    for (const auto& def : ServerConfig::default_game_modules()) {
        if (!seen.count(def.id)) {
            parsed.push_back(def);
        } else if (def.id == "rcuya") {
            auto old = std::find_if(parsed.begin(), parsed.end(), [&](const auto& m) { return m.id == def.id; });
            // Older policy files saved the entire built-in registry alongside unrelated admin changes.
            if (old->app_ids.size() == 1 && old->app_ids.front() == games::kRcuyaNtscAppId &&
                old->regions_label == "NTSC/PAL (10684)" &&
                std::none_of(parsed.begin(), parsed.end(), [](const auto& m) {
                    return std::find(m.app_ids.begin(), m.app_ids.end(), games::kRcuyaPalAppId) != m.app_ids.end();
                })) {
                old->app_ids = def.app_ids;
                old->regions_label = def.regions_label;
            }
        }
    }
    out = std::move(parsed);
    return true;
}

std::map<std::string, std::string> parse_server_config(std::string_view text, ServerConfig& cfg) {
    std::map<std::string, std::string> extra;
    std::istringstream in{std::string(text)};
    std::string line;
    int number = 0;
    while (std::getline(in, line)) {
        ++number;
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        const std::size_t eq = t.find('=');
        if (eq == std::string::npos) throw std::runtime_error("server config line " + std::to_string(number) + ": no '='");
        const std::string key = trim(t.substr(0, eq));
        const std::string value = trim(t.substr(eq + 1));
        auto bad = [&] { return std::runtime_error("server config line " + std::to_string(number) + ": bad " + key); };
        if (key == "allow_cheats") {
            if (!flag_word(value, cfg.allow_cheats)) throw bad();
        } else if (key == "server_name") {
            cfg.server_name = value;
        } else if (key == "admin_token") {
            cfg.admin_token = value;
        } else if (key == "player_registration_enabled") {
            if (value != "0" && value != "1") throw bad();
            cfg.player_registration_enabled = value == "1";
        } else if (key == "public_ip") {
            cfg.public_ip = value;
        } else if (key == "port") {
            const int p = std::atoi(value.c_str());
            if (p <= 0 || p > 65535) throw bad();
            cfg.port = static_cast<std::uint16_t>(p);
        } else if (key == "port_behind_tls") {
            if (!flag_word(value, cfg.port_behind_tls)) throw bad();
        } else if (key == "port_public") {
            const int p = std::atoi(value.c_str());
            if (p <= 0 || p > 65535) throw bad();
            cfg.port_public = static_cast<std::uint16_t>(p);
        } else if (key == "max_players") {
            const int n = std::atoi(value.c_str());
            if (n < 2 || n > 4) throw bad();
            cfg.max_players = n;
        } else if (key == "mod_policy") {
            const auto policy = parse_mod_policy(value);
            if (!policy) throw bad();
            cfg.mod_policy = *policy;
        } else if (key == "max_conns_per_ip" || key == "message_rate" || key == "message_burst" ||
                   key == "login_failures" || key == "registrations_per_hour" || key == "login_attempts_per_ip" ||
                   key == "login_attempts_per_account" || key == "chat_per_minute" || key == "chat_burst" ||
                   key == "chat_per_minute_ip" || key == "chat_flood_kick" || key == "flood_block_after") {
            char* end = nullptr;
            const long n = std::strtol(value.c_str(), &end, 10);
            if (value.empty() || *end || n < 0 || n > 1000000) throw bad();
            (key == "max_conns_per_ip"             ? cfg.max_conns_per_ip
             : key == "message_rate"               ? cfg.message_rate
             : key == "message_burst"              ? cfg.message_burst
             : key == "login_failures"             ? cfg.login_failures
             : key == "login_attempts_per_ip"      ? cfg.login_attempts_per_ip
             : key == "login_attempts_per_account" ? cfg.login_attempts_per_account
             : key == "chat_per_minute"            ? cfg.chat_per_minute
             : key == "chat_burst"                 ? cfg.chat_burst
             : key == "chat_per_minute_ip"         ? cfg.chat_per_minute_ip
             : key == "chat_flood_kick"            ? cfg.chat_flood_kick
             : key == "flood_block_after"          ? cfg.flood_block_after
                                                   : cfg.registrations_per_hour) = static_cast<int>(n);
        } else if (key == "login_window" || key == "login_lockout" || key == "flood_window" || key == "flood_block") {
            const auto seconds = parse_ban_duration(value);  // "600", "10m", "1h" ...
            if (!seconds || *seconds == kBanForever) throw bad();
            (key == "login_window"    ? cfg.login_window
             : key == "login_lockout" ? cfg.login_lockout
             : key == "flood_window"  ? cfg.flood_window
                                      : cfg.flood_block) = *seconds;
        } else if (key == "max_results") {
            char* end = nullptr;
            const unsigned long long n = std::strtoull(value.c_str(), &end, 10);
            if (value.empty() || *end || n == 0 || n > 100000) throw bad();
            cfg.max_results = static_cast<std::size_t>(n);
        } else if (key == "relay_port" || key == "relay_max_endpoints" || key == "relay_packet_rate" ||
                   key == "relay_byte_rate") {
            char* end = nullptr;
            const long n = std::strtol(value.c_str(), &end, 10);
            const long top = key == "relay_port" ? 65535 : key == "relay_max_endpoints" ? 100000 : 100000000;
            if (value.empty() || *end || n < 0 || n > top) throw bad();
            if (key == "relay_port")
                cfg.relay_port = static_cast<std::uint16_t>(n);
            else if (key == "relay_max_endpoints")
                cfg.relay_max_endpoints = static_cast<std::size_t>(n);
            else
                (key == "relay_packet_rate" ? cfg.relay_packet_rate : cfg.relay_byte_rate) = static_cast<int>(n);
        } else if (key == "sfco_port") {
            if (value == "off" || value == "-1") {
                cfg.sfco_port = 0;
                extra[key] = "-1";
            } else if (value == "any" || value == "0") {
                cfg.sfco_port = 0;
                extra[key] = "0";
            } else {
                char* end = nullptr;
                const long n = std::strtol(value.c_str(), &end, 10);
                if (value.empty() || *end || n < 1 || n > 65535) throw bad();
                cfg.sfco_port = static_cast<std::uint16_t>(n);
                extra[key] = value;
            }
        } else if (key == "uya_dme_port" || key == "uya_dme_udp_base" || key == "p2p_relay_udp_base" ||
                   key == "sfco_http_port" || key == "sfco_https_port" || key == "sfco_dme_port" ||
                   key == "sfco_dme_udp_base") {
            char* end = nullptr;
            const long n = std::strtol(value.c_str(), &end, 10);
            if (value.empty() || *end || n < 0 || n > 65535) throw bad();
            const auto port_val = static_cast<std::uint16_t>(n);
            if (key == "p2p_relay_udp_base") cfg.p2p_relay_udp_base = port_val;
            else if (key == "uya_dme_port") cfg.uya_dme_port = port_val;
            else if (key == "uya_dme_udp_base") cfg.uya_dme_udp_base = port_val;
            else if (key == "sfco_http_port") { cfg.sfco_start_port = port_val; extra[key] = value; }
            else if (key == "sfco_https_port") { cfg.sfco_https_port = port_val; extra[key] = value; }
            else if (key == "sfco_dme_port") { cfg.sfco_dme_port = port_val; extra[key] = value; }
            else cfg.sfco_dme_udp_base = port_val;
        } else if (key == "p2p_relay_mode") {
            if (value != "experimental" && value != "auto" && value != "always" && value != "off") throw bad();
            cfg.p2p_relay_mode = value;
        } else if (key == "worker_isolation") {
            if (value == "1" || value == "true" || value == "on") cfg.worker_isolation = true;
            else if (value == "0" || value == "false" || value == "off") cfg.worker_isolation = false;
            else throw bad();
            extra[key] = value;
        } else if (key == "sfos_region_ports") {
            cfg.sfos_region_ports.clear();
            std::size_t p = 0;
            while (p < value.size()) {
                const std::size_t end = value.find_first_of(",; \t", p);
                const std::string tok = value.substr(p, end == std::string::npos ? std::string::npos : end - p);
                if (!tok.empty()) {
                    const std::size_t colon = tok.find(':');
                    if (colon == std::string::npos || colon == 0 || colon + 1 >= tok.size()) throw bad();
                    const std::string s_rid = tok.substr(0, colon);
                    const std::string s_port = tok.substr(colon + 1);
                    char* e1 = nullptr;
                    char* e2 = nullptr;
                    const long rid = std::strtol(s_rid.c_str(), &e1, 10);
                    const long rport = std::strtol(s_port.c_str(), &e2, 10);
                    if (*e1 || *e2 || rid < 1 || rid > 7 || rport < 1 || rport > 65535) throw bad();
                    cfg.sfos_region_ports[static_cast<std::int32_t>(rid)] = static_cast<std::uint16_t>(rport);
                }
                if (end == std::string::npos) break;
                p = end + 1;
            }
        } else if (key == "sfos_region_port_ports") {
            cfg.sfos_region_port_ports.clear();
            std::size_t p = 0;
            while (p < value.size()) {
                const std::size_t end = value.find_first_of(",; \t", p);
                const std::string tok = value.substr(p, end == std::string::npos ? std::string::npos : end - p);
                if (!tok.empty()) {
                    const std::size_t colon = tok.find(':');
                    if (colon == std::string::npos || colon == 0 || colon + 1 >= tok.size()) throw bad();
                    const std::string s_rid = tok.substr(0, colon);
                    const std::string s_port = tok.substr(colon + 1);
                    char* e1 = nullptr;
                    char* e2 = nullptr;
                    const long rid = std::strtol(s_rid.c_str(), &e1, 10);
                    const long rport = std::strtol(s_port.c_str(), &e2, 10);
                    if (*e1 || *e2 || rid < 1 || rid > 7 || rport < 1 || rport > 65535) throw bad();
                    cfg.sfos_region_port_ports[static_cast<std::int32_t>(rid)] = static_cast<std::uint16_t>(rport);
                }
                if (end == std::string::npos) break;
                p = end + 1;
            }
        } else if (key == "handoff_file") {
            cfg.handoff_path = value;
        } else if (key == "relay_idle") {
            const auto seconds = parse_ban_duration(value);
            if (!seconds || *seconds == kBanForever) throw bad();
            cfg.relay_idle = *seconds;
        } else if (key == "chat_filter") {
            if (!flag_word(value, cfg.chat_filter)) throw bad();
        } else if (key == "discord_webhook") {
            if (!value.empty() && !valid_discord_webhook_url(value)) throw bad();
            cfg.discord_webhook_url = value;
        } else if (key == "discord_card") {
            if (!value.empty() && !parse_discord_card_config(value, cfg.discord_card)) throw bad();
        } else if (key == "outbreak_f1_motd") {
            if (!value.empty()) cfg.outbreak_f1_motd = value;
        } else if (key == "outbreak_f2_motd") {
            if (!value.empty()) cfg.outbreak_f2_motd = value;
        } else if (key == "umbrellanet_http_port" || key == "umbrellanet_https_port" ||
                   key == "umbrellanet_app01_port" || key == "umbrellanet_snap_port" ||
                   key == "umbrellanet_f1_lbs_port" || key == "umbrellanet_f1_gs_port" ||
                   key == "umbrellanet_f2_lbs_port" || key == "umbrellanet_f2_gs_port") {
            char* end = nullptr;
            const unsigned long pv = std::strtoul(value.c_str(), &end, 10);
            if (value.empty() || *end || pv > 65535ul) throw bad();
            const std::uint16_t port_v = static_cast<std::uint16_t>(pv);
            if (key == "umbrellanet_http_port") { cfg.umbrellanet_http_port = port_v; extra[key] = value; }
            else if (key == "umbrellanet_https_port") cfg.umbrellanet_https_port = port_v;
            else if (key == "umbrellanet_app01_port") cfg.umbrellanet_app01_port = port_v;
            else if (key == "umbrellanet_snap_port") cfg.umbrellanet_snap_port = port_v;
            else if (key == "umbrellanet_f1_lbs_port") cfg.umbrellanet_f1_lbs_port = port_v;
            else if (key == "umbrellanet_f1_gs_port") cfg.umbrellanet_f1_gs_port = port_v;
            else if (key == "umbrellanet_f2_lbs_port") cfg.umbrellanet_f2_lbs_port = port_v;
            else if (key == "umbrellanet_f2_gs_port") cfg.umbrellanet_f2_gs_port = port_v;
        } else if (key == "umbrellanet_tls_cert") {
            cfg.umbrellanet_tls_cert = value;
        } else if (key == "umbrellanet_tls_key") {
            cfg.umbrellanet_tls_key = value;
        } else if (key == "umbrellanet_state_file") {
            cfg.umbrellanet_state_file = value;
        } else if (key == "umbrellanet_rankings_file") {
            cfg.umbrellanet_rankings_file = value;
        } else if (key == "umbrellanet_f1_patch_file") {
            cfg.umbrellanet_f1_patch_file = value;
        } else if (key == "umbrellanet_admin_token") {
            cfg.umbrellanet_admin_token = value;
        } else if (key == "umbrellanet_verbose_wire_log") {
            if (!flag_word(value, cfg.umbrellanet_verbose_wire_log)) throw bad();
        } else if (key == "log_max_bytes" || key == "log_keep") {
            char* end = nullptr;
            const unsigned long long n = std::strtoull(value.c_str(), &end, 10);
            if (value.empty() || *end || n > (key == "log_keep" ? 100ull : (1ull << 40))) throw bad();
            extra[key] = value;
        } else if (key == "accounts" || key == "log" || key == "bind" || key == "pbkdf2_iterations" ||
                   key == "policy_file" || key == "stats_file" || key == "backups" || key == "backup_interval" ||
                   key == "postgres_service" || key == "postgres_shared" || key == "server_role" ||
                   key == "log_format" || key == "social_file" || key == "chat_filter_words" || key == "password_threads" ||
                   key == "original_port" || key == "uya_backend_mas_port" || key == "uya_backend_mls_port" ||
                   key == "uya_lobby_port" ||
                   // 134on5 (ONLINE.md §8.7): the RT security key and the DNS responder, read by omega_server_main
                   key == "original_rt_key" || key == "original_rt_elf" || key == "original_rt_encrypt_replies" ||
                   key == "sfco_rt_key" || key == "sfco_rt_elf" || key == "sfls_rt_key" || key == "sfls_rt_elf" ||
                   key == "sfdm_rt_key" || key == "sfdm_http_port" ||
                   key == "sfco_missions_file" || key == "sfls_missions_file" ||
                   key == "dns_port" || key == "dns_ip" || key == "dns_dnas_ip" || key == "dns_upstream" || key == "dns_names" ||
                   key == "nat_port" ||
                   // 134web1 (ONLINE_DEPLOY.md §14): the web admin page, read by omega_server_main
                   // (web_admin_config, online_web_admin.hpp)
                   key == "web_admin" || key == "web_port" || key == "web_bind" || key == "web_session_idle" || key == "web_api_only" ||
                   key == "player_web" || key == "player_web_port" || key == "player_web_bind" || key == "player_web_api_only" ||
                   key == "dnas_control") {
            extra[key] = value;
        } else {
            throw std::runtime_error("server config line " + std::to_string(number) + ": unknown key " + key);
        }
    }
    return extra;
}

std::optional<std::string> parse_sfco_np_ticket_online_id(std::span<const std::uint8_t> ticket) {
    if (ticket.size() < 12 || ticket.size() > 4096) return std::nullopt;
    auto u16_be = [&](std::size_t off) -> std::uint16_t {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(ticket[off]) << 8) | ticket[off + 1]);
    };
    auto u32_be = [&](std::size_t off) -> std::uint32_t {
        return (static_cast<std::uint32_t>(ticket[off]) << 24) |
               (static_cast<std::uint32_t>(ticket[off + 1]) << 16) |
               (static_cast<std::uint32_t>(ticket[off + 2]) << 8) |
               static_cast<std::uint32_t>(ticket[off + 3]);
    };
    const std::uint8_t major = (ticket[0] >= 0x10) ? static_cast<std::uint8_t>(ticket[0] >> 4) : ticket[0];
    const std::uint16_t first_sec = u16_be(8);
    if (major != 2 && major != 3 && first_sec != 0x3000u) return std::nullopt;
    const std::uint32_t total_body = u32_be(4);
    if (total_body < 4 || total_body > ticket.size()) return std::nullopt;
    const std::size_t limit = (8u + total_body <= ticket.size()) ? (8u + total_body) : ticket.size();
    std::optional<std::string> online_id;
    std::size_t off = 8;
    while (off < limit) {
        if (ticket[off] == 0) {
            for (std::size_t k = off; k < limit; ++k)
                if (ticket[k] != 0) return std::nullopt;
            break;
        }
        if (off + 4 > limit) return std::nullopt;
        const std::uint16_t sec_type = u16_be(off);
        const std::uint16_t sec_size = u16_be(off + 2);
        if ((sec_type & 0xF000u) != 0x3000u || off + 4 + sec_size > limit) return std::nullopt;
        if (sec_type == 0x3000u) {
            const std::size_t sec_end = off + 4 + sec_size;
            std::size_t p = off + 4;
            while (p < sec_end) {
                if (p + 4 > sec_end) return std::nullopt;
                const std::uint16_t ptype = u16_be(p);
                const std::uint16_t plen = u16_be(p + 2);
                if (p + 4 + plen > sec_end) return std::nullopt;
                if ((ptype == 0 && plen != 0) || (ptype == 1 && plen != 4) ||
                    ((ptype == 2 || ptype == 7) && plen != 8)) {
                    return std::nullopt;
                }
                if (ptype == 4 && !online_id) {
                    std::size_t n = 0;
                    while (n < plen && ticket[p + 4 + n] != 0) ++n;
                    std::string id(reinterpret_cast<const char*>(ticket.data() + p + 4), n);
                    auto safe_char = [](unsigned char ch) {
                        return std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.';
                    };
                    if (id.empty() || id.size() > kMaxAccountName || !AccountStore::valid_name(id) ||
                        !std::all_of(id.begin(), id.end(), [&](char ch) {
                            return safe_char(static_cast<unsigned char>(ch));
                        })) {
                        return std::nullopt;
                    }
                    online_id = std::move(id);
                }
                p += 4 + plen;
            }
        }
        off += 4 + sec_size;
    }
    return online_id;
}

// PPSSPP Core/HLE/sceOpenPSID.cpp always populates OpenPSID[6..15] with these exact 10 bytes.
constexpr std::array<std::uint8_t, 10> kPpssppOpenPsidTail = {
    0x93, 0xb0, 0xcc, 0x6e, 0xd1, 0x32, 0x27, 0x85, 0x0f, 0x9d};

bool is_ppsspp_open_psid(const std::array<std::uint8_t, 16>& psid) {
    return std::equal(kPpssppOpenPsidTail.begin(), kPpssppOpenPsidTail.end(), psid.begin() + 6);
}

std::string detect_passive_psp_platform(std::span<const std::uint8_t> ticket,
                                        const std::optional<std::array<std::uint8_t, 16>>& open_psid) {
    if (open_psid && is_ppsspp_open_psid(*open_psid)) return "ppsspp";
    if (ticket.size() >= 12 && ticket.size() <= 4096) {
        auto u16_be = [&](std::size_t off) -> std::uint16_t {
            return static_cast<std::uint16_t>((static_cast<std::uint16_t>(ticket[off]) << 8) | ticket[off + 1]);
        };
        auto u32_be = [&](std::size_t off) -> std::uint32_t {
            return (static_cast<std::uint32_t>(ticket[off]) << 24) |
                   (static_cast<std::uint32_t>(ticket[off + 1]) << 16) |
                   (static_cast<std::uint32_t>(ticket[off + 2]) << 8) |
                   static_cast<std::uint32_t>(ticket[off + 3]);
        };
        const std::uint32_t total_body = u32_be(4);
        const std::size_t limit = (total_body >= 4 && 8u + total_body <= ticket.size()) ? (8u + total_body) : ticket.size();
        bool has_sig_section = false;
        std::size_t off = 8;
        while (off + 4 <= limit && ticket[off] != 0) {
            const std::uint16_t sec_type = u16_be(off);
            const std::uint16_t sec_size = u16_be(off + 2);
            if ((sec_type & 0xF000u) != 0x3000u || off + 4 + sec_size > limit) break;
            if (sec_type == 0x3002u) {
                has_sig_section = true;
                for (std::size_t k = off + 4; k + 4 <= off + 4 + sec_size; ++k) {
                    if (std::memcmp(ticket.data() + k, "PSPC", 4) == 0 ||
                        std::memcmp(ticket.data() + k, "PSPL", 4) == 0) {
                        return "pspc";
                    }
                }
            }
            off += 4 + sec_size;
        }
        // PPSSPP sceNpAuth builds a 248-byte dummy ticket with no 0x3002 signature section and 36 trailing zeros.
        if (!open_psid && !has_sig_section && ticket.size() == 248 &&
            std::all_of(ticket.end() - 36, ticket.end(), [](std::uint8_t v) { return v == 0; })) {
            return "ppsspp";
        }
    }
    return {};
}

void parse_policy_file(std::string_view text, ServerConfig& cfg) {
    std::istringstream in{std::string(text)};
    std::string line;
    std::string* target = nullptr;
    std::string usage, privacy, uya_usage, discord_webhook, discord_card, uya_discord_card, game_modules_spec, sfos_regions_spec;
    std::map<std::string, std::string> extra_module_cards;
    bool has_uya_usage_section = false;
    bool has_uya_announcement_section = false;
    bool has_discord_section = false;
    bool has_discord_card_section = false;
    bool has_uya_discord_card_section = false;
    bool has_game_modules_section = false;
    bool has_sfos_regions_section = false;
    std::vector<std::string> announcements;
    std::vector<std::string> uya_announcements;
    std::uint32_t version = cfg.policy_version;
    bool any_section = false;
    auto append = [](std::string& s, const std::string& l) {
        if (!s.empty()) s += '\n';
        s += l;
    };
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string t = trim(line);
        if (t == "[usage]") {
            target = &usage, any_section = true;
        } else if (t == "[privacy]") {
            target = &privacy, any_section = true;
        } else if (t == "[announcement]") {
            announcements.emplace_back();
            target = &announcements.back(), any_section = true;
        } else if (t == "[uya_usage]" || t == "[uya_eula]") {
            target = &uya_usage, has_uya_usage_section = true, any_section = true;
        } else if (t == "[uya_announcement]") {
            uya_announcements.emplace_back();
            target = &uya_announcements.back(), has_uya_announcement_section = true, any_section = true;
        } else if (t == "[discord_webhook]") {
            target = &discord_webhook, has_discord_section = true, any_section = true;
        } else if (t == "[discord_card]") {
            target = &discord_card, has_discord_card_section = true, any_section = true;
        } else if (t == "[uya_discord_card]" || t == "[discord_card:rcuya]") {
            target = &uya_discord_card, has_uya_discord_card_section = true, any_section = true;
        } else if (t.rfind("[discord_card:", 0) == 0 && t.back() == ']' && t.size() > 15) {
            const std::string gid = t.substr(14, t.size() - 15);
            target = &extra_module_cards[gid], any_section = true;
        } else if (t == "[game_modules]") {
            target = &game_modules_spec, has_game_modules_section = true, any_section = true;
        } else if (t == "[sfos_regions]") {
            target = &sfos_regions_spec, has_sfos_regions_section = true, any_section = true;
        } else if (target) {
            append(*target, line);
        } else if (t.empty() || t[0] == '#') {
            continue;
        } else if (t.rfind("version=", 0) == 0) {
            const long v = std::strtol(t.c_str() + 8, nullptr, 10);
            if (v <= 0) throw std::runtime_error("policy file: bad version");
            version = static_cast<std::uint32_t>(v);
        } else {
            throw std::runtime_error("policy file: text before the first section: " + t);
        }
    }
    if (!any_section) throw std::runtime_error("policy file: no [usage] / [privacy] / [announcement] section");
    auto strip = [](std::string s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) s.pop_back();
        return s;
    };
    cfg.usage_policy = strip(usage);
    cfg.privacy_policy = strip(privacy);
    cfg.announcements.clear();
    for (auto& a : announcements)
        if (!strip(a).empty()) cfg.announcements.push_back(strip(a));
    if (has_uya_usage_section) cfg.uya_usage_policy = strip(uya_usage);
    if (has_uya_announcement_section) {
        cfg.uya_announcements.clear();
        for (auto& a : uya_announcements)
            if (!strip(a).empty()) cfg.uya_announcements.push_back(strip(a));
    }
    if (has_discord_section) {
        const std::string url = join_discord_webhook_list(parse_discord_webhook_list(strip(discord_webhook)));
        cfg.discord_webhook_url = url;
    }
    if (has_discord_card_section) {
        const std::string spec = trim(strip(discord_card));
        if (spec.empty()) cfg.discord_card = ServerConfig::default_discord_card_config();
        else {
            ServerConfig::DiscordCardConfig parsed;
            if (parse_discord_card_config(spec, parsed)) cfg.discord_card = std::move(parsed);
        }
    }
    if (has_uya_discord_card_section) {
        const std::string spec = trim(strip(uya_discord_card));
        if (spec.empty()) cfg.uya_discord_card = ServerConfig::default_uya_discord_card_config();
        else {
            ServerConfig::DiscordCardConfig parsed;
            if (parse_module_discord_card_config("rcuya", spec, parsed)) cfg.uya_discord_card = std::move(parsed);
        }
    }
    cfg.module_discord_cards.clear();
    for (const auto& [gid, raw_spec] : extra_module_cards) {
        const std::string spec = trim(strip(raw_spec));
        ServerConfig::DiscordCardConfig parsed;
        if (!spec.empty() && parse_module_discord_card_config(gid, spec, parsed))
            cfg.module_discord_cards[gid] = std::move(parsed);
    }
    if (has_game_modules_section) {
        const std::string spec = trim(strip(game_modules_spec));
        std::vector<ServerConfig::GameModuleConfig> parsed;
        if (parse_game_modules_config(spec, parsed)) cfg.game_modules = std::move(parsed);
    }
    if (has_sfos_regions_section) {
        cfg.disabled_sfos_regions.clear();
        cfg.sfos_region_fixes = ServerConfig::default_sfos_region_fixes();
        std::istringstream rs{strip(sfos_regions_spec)};
        std::string rline;
        while (std::getline(rs, rline)) {
            if (!rline.empty() && rline.back() == '\r') rline.pop_back();
            std::string spec = trim(rline);
            if (spec.empty() || spec[0] == '#') continue;
            if (spec.rfind("fixes_", 0) == 0) {
                const std::size_t eq = spec.find('=');
                if (eq == std::string::npos || eq <= 6) continue;
                const int rid = std::atoi(spec.substr(6, eq - 6).c_str());
                if (rid < OmegaServer::kLocationUsa || rid > OmegaServer::kLocationFuntuna) continue;
                std::set<std::string> fixes;
                const std::string fval = spec.substr(eq + 1);
                std::size_t fp = 0;
                while (fp < fval.size()) {
                    const std::size_t fend = fval.find_first_of(",; \t", fp);
                    const std::string ftok = fval.substr(fp, fend == std::string::npos ? std::string::npos : fend - fp);
                    if (ftok == "tokyo_hazmat" || ftok == "carthage3_swat" || ftok == "ukraine_ivankov" ||
                        ftok == "audio_dialogue")
                        fixes.insert(ftok);
                    if (fend == std::string::npos) break;
                    fp = fend + 1;
                }
                if (fixes.empty()) cfg.sfos_region_fixes.erase(rid);
                else cfg.sfos_region_fixes[rid] = std::move(fixes);
                continue;
            }
            if (spec.rfind("disabled=", 0) == 0) spec = spec.substr(9);
            std::size_t p = 0;
            while (p < spec.size()) {
                const std::size_t end = spec.find_first_of(",;\n\r \t", p);
                const std::string tok = spec.substr(p, end == std::string::npos ? std::string::npos : end - p);
                if (!tok.empty()) {
                    const int rid = std::atoi(tok.c_str());
                    if (rid >= OmegaServer::kLocationUsa && rid <= OmegaServer::kLocationFuntuna)
                        cfg.disabled_sfos_regions.insert(rid);
                }
                if (end == std::string::npos) break;
                p = end + 1;
            }
        }
    }
    cfg.policy_version = version;
}

std::string format_policy_file(const ServerConfig& cfg) {
    std::ostringstream out;
    out << "# omega_server policy and announcements (PORT-ONLY). The game shows them after DNAS, before the account\n"
           "# login: [usage] (PolicyTitle1), [privacy] (PolicyTitle2; empty: skipped), then each [announcement].\n"
           "# version: bumped by every policy edit (each login records it on the account).\n";
    out << "version=" << cfg.policy_version << "\n[usage]\n" << cfg.usage_policy << "\n[privacy]\n" << cfg.privacy_policy << "\n";
    for (const auto& a : cfg.announcements) out << "[announcement]\n" << a << "\n";
    out << "[uya_usage]\n" << cfg.uya_usage_policy << "\n";
    for (const auto& a : cfg.uya_announcements) out << "[uya_announcement]\n" << a << "\n";
    out << "[discord_webhook]\n" << cfg.discord_webhook_url << "\n";
    if (cfg.discord_card != ServerConfig::default_discord_card_config())
        out << "[discord_card]\n" << format_discord_card_config(cfg.discord_card) << "\n";
    if (cfg.uya_discord_card != ServerConfig::default_uya_discord_card_config())
        out << "[uya_discord_card]\n" << format_discord_card_config(cfg.uya_discord_card) << "\n";
    for (const auto& [gid, card] : cfg.module_discord_cards) {
        if (gid != "sfos" && gid != "rcuya" && card != ServerConfig::default_module_discord_card_config(gid))
            out << "[discord_card:" << gid << "]\n" << format_discord_card_config(card) << "\n";
    }
    if (cfg.game_modules != ServerConfig::default_game_modules())
        out << "[game_modules]\n" << format_game_modules_config(cfg.game_modules) << "\n";
    const bool has_custom_fixes = (cfg.sfos_region_fixes != ServerConfig::default_sfos_region_fixes());
    if (!cfg.disabled_sfos_regions.empty() || has_custom_fixes) {
        out << "[sfos_regions]\n";
        if (!cfg.disabled_sfos_regions.empty()) {
            out << "disabled=";
            bool first = true;
            for (std::int32_t rid : cfg.disabled_sfos_regions) {
                if (!first) out << ',';
                first = false;
                out << rid;
            }
            out << "\n";
        }
        if (has_custom_fixes) {
            for (std::int32_t rid = OmegaServer::kLocationUsa; rid <= OmegaServer::kLocationFuntuna; ++rid) {
                out << "fixes_" << rid << "=";
                if (const auto it = cfg.sfos_region_fixes.find(rid); it != cfg.sfos_region_fixes.end()) {
                    bool first = true;
                    for (const auto& fx : it->second) {
                        if (!first) out << ',';
                        first = false;
                        out << fx;
                    }
                }
                out << "\n";
            }
        }
    }
    return out.str();
}

OmegaServer::OmegaServer(AccountStore& accounts, ServerConfig config, SendFn send, CloseFn close, LogFn log, ClockFn clock)
    : accounts_(accounts), config_(std::move(config)), send_(std::move(send)), close_(std::move(close)),
      log_(std::move(log)), clock_(std::move(clock)),
      next_world_(std::max<std::uint32_t>(1u, config_.world_id_base)),
      next_channel_(std::max<std::uint32_t>(1u, config_.channel_id_base)),
      p2p_relay_([this](const std::string& l) { this->log(l); }),
      started_at_(clock_ ? clock_() : 0) {
    p2p_relay_.set_udp_base_port(config_.p2p_relay_udp_base);
}

std::uint32_t OmegaServer::allocate_world_id() {
    const std::uint32_t lo = std::max<std::uint32_t>(1u, config_.world_id_base);
    const std::uint32_t hi = config_.world_id_max >= lo ? config_.world_id_max : 0u;
    if (next_world_ < lo || (hi != 0 && next_world_ > hi)) next_world_ = lo;
    const std::uint32_t span = hi != 0 ? (hi - lo + 1u) : 65535u;
    for (std::uint32_t tries = 0; tries < span; ++tries) {
        const std::uint32_t cand = next_world_++;
        if (hi != 0 && next_world_ > hi) next_world_ = lo;
        if (cand != 0 && !games_.contains(cand)) return cand;
    }
    return next_world_++;
}

void OmegaServer::on_nat_probe(std::uint32_t ip, std::uint16_t port) {
    if (ip == 0 || port == 0) return;
    const std::uint64_t now = clock_ ? clock_() : 0;
    auto& obs = nat_observations_[ip];
    if (obs.last_port == 0 || (now > obs.updated_at && now - obs.updated_at > 180)) {
        obs.first_port = port;
        obs.last_port = port;
        obs.port_rotated = false;
    } else if (obs.last_port != port) {
        obs.port_rotated = true;
        obs.last_port = port;
    }
    obs.updated_at = now;
}

bool OmegaServer::detect_cgnat(std::uint32_t peer_ip, std::uint32_t account_id, std::string_view req_ext_ip,
                               std::uint16_t req_ext_port, std::string_view req_int_ip, std::uint16_t req_int_port) {
    if (config_.p2p_relay_mode == "off") return false;
    if (config_.p2p_relay_mode == "always") return true;
    if (account_id != 0 && cgnat_accounts_.contains(account_id)) return true;
    if (const auto it = nat_observations_.find(peer_ip); it != nat_observations_.end()) {
        if (it->second.port_rotated) return true;
        if (req_ext_port != 0 && it->second.last_port != 0 && req_ext_port != it->second.last_port) return true;
    }
    if (const auto ext_ip = parse_ipv4_literal(req_ext_ip); ext_ip && *ext_ip != 0) {
        if (peer_ip != 0 && *ext_ip != peer_ip) return true;
        if ((*ext_ip & 0xFFC00000u) == 0x64400000u) return true;  // RFC 6598 100.64.0.0/10
        if (peer_ip != 0 && !is_private_ipv4(peer_ip) && is_private_ipv4(*ext_ip)) return true;
    }
    if (const auto int_ip = parse_ipv4_literal(req_int_ip); int_ip && *int_ip != 0) {
        if ((*int_ip & 0xFFC00000u) == 0x64400000u) return true;  // RFC 6598 100.64.0.0/10
    }
    if (req_ext_port != 0 && req_int_port != 0 && req_ext_port != req_int_port) return true;
    // PS2 libinsck / PCSX2 DEV9 always bind game UDP sockets in 1024..9999; an external port >= 10000
    // (or T-Mobile US 172.32.0.0/11 cellular CGNAT) indicates carrier/PAT port translation.
    if (req_ext_port >= 10000 || (peer_ip & 0xFFE00000u) == 0xAC200000u) return true;
    return false;
}

void OmegaServer::log(const std::string& line) {
    if (log_) log_(line);
}

void OmegaServer::send(std::uint32_t conn, std::uint16_t type, std::span<const std::uint8_t> body) {
    if (send_) send_(conn, encode_frame(type, body));
}

void OmegaServer::send_ext(const Conn& c, std::uint32_t capability, std::uint16_t type, std::span<const std::uint8_t> body) {
    if (c.has(capability)) send(c.id, type, body);
}

void OmegaServer::send_notice(const Conn& c, std::uint32_t code, std::string_view text) {
    send_ext(c, cap::Notices, ext::Notice, ExtWriter().u32(code).str(text).bytes());
}

void OmegaServer::save_policy() {
    if (policy_file_.empty()) return;
    try {
        write_file_atomic(policy_file_, format_policy_file(config_), policy_backups_, 0);
        if (module_control_hook_) (void)module_control_hook_("reload_policy", {}, {});
    } catch (const std::exception& e) {
        log(std::string("policy: ") + e.what());
    }
}

void OmegaServer::reload_policy_from_disk() {
    if (policy_file_.empty()) return;
    try {
        std::ifstream in(policy_file_, std::ios::binary);
        if (!in) return;
        std::ostringstream buf;
        buf << in.rdbuf();
        config_.game_modules = ServerConfig::default_game_modules();
        config_.disabled_sfos_regions.clear();
        config_.sfos_region_fixes = ServerConfig::default_sfos_region_fixes();
        parse_policy_file(buf.str(), config_);
        if (outbreak_motd_hook_) outbreak_motd_hook_(config_.outbreak_f1_motd, config_.outbreak_f2_motd);
    } catch (const std::exception& e) {
        log(std::string("policy reload: ") + e.what());
    }
}

bool OmegaServer::cheats_allowed_for(std::uint32_t conn) const {
    auto it = conns_.find(conn);
    if (it == conns_.end() || !config_.allow_cheats) return false;
    const Conn& c = it->second;
    if (!c.world_id) return true;
    for (const auto& [id, other] : conns_)
        if (other.world_id == c.world_id && other.kind == ClientKind::Original) return false;
    return true;
}

const ModReport* OmegaServer::mod_report(std::uint32_t conn) const {
    const auto it = conns_.find(conn);
    return it != conns_.end() && it->second.mod_report ? &*it->second.mod_report : nullptr;
}

std::string OmegaServer::mods_status() const {
    std::string out = std::string("mod_policy=") + mod_policy_name(config_.mod_policy);
    for (const auto& [id, c] : conns_) {
        out += "\n  conn " + std::to_string(id) + ": ";
        if (c.kind == ClientKind::Original) out += "original session (no report)";
        else if (c.mod_report) out += describe_mod_report(*c.mod_report);
        else out += "no report";
        if (c.account_id) out += " [" + c.name + "]";
    }
    return out;
}

void OmegaServer::set_relay(RelayCore* relay, std::uint16_t udp_port) {
    relay_ = relay;
    relay_port_ = udp_port;
}

std::uint32_t OmegaServer::world_of(std::uint32_t conn) const {
    const auto it = conns_.find(conn);
    return it == conns_.end() || !it->second.account_id ? 0 : it->second.world_id;
}

RelayLimits OmegaServer::relay_limits() const {
    RelayLimits l;
    l.max_endpoints = config_.relay_max_endpoints;
    l.packet_rate = config_.relay_packet_rate;
    l.byte_rate = config_.relay_byte_rate;
    l.idle_ms = config_.relay_idle * 1000;
    return l;
}

std::uint64_t OmegaServer::relay_now_ms() const {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool OmegaServer::refused_by_mod_policy(Conn& c, std::span<const std::uint8_t> req, bool create) {
    const auto* report = c.mod_report ? &*c.mod_report : nullptr;
    auto why = mod_refusal(config_.mod_policy, report, c.kind == ClientKind::Original);
    if (!why && !create && config_.mod_policy == ModPolicy::Gameplay && req.size() >= 0x2c) {
        // Checkpoint 132md16: a join needs the game creator's gameplay set (its host connection's last report).
        const auto game = games_.find(static_cast<std::uint32_t>(get_i32(req, 0x28)));
        const auto host = game == games_.end() ? conns_.end() : conns_.find(game->second.host_conn);
        if (host != conns_.end() && host->second.id != c.id)
            why = gameplay_refusal(report, c.kind == ClientKind::Original,
                                   host->second.mod_report ? &*host->second.mod_report : nullptr,
                                   host->second.kind == ClientKind::Original);
    }
    if (!why) return false;
    auto r = response(req, create ? msize::CreateGameResponse : msize::JoinGameResponse);
    put_i32(r, kStatusOffset, status::RequestDenied);
    send(c.id, create ? mid::CreateGameResponse : mid::JoinGameResponse, r);
    send_notice(c, notice::Info, "Refused by the server's mod policy: " + *why);
    log(std::string("mods: ") + (create ? "create" : "join") + " refused for conn " + std::to_string(c.id) +
        " (mod_policy=" + mod_policy_name(config_.mod_policy) + "): " + *why);
    return true;
}

void OmegaServer::push_cheat_policy() {
    for (auto& [id, c] : conns_) {
        if (!c.has(cap::CheatPolicy)) continue;
        const int now = cheats_allowed_for(id) ? 1 : 0;
        if (now == c.cheats_sent) continue;
        c.cheats_sent = now;
        send(id, ext::CheatPolicy, ExtWriter().u8(static_cast<std::uint8_t>(now)).bytes());
    }
}

std::vector<std::uint8_t> OmegaServer::response(std::span<const std::uint8_t> request, std::size_t size) const {
    std::vector<std::uint8_t> out(size, 0);
    // Every response echoes the request's MessageID (the callbacks match it, e.g. 0x0044fa70's "%d:%d:%d").
    for (std::size_t i = 0; i < kMessageIdLength && i < request.size(); ++i) out[i] = request[i];
    out[kMessageIdLength - 1] = 0;
    return out;
}

void OmegaServer::on_connect(std::uint32_t conn, std::uint32_t peer_ip, ClientKind kind) {
    Conn c;
    c.id = conn;
    c.peer_ip = peer_ip;
    c.kind = kind;
    c.connected_at = clock_ ? clock_() : 0;
    int open = 0;
    for (const auto& [id, other] : conns_)
        if (other.peer_ip == peer_ip && !other.closing) ++open;
    conns_[conn] = c;
    log("conn " + std::to_string(conn) + " connected from " + ipv4_text(peer_ip) +
        (kind == ClientKind::Original ? " (original client)" : ""));
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (const std::uint64_t blocked = blocked_for(peer_ip, now)) {
        // PORT-ONLY anti-abuse (132on2h): an address blocked after repeated flood disconnects.
        ++abuse_.blocked_connects;
        log("abuse: conn " + std::to_string(conn) + " closed, " + ipv4_text(peer_ip) + " is blocked for " +
            std::to_string(blocked) + " more s (flood disconnects)");
        conns_[conn].closing = true;
        if (close_) close_(conn);
        return;
    }
    if (config_.max_conns_per_ip > 0 && open >= config_.max_conns_per_ip) {
        // PORT-ONLY operations (132on2d): too many connections from one address.
        log("limit: conn " + std::to_string(conn) + " closed, " + std::to_string(open) + " connections already open from " +
            ipv4_text(peer_ip) + " (max_conns_per_ip=" + std::to_string(config_.max_conns_per_ip) + ")");
        conns_[conn].closing = true;
        if (close_) close_(conn);
    }
}

bool OmegaServer::within_rate(Conn& c) {
    if (config_.message_rate <= 0 || config_.message_burst <= 0) return true;
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (c.tokens < 0) {
        c.tokens = config_.message_burst;
        c.tokens_at = now;
    } else if (now > c.tokens_at) {
        c.tokens = std::min<double>(config_.message_burst,
                                    c.tokens + static_cast<double>(now - c.tokens_at) * config_.message_rate);
        c.tokens_at = now;
    }
    if (c.tokens >= 1) {
        c.tokens -= 1;
        return true;
    }
    log("limit: conn " + std::to_string(c.id) + (c.account_id ? " (" + c.name + ")" : std::string()) +
        " closed, over message_rate=" + std::to_string(config_.message_rate) + "/s (burst " +
        std::to_string(config_.message_burst) + ")");
    flood_disconnect(c, "message_rate", now);
    return false;
}

// ---- PORT-ONLY anti-abuse (checkpoint 132on2h, ONLINE.md §6.16) --------------------------------------------------

bool OmegaServer::take_token(Bucket& b, int per_minute, int burst, std::uint64_t now) {
    if (per_minute <= 0 || burst <= 0) return true;
    if (b.tokens < 0) {
        b.tokens = burst;
        b.at = now;
    } else if (now > b.at) {
        b.tokens = std::min<double>(burst, b.tokens + static_cast<double>(now - b.at) * per_minute / 60.0);
        b.at = now;
    }
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
}

bool OmegaServer::bucket_full(const Bucket& b, int per_minute, int burst, std::uint64_t now) {
    if (per_minute <= 0 || burst <= 0 || b.tokens < 0) return true;
    return b.tokens + static_cast<double>(now > b.at ? now - b.at : 0) * per_minute / 60.0 >= burst;
}

bool OmegaServer::login_attempt_allowed(Conn& c, const std::string& name, bool registration, std::uint64_t now) {
    std::string why;
    if (!take_token(login_by_ip_[c.peer_ip], config_.login_attempts_per_ip, config_.login_attempts_per_ip, now))
        why = "login_attempts_per_ip=" + std::to_string(config_.login_attempts_per_ip);
    else if (!registration && !take_token(login_by_name_[lower_name(name)], config_.login_attempts_per_account,
                                          config_.login_attempts_per_account, now))
        why = "login_attempts_per_account=" + std::to_string(config_.login_attempts_per_account);
    if (why.empty()) return true;
    ++abuse_.login_refused;
    log("abuse: " + std::string(registration ? "account create" : "login") + " '" + name + "' from " +
        ipv4_text(c.peer_ip) + " refused, over " + why + "/min");
    send_notice(c, notice::Info, "Too many login attempts. Wait a minute and try again.");
    return false;
}

// A chat message within the sender's budget and its address's? Past either it is dropped and the sender told (a
// server line: ext::Notice for a port session, else a private ChatFwd from "omega_server", the original wire);
// chat_flood_kick drops within a minute disconnect the player (a flood disconnect).
bool OmegaServer::chat_allowed(Conn& c, std::uint64_t now) {
    Bucket own{c.chat_tokens, c.chat_at};
    std::string why;
    if (!take_token(own, config_.chat_per_minute, config_.chat_burst, now))
        why = "chat_per_minute=" + std::to_string(config_.chat_per_minute) + " (burst " +
              std::to_string(config_.chat_burst) + ")";
    else if (!take_token(chat_by_ip_[c.peer_ip], config_.chat_per_minute_ip, config_.chat_per_minute_ip, now))
        why = "chat_per_minute_ip=" + std::to_string(config_.chat_per_minute_ip);
    c.chat_tokens = own.tokens;
    c.chat_at = own.at;
    if (why.empty()) return true;
    ++abuse_.chat_dropped;
    c.chat_drops.erase(std::remove_if(c.chat_drops.begin(), c.chat_drops.end(), [&](std::uint64_t t) { return t + 60 <= now; }),
                       c.chat_drops.end());
    c.chat_drops.push_back(now);
    log("abuse: chat from " + c.name + " (" + ipv4_text(c.peer_ip) + ") dropped, over " + why + ", " +
        std::to_string(c.chat_drops.size()) + " dropped this minute");
    if (config_.chat_flood_kick > 0 && static_cast<int>(c.chat_drops.size()) >= config_.chat_flood_kick) {
        ++abuse_.chat_kicks;
        log("abuse: " + c.name + " (" + ipv4_text(c.peer_ip) + ") disconnected for chat flooding (chat_flood_kick=" +
            std::to_string(config_.chat_flood_kick) + ")");
        server_message(c, notice::Kicked, "Disconnected by the server: chat flooding.");
        log_out(c, "chat flood");
        flood_disconnect(c, "chat_flood_kick", now);
    } else {
        server_message(c, notice::Info, "You are sending messages too fast; that message was not delivered.");
    }
    return false;
}

void OmegaServer::flood_disconnect(Conn& c, const std::string& why, std::uint64_t now) {
    ++abuse_.flood_disconnects;
    c.closing = true;
    if (close_) close_(c.id);
    if (config_.flood_block_after <= 0 || config_.flood_block == 0) return;
    Floods& f = floods_[c.peer_ip];
    f.times.erase(std::remove_if(f.times.begin(), f.times.end(),
                                 [&](std::uint64_t t) { return t + config_.flood_window <= now; }),
                  f.times.end());
    f.times.push_back(now);
    if (static_cast<int>(f.times.size()) >= config_.flood_block_after && f.blocked_until <= now) {
        f.blocked_until = now + config_.flood_block;
        ++abuse_.blocks;
        log("abuse: " + ipv4_text(c.peer_ip) + " blocked for " + std::to_string(config_.flood_block) + " s after " +
            std::to_string(f.times.size()) + " flood disconnects within " + std::to_string(config_.flood_window) +
            " s (the last: " + why + ")");
    }
}

std::uint64_t OmegaServer::blocked_for(std::uint32_t ip, std::uint64_t now) const {
    auto it = floods_.find(ip);
    return it != floods_.end() && it->second.blocked_until > now ? it->second.blocked_until - now : 0;
}

// Forgets the buckets that refilled and the flood records that expired (once a minute, from tick()).
void OmegaServer::maintain(std::uint64_t now) {
    if (now < maintained_at_ + 60) return;
    maintained_at_ = now;
    std::erase_if(login_by_ip_, [&](const auto& kv) {
        return bucket_full(kv.second, config_.login_attempts_per_ip, config_.login_attempts_per_ip, now);
    });
    std::erase_if(login_by_name_, [&](const auto& kv) {
        return bucket_full(kv.second, config_.login_attempts_per_account, config_.login_attempts_per_account, now);
    });
    std::erase_if(chat_by_ip_, [&](const auto& kv) {
        return bucket_full(kv.second, config_.chat_per_minute_ip, config_.chat_per_minute_ip, now);
    });
    std::erase_if(floods_, [&](const auto& kv) {
        return kv.second.blocked_until <= now &&
               std::all_of(kv.second.times.begin(), kv.second.times.end(),
                           [&](std::uint64_t t) { return t + config_.flood_window <= now; });
    });
}

void OmegaServer::on_disconnect(std::uint32_t conn) {
    auto it = conns_.find(conn);
    if (it == conns_.end()) return;
    if (it->second.retail_flow() && it->second.account_id && !it->second.session_key.empty()) {
        const std::uint64_t now = clock_ ? clock_() : 0;
        std::erase_if(resumable_, [&](const auto& kv) { return kv.second.until <= now; });
        resumable_[it->second.session_key] = {it->second.account_id, now + 120, it->second.banned_login,
                                              it->second.ban_until, it->second.ban_reason, it->second.app_id,
                                              it->second.kind, it->second.peer_ip, it->second.policy_seen};
    }
    if (!it->second.mgcl_key.empty()) {
        // 134on4 batch 3: the host's MGCL connection is the game's server side; without it the game cannot be joined.
        std::vector<std::uint32_t> hosted;
        for (const auto& [world, g] : games_)
            if (g.mgcl_conn == conn) hosted.push_back(world);
        for (const std::uint32_t world : hosted) close_world(world, "the host's MGCL connection closed");
    }
    std::erase_if(pending_joins_, [&](const auto& kv) { return kv.second.joiner == conn; });
    log_out(it->second, "disconnected");
    log("conn " + std::to_string(conn) + " closed");
    conns_.erase(it);
}

void OmegaServer::on_frame(std::uint32_t conn, const Frame& frame) {
    auto it = conns_.find(conn);
    if (it == conns_.end()) return;
    Conn& c = it->second;
    if (c.closing || !within_rate(c)) return;
    if (c.kind == ClientKind::Original &&
        (games::is_psp_syphon_game(c.game_id) || c.note.rfind("RT 1.1", 0) == 0)) {
        on_sfco_frame(c, frame);
        return;
    }
    const std::span<const std::uint8_t> b(frame.body);
    if (frame.type >= 0xF000) {
        if (c.kind == ClientKind::Port) on_ext(c, frame);  // an original session never speaks the extensions
        return;
    }
    // 134on4 batch 3: the MGCL messages (class 3) of an original game host (ONLINE.md §8.7).
    if (frame.type >= mid::kMgclBase && frame.type < mid::kMgclBase + mid::kMgclCount) {
        // A native port that runs the original flow hosts through MGCL as well, on its own listener.
        if (c.kind == ClientKind::Original || c.helloed) on_mgcl(c, frame);
        return;
    }
    if (frame.type == rt::CheatQuery) {
        if (c.kind == ClientKind::Original) on_cheat_query(c, b);
        return;
    }
    // 134on4: the MLS connection's first request is UpdateUserState (SFOLobby_MediusConnectMLS 0x0044ce60 ->
    // MediusUpdateClientState 0x00468f78), whose SessionKey sits at +0 rather than +0x15.
    // A native port that runs the original flow makes the same move; its new connection has said Hello by then.
    if (c.kind == ClientKind::Port && c.helloed && !c.account_id && !c.medius_session && frame.type == mid::UpdateUserState)
        resume_original(c, b, 0);
    if (c.kind == ClientKind::Original && !c.account_id && frame.type != mid::SessionBegin &&
        frame.type != mid::MediusSessionBegin)
        resume_original(c, b, frame.type == mid::UpdateUserState ? 0 : kSessionKeyOffset);
    auto sized = [&](std::size_t need) {
        if (b.size() >= need) return true;
        log("conn " + std::to_string(conn) + ": Medius id " + std::to_string(frame.type) + " too short (" +
            std::to_string(b.size()) + " < " + std::to_string(need) + ")");
        return false;
    };
    switch (frame.type) {
    case mid::SessionBegin:
        // 134on4: registration 27 is GetMyIP; an original session that ran the real SessionBegin (3) is answered so.
        if (c.medius_session) {
            if (sized(msize::GetMyIP)) on_get_my_ip(c, b);
        } else if (sized(msize::SessionBegin)) {
            on_session_begin(c, b);
        }
        break;
    case mid::MediusSessionBegin: if (sized(msize::MediusSessionBegin)) on_medius_session_begin(c, b); break;
    case mid::SessionEnd: if (sized(msize::SessionEnd)) on_session_end(c, b); break;
    case mid::UpdateUserState: if (sized(msize::UpdateUserState)) on_update_user_state(c, b); break;
    case mid::DnasSignature:
        // 134on4: SFOLobby_Authenticate 0x0044d510 posts it (class 4 entry 10) and waits for nothing. PORT-ONLY:
        // nothing checks it (DNAS is bypassed, ONLINE.md §6.6).
        if (c.game_id == "sfls" && b.size() == 0x4d) {
            std::copy_n(b.begin() + 0x2d, 16, c.sfco_open_psid.begin());
            c.has_sfco_open_psid = std::any_of(c.sfco_open_psid.begin(), c.sfco_open_psid.end(),
                                               [](std::uint8_t v) { return v != 0; });
            if (c.has_sfco_open_psid && is_ppsspp_open_psid(c.sfco_open_psid)) {
                c.hello.os = "ppsspp";
                c.hw_probed = true;
            }
        } else if (sized(msize::DnasSignature))
            log("conn " + std::to_string(conn) + ": DNAS signature post (not checked, PORT-ONLY; no answer, as the client expects)");
        break;
    case mid::GetLocations: if (sized(msize::GetLocations)) on_get_locations(c, b); break;
    case mid::PickLocation: if (sized(msize::PickLocation)) on_pick_location(c, b); break;
    case mid::AccountRegistration: if (sized(msize::AccountRegistration)) on_registration(c, b); break;
    case mid::AccountLogin: if (sized(msize::AccountLogin)) on_login(c, b); break;
    case mid::AccountLogout: if (sized(msize::AccountLogout)) on_logout(c, b); break;
    case mid::GetPolicy: if (sized(msize::GetPolicy)) on_policy(c, b); break;
    case mid::GetAnnouncements:
    case mid::GetAllAnnouncements: if (sized(msize::GetAnnouncements)) on_announcements(c, b); break;
    case mid::AccountUpdateStats: if (sized(msize::AccountUpdateStats)) on_update_stats(c, b); break;
    case mid::GetAccountStats:
        if (c.game_id == "rcuya") {
            if (sized(msize::GetAccountStats)) on_player_info(c, b);
        } else {
            if (sized(msize::GetAccountStats)) on_get_stats(c, b);
        }
        break;
    case mid::PlayerReport: if (sized(msize::PlayerReport)) on_player_report(c, b); break;
    case mid::WorldReport: if (sized(msize::WorldReport)) on_world_report(c, b); break;
    case mid::EndGameReport: if (sized(0x18)) on_end_game_report(c, b); break;
    case mid::AccountDelete: if (sized(0x46)) on_account_delete(c, b); break;
    case mid::CreateGame:
        // 253 is MediusCreateChannel (class 4 entry 0). The port's own client creates its game with it (PORT-ONLY,
        // §9.4); the original creates a lobby channel (134on4 batch 2, ONLINE.md §8.6).
        if (!sized(msize::CreateGame)) break;
        if (c.retail_flow()) on_create_channel(c, b);
        else on_create_game(c, b);
        break;
    case mid::CreateChannelExt:
        if (sized(msize::CreateGame)) on_create_channel(c, b);
        break;
    case mid::SetLobbyWorldFilter:
        if (sized(0x30)) on_set_lobby_world_filter(c, b, mid::SetLobbyWorldFilterResponse);
        break;
    case mid::SetLobbyWorldFilter1:
        if (sized(0x30)) on_set_lobby_world_filter(c, b, mid::SetLobbyWorldFilterResponse1);
        break;
    case mid::ChannelListExtraInfo0:
    case mid::ChannelListExtraInfo1:
    case mid::ChannelListExtraInfo:
        if (sized(0x18)) on_channel_list_extra_info(c, b);
        break;
    case mid::ChannelList:
        if (sized(0x28)) on_channel_list(c, b);
        break;
    case mid::FindWorldByName:
        if (c.retail_flow() && sized(msize::FindWorldByName)) on_find_world_by_name(c, b);
        break;
    case mid::JoinChannel:
        if (c.retail_flow() && sized(msize::JoinChannel)) on_join_channel(c, b);
        break;
    case mid::ChannelInfo:
        if (c.retail_flow() && sized(msize::ChannelInfo)) on_channel_info(c, b);
        break;
    case mid::SetGameListFilter: if (sized(msize::SetGameListFilter)) on_set_game_list_filter(c, b); break;
    case mid::ClearGameListFilter: if (sized(0x2c)) on_clear_game_list_filter(c, b); break;
    case mid::GetGameListFilter: if (sized(0x26)) on_get_game_list_filter(c, b); break;
    case mid::CreateGame1: if (sized(0xd4)) on_create_game_uya(c, b); break;
    case mid::JoinGame:
    case mid::JoinGameRequest: if (sized(msize::JoinGame)) on_join_game(c, b); break;  // 134on4: 243 = MediusJoinGame's
    case mid::GameList: if (sized(msize::GameList)) on_game_list(c, b); break;
    case mid::GameListExtraInfo0: if (sized(0x18)) on_game_list_extra_info(c, b); break;
    case mid::GameInfo: if (sized(msize::GameInfo)) on_game_info(c, b); break;
    case mid::GameWorldPlayerList: if (sized(0x2c)) on_game_world_player_list(c, b); break;
    case mid::LobbyWorldPlayerList: if (sized(0x2c)) on_lobby_world_player_list(c, b); break;
    case mid::ChatMessage: if (sized(msize::ChatMessage)) on_chat(c, b); break;
    case mid::GenericChatMessage: if (sized(msize::ChatMessage)) on_generic_chat_message(c, b); break;
    case mid::GenericChatSetFilter: if (sized(0x34)) on_generic_chat_set_filter(c, b); break;
    case mid::BinaryMessage: if (sized(0x34)) on_binary_message(c, b); break;
    case mid::ChatToggle: if (sized(0x2c)) on_chat_toggle(c, b); break;
    case mid::GetWorldSecurityLevel: if (sized(0x30)) on_get_world_security_level(c, b); break;
    case mid::TextFilter: if (sized(msize::TextFilter)) on_text_filter(c, b); break;
    case mid::PlayerList: if (sized(msize::PlayerList)) on_player_list(c, b); break;
    case mid::FindPlayer: if (sized(0x50)) on_find_player(c, b); break;
    case mid::GetBuddyList: if (sized(0x26)) on_buddy_list_basic(c, b); break;
    case mid::GetBuddyListExtraInfo: if (sized(msize::GetBuddyListExtraInfo)) on_buddy_list(c, b); break;
    case mid::GetBuddyInvitations: if (sized(msize::GetBuddyInvitations)) on_buddy_invitations(c, b); break;
    case mid::AddToBuddyList: if (sized(0x2c)) on_buddy_add_direct(c, b); break;
    case mid::AddToBuddyListConfirmation: if (sized(msize::AddToBuddyListConfirmation)) on_buddy_add(c, b); break;
    case mid::AddToBuddyListFwdConfirmationResponse:
        if (sized(msize::AddToBuddyListFwdConfirmationResponse)) on_buddy_answer(c, b);
        break;
    case mid::RemoveFromBuddyList: if (sized(msize::RemoveFromBuddyList)) on_buddy_remove(c, b); break;
    case mid::GetIgnoreList: if (sized(0x26)) on_ignore_list(c, b); break;
    case mid::AddToIgnoreList: if (sized(0x2c)) on_ignore_add(c, b); break;
    case mid::RemoveFromIgnoreList: if (sized(0x2c)) on_ignore_remove(c, b); break;
    case mid::AccountGetID: if (sized(msize::AccountGetID)) on_account_get_id(c, b); break;
    case mid::CreateClan: if (sized(msize::CreateClan)) on_clan_create(c, b); break;
    case mid::DisbandClan: if (sized(msize::DisbandClan)) on_clan_disband(c, b); break;
    case mid::GetClanByID: if (sized(msize::GetClanByID)) on_clan_get(c, b); break;
    case mid::GetClanByName: if (sized(msize::GetClanByName)) on_clan_get_by_name(c, b); break;
    case mid::GetClanMemberListExtraInfo:
        if (sized(msize::GetClanMemberListExtraInfo)) on_clan_members(c, b);
        break;
    case mid::TransferClanLeadership: if (sized(0x4c)) on_clan_transfer_leadership(c, b); break;
    case mid::UpdateClanStats: if (sized(0x12c)) on_clan_update_stats(c, b); break;
    case mid::InvitePlayerToClan: if (sized(msize::InvitePlayerToClan)) on_clan_invite(c, b); break;
    case mid::CheckMyClanInvitations:
        if (sized(msize::CheckMyClanInvitations)) on_clan_invitations(c, b);
        break;
    case mid::GetClanInvitationsSent: if (sized(0x30)) on_clan_invitations_sent(c, b); break;
    case mid::RevokeClanInvitation: if (sized(0x2c)) on_clan_revoke_invitation(c, b); break;
    case mid::RespondToClanInvitation:
        if (sized(msize::RespondToClanInvitation)) on_clan_answer(c, b);
        break;
    case mid::RemovePlayerFromClan: if (sized(msize::RemovePlayerFromClan)) on_clan_remove(c, b); break;
    case mid::GetMyClans: if (sized(msize::GetMyClans)) on_clan_get_mine(c, b); break;
    case mid::GetMyClanMessages: if (sized(msize::GetMyClanMessages)) on_clan_get_message(c, b); break;
    case mid::SendClanMessage: if (sized(msize::SendClanMessage)) on_clan_set_message(c, b); break;
    case mid::ModifyClanMessage: if (sized(0xf4)) on_clan_modify_message(c, b); break;
    case mid::RequestClanTeamChallenge: if (sized(0x2c)) on_clan_request_challenge(c, b); break;
    case mid::GetClanTeamChallenges: if (sized(0x38)) on_clan_get_challenges(c, b); break;
    case mid::RespondToClanTeamChallenge: if (sized(0x2c)) on_clan_respond_challenge(c, b); break;
    case mid::RevokeClanTeamChallenge: if (sized(0x2c)) on_clan_revoke_challenge(c, b); break;
    case mid::GetClanTeamChallengeHistory: if (sized(0x30)) on_clan_challenge_history(c, b); break;
    case mid::UpdateLadderStatsWide: if (sized(0x1ac)) on_update_ladder_stats_wide(c, b); break;
    case mid::GetLadderStatsWide: if (sized(0x20)) on_get_ladder_stats_wide(c, b); break;
    case mid::LadderListExtraInfo:
    case mid::LadderListExtraInfo0: if (sized(0x28)) on_ladder_list_extra_info(c, b); break;
    case mid::LadderPositionExtraInfo: if (sized(0x24)) on_ladder_position_extra_info(c, b); break;
    case mid::GetTotalRankings: if (sized(0x1c)) on_get_total_rankings(c, b); break;
    case mid::ClanLadderList: if (sized(0x28)) on_clan_ladder_list(c, b); break;
    case mid::ClanLadderPosition: if (sized(0x24)) on_clan_ladder_position(c, b); break;
    case mid::FileCreate: if (sized(0x18)) on_file_op(c, mid::FileCreateResponse, b); break;
    case mid::FileUpload: if (sized(0x18)) on_file_op(c, mid::FileUploadResponse, b); break;
    case mid::FileClose: if (sized(0x18)) on_file_op(c, mid::FileCloseResponse, b); break;
    case mid::FileDownload: if (sized(0x18)) on_file_op(c, mid::FileDownloadResponse, b); break;
    case mid::SetLocalizationParams:
        if (sized(msize::SetLocalizationParams)) on_set_localization(c, b);
        break;
    case mid::GetAllClanMessages: if (sized(msize::GetAllClanMessages)) on_clan_get_all_messages(c, b); break;
    case mid::DeleteClanMessage: if (sized(msize::DeleteClanMessage)) on_clan_delete_message(c, b); break;
    default:
        log("conn " + std::to_string(conn) + ": unhandled Medius id " + std::to_string(frame.type) + " (" +
            std::to_string(b.size()) + " bytes)");
        break;
    }
}

void OmegaServer::on_sfco_frame(Conn& c, const Frame& frame) {
    const std::span<const std::uint8_t> b(frame.body);
    if (frame.type == rt::CheatQuery) {
        on_cheat_query(c, b);
        return;
    }
    const auto valid_key = [&](std::size_t offset = kSessionKeyOffset) {
        return !c.session_key.empty() && b.size() >= offset + kSessionKeyLength &&
               get_str(b, offset, kSessionKeyLength) == c.session_key;
    };
    const auto deny = [&](std::uint16_t type, std::size_t size) {
        auto r = response(b, size);
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, type, r);
    };
    const auto empty_list = [&](std::uint16_t type, std::size_t size, std::size_t end,
                                std::size_t status_offset = kStatusOffset) {
        auto r = response(b, size);
        put_i32(r, status_offset, c.account_id ? kMediusNoResult : status::RequestDenied);
        r[end] = 1;
        send(c.id, type, r);
    };
    const auto paged_bounds = [](std::int32_t req_start, std::int32_t req_page,
                                 std::size_t total) -> std::pair<std::size_t, std::size_t> {
        const std::size_t page_sz =
            req_page > 0 ? static_cast<std::size_t>(req_page) : std::max<std::size_t>(1, total);
        const std::size_t page_num = req_start <= 1 ? 0u : static_cast<std::size_t>(req_start - 1);
        const std::size_t start_idx = page_num * page_sz;
        if (start_idx >= total) return {total, total};
        return {start_idx, std::min<std::size_t>(total, start_idx + page_sz)};
    };
    switch (frame.type) {
    case mid::sfco::Universe: {
        if (b.size() != 0x24) break;
        // Even web-disabled tests expect the page message before the universe.
        const char* svo_root = (c.game_id == "sfls")   ? "/SFLS_SVML/"
                             : (c.game_id == "sfdm")   ? "/SFO2PSP_SVML/"
                                                       : "/SPYWARSGPS_SVML/";
        const std::uint16_t svo_port =
            (c.game_id == "sfdm" && config_.sfdm_start_port) ? config_.sfdm_start_port : config_.sfco_start_port;
        const std::string url = svo_port
            ? "http://" + config_.public_ip + ":" + std::to_string(svo_port) + svo_root
            : "";
        if (url.size() >= 127) {
            log("Combat Ops: start URL too long");
            return;
        }
        auto page = response(b, 0x17 + url.size());
        page[0x15] = static_cast<std::uint8_t>(url.size() + 1);
        put_str(page, 0x16, url.size() + 1, url);
        send(c.id, mid::sfco::UniversePage, page);
        auto r = response(b, 0x2b2);
        put_i32(r, 0x15, status::Success);
        put_i32(r, 0x19, 0x37c);
        put_i32(r, 0x1d, 1);
        put_str(r, 0x21, 128, config_.server_name);
        put_str(r, 0xa1, 128, config_.public_ip);
        put_i32(r, 0x121, sfco_listen_port(config_));
        put_str(r, 0x125, 256, config_.server_name);
        put_i32(r, 0x225, 1);
        put_i32(r, 0x229, static_cast<std::int32_t>(std::count_if(conns_.begin(), conns_.end(), [&](const auto& entry) {
            return entry.second.game_id == c.game_id && entry.second.account_id && !entry.second.closing;
        })));
        put_i32(r, 0x22d, std::max(config_.max_players, 256));
        r.back() = 1;
        send(c.id, mid::sfco::UniverseResponse, r);
        return;
    }
    case mid::sfco::SessionBegin:
    case mid::MediusSessionBegin:
        if (c.account_id || c.hashing || b.size() != (frame.type == mid::sfco::SessionBegin ? 0x28 : msize::MediusSessionBegin)) break;
        c.policy_seen = 0;
        on_medius_session_begin(c, b);
        return;
    case mid::sfco::Localization:
        if (b.size() != 0x38 || !valid_key()) break;
        on_set_localization(c, b);
        return;
    case mid::SetLocalizationParams:
        if (b.size() != msize::SetLocalizationParams || !valid_key()) break;
        on_set_localization(c, b);
        return;
    case mid::SetLobbyWorldFilter:
        if (b.size() != 0x30 || !valid_key()) break;
        on_set_lobby_world_filter(c, b, mid::SetLobbyWorldFilterResponse);
        return;
    case mid::DnasSignature: {
        if ((b.size() != 0x4d && b.size() != 0x50) || !valid_key()) break;
        std::copy_n(b.begin() + 0x2d, 16, c.sfco_open_psid.begin());
        c.has_sfco_open_psid = std::any_of(c.sfco_open_psid.begin(), c.sfco_open_psid.end(),
                                           [](std::uint8_t v) { return v != 0; });
        if (c.has_sfco_open_psid && is_ppsspp_open_psid(c.sfco_open_psid)) {
            c.hello.os = "ppsspp";
            c.hw_probed = true;
        }
        return;
    }
    case mid::sfco::LibraryNotice:
        if (b.size() != 0x34) break;
        return;
    case mid::GetPolicy:
        if (b.size() != msize::GetPolicy || !valid_key()) break;
        on_policy(c, b);
        return;
    case mid::sfco::TicketLogin: {
        if (b.size() < 0x2a) break;
        auto r = response(b, 0xe1);
        std::copy_n(r.begin(), kMessageIdLength, r.begin() + 0x1d);
        const auto ticket_len = static_cast<std::uint32_t>(get_i32(b, 0x26));
        if (c.game_id != "sfco" || !valid_key() || c.account_id || !c.medius_session || ticket_len > 4096 ||
            0x2au + ticket_len != b.size()) {
            put_i32(r, 0x15, status::RequestDenied);
            put_i32(r, 0x35, status::RequestDenied);
            send(c.id, mid::sfco::TicketLoginResponse, r);
            return;
        }
        std::uint32_t acct_id = 0;
        std::string acct_name;
        const std::optional<std::array<std::uint8_t, 16>> psid =
            c.has_sfco_open_psid ? std::optional(c.sfco_open_psid) : std::nullopt;
        const std::int32_t st = authenticate_sfco_ticket(b.subspan(0x2a, ticket_len), psid, c.peer_ip, &acct_id, &acct_name);
        if (st != status::Success) {
            put_i32(r, 0x15, st);
            put_i32(r, 0x35, st);
            send(c.id, mid::sfco::TicketLoginResponse, r);
            return;
        }
        if (Conn* other = conn_of_account(acct_id); other && other->id != c.id) {
            log("login: " + acct_name + " already logged in on conn " + std::to_string(other->id) + ", dropping stale session");
            kick_conn(*other, "logged in from another session");
        }
        const Account* account = accounts_.find(acct_id);
        c.account_id = acct_id;
        c.name = acct_name;
        c.admin = account && account->admin;
        c.moderator = account && account->moderator;
        c.in_channel = true;
        account_channel_.erase(c.account_id);
        ensure_psp_stats_loaded();
        if (const auto pit = account_sfco_profile_.find(c.account_id); pit != account_sfco_profile_.end()) {
            c.sfco_profile = pit->second;
        } else {
            c.sfco_profile.clear();
        }
        if (std::any_of(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(),
                        [](std::uint8_t v) { return v != 0; })) {
            account_sfco_rsa_public_key_[c.account_id] = c.sfco_rsa_public_key;
        }
        account_hw_os_.erase(c.account_id);
        c.hello.os.clear();
        c.hw_probed = false;
        if (const std::string passive_os = detect_passive_psp_platform(b.subspan(0x2a, ticket_len), psid);
            !passive_os.empty()) {
            c.hello.os = passive_os;
            c.hw_probed = true;
            account_hw_os_[c.account_id] = passive_os;
            log("hw probe: conn " + std::to_string(c.id) + " (" + c.name + ") detected passively as " + passive_os);
        }
        const std::uint16_t sfco_port = sfco_listen_port(config_);
        const std::uint16_t mls_port = sfco_port ? sfco_port : lobby_port(config_, c.kind);
        const std::uint16_t nat_port = nat_service_port(config_);
        put_i32(r, 0x15, status::Success);
        put_i32(r, 0x19, 0);
        put_i32(r, 0x1d + kStatusOffset, status::Success);
        put_i32(r, 0x1d + 0x1c, static_cast<std::int32_t>(acct_id));
        put_i32(r, 0x1d + 0x20, 1);
        put_i32(r, 0x1d + 0x24, 0);
        put_connect_info(r, 0x1d + 0x28, config_.public_ip, mls_port, 1, c.session_key, to_hex(random_bytes(8)));
        std::copy(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), r.begin() + 0x1d + 0x60);
        if (nat_port) {
            put_i32(r, 0x1d + 0x44, kNetAddressTypeNatService);
            put_str(r, 0x1d + 0x48, 16, config_.public_ip);
            put_i32(r, 0x1d + 0x58, nat_port);
        }
        send(c.id, mid::sfco::TicketLoginResponse, r);
        log("login: " + c.name + " (id " + std::to_string(c.account_id) + ", Combat Ops) on conn " + std::to_string(c.id));
        broadcast_roster();
        return;
    }
    case mid::sfco::QueryA: {
        if (b.size() != 0x2c) break;
        auto r = response(b, 0x20);
        if (!valid_key() || !c.account_id) {
            put_i32(r, 0x1c, status::RequestDenied);
            send(c.id, mid::sfco::QueryAResponse, r);
            return;
        }
        const auto live = sfco_live_summary(c.game_id);
        put_i32(r, 0x18, live.active_games);
        put_i32(r, 0x1c, status::Success);
        send(c.id, mid::sfco::QueryAResponse, r);
        return;
    }
    case mid::sfco::QueryB: {
        if (b.size() != 0x2c) break;
        auto r = response(b, 0x24);
        if (!valid_key() || !c.account_id) {
            put_i32(r, 0x20, status::RequestDenied);
            send(c.id, mid::sfco::QueryBResponse, r);
            return;
        }
        const auto live = sfco_live_summary(c.game_id);
        put_i32(r, 0x18, live.players_online);
        put_i32(r, 0x1c, live.players_in_game);
        put_i32(r, 0x20, status::Success);
        send(c.id, mid::sfco::QueryBResponse, r);
        return;
    }
    case mid::AccountGetID:
        if (b.size() != msize::AccountGetID || !valid_key() || !c.account_id) break;
        on_account_get_id(c, b);
        return;
    case mid::PlayerReport:
        if (b.size() != msize::PlayerReport || !valid_key(0) || !c.account_id) break;
        return;
    case mid::AccountRegistration:
        if (b.size() != msize::AccountRegistration || !valid_key() || c.account_id || !c.medius_session) break;
        on_registration(c, b);
        return;
    case mid::AccountLogin:
        if (b.size() != msize::AccountLogin || !valid_key() || c.account_id || !c.medius_session) break;
        on_login(c, b);
        return;
    case mid::AccountLogout:
        if (b.size() != msize::AccountLogout || !valid_key() || !c.account_id) break;
        on_logout(c, b);
        return;
    case mid::SessionEnd:
        if (b.size() != msize::SessionEnd || !valid_key() || c.hashing) break;
        if (c.account_id) account_channel_.erase(c.account_id);
        log_out(c, "session ended");
        c.session_key.clear();
        on_session_end(c, b);
        return;
    case mid::UpdateUserState:
        if (b.size() != msize::UpdateUserState || !valid_key(0) || !c.account_id) break;
        on_update_user_state(c, b);
        return;
    case mid::ChannelListExtraInfo: {
        if (b.size() != 0x1a) break;
        ExtReader page(b.subspan(0x16));
        if (!c.account_id || page.u16() > 1) {
            empty_list(mid::ChannelListExtraInfoResponse, 0x84, 0x80);
            return;
        }
        auto it = std::find_if(channels_.begin(), channels_.end(), [&](const auto& item) {
            return game_id_for_app(item.second.app_id) == c.game_id;
        });
        if (it == channels_.end()) {
            ServerChannel ch;
            ch.id = next_channel_++;
            ch.app_id = c.app_id;
            ch.name = (c.game_id == "sfdm")   ? "Dark Mirror"
                    : (c.game_id == "sfls")   ? "Logan's Shadow"
                                              : "Combat Ops";
            ch.max_players = std::max(config_.max_players, 256);
            it = channels_.emplace(ch.id, ch).first;
        }
        const auto& ch = it->second;
        const auto live = sfco_live_summary(c.game_id);
        const std::size_t ch_members = channel_member_count(ch.id);
        const std::size_t reported_players =
            std::min<std::size_t>(static_cast<std::size_t>(std::max(1, ch.max_players)),
                                  std::max<std::size_t>(ch_members, static_cast<std::size_t>(std::max(0, live.players_online))));
        auto r = response(b, 0x84);
        put_i32(r, 0x1c, ch.id);
        ExtWriter counts;
        counts.u16(static_cast<std::uint16_t>(reported_players))
            .u16(static_cast<std::uint16_t>(ch.max_players))
            .u16(static_cast<std::uint16_t>(std::max(0, live.active_games)));
        std::copy(counts.bytes().begin(), counts.bytes().end(), r.begin() + 0x20);
        put_str(r, 0x40, 64, ch.name);
        r[0x80] = 1;
        send(c.id, mid::ChannelListExtraInfoResponse, r);
        return;
    }
    case mid::ChannelInfo:
        if (b.size() != msize::ChannelInfo || !valid_key()) break;
        on_channel_info(c, b);
        return;
    case mid::JoinChannel:
        if (b.size() != msize::JoinChannel || !valid_key()) break;
        send_psp_hardware_probe(c);
        on_join_channel(c, b);
        return;
    case mid::LobbyWorldPlayerList: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) {
            empty_list(mid::LobbyWorldPlayerListResponse, 0x14c, 0x148);
            return;
        }
        const auto req_room = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto ch_it = channels_.find(req_room);
        const bool valid_psp_room =
            (req_room == 0) || (req_room == channel_of(c)) ||
            (ch_it != channels_.end() && game_id_for_app(ch_it->second.app_id) == c.game_id);
        if (!valid_psp_room) {
            empty_list(mid::LobbyWorldPlayerListResponse, 0x14c, 0x148);
            return;
        }
        on_lobby_world_player_list(c, b);
        return;
    }
    case mid::AccountUpdateStats: {
        if (b.size() != msize::AccountUpdateStats) break;
        if (!valid_key() || !c.account_id) return deny(mid::AccountUpdateStatsResponse, msize::AccountUpdateStatsResponse);
        send_psp_hardware_probe(c);
        c.sfco_profile.assign(b.begin() + 0x26, b.end());
        record_psp_profile_blob(c.game_id, c.account_id, c.sfco_profile);
        send(c.id, mid::AccountUpdateStatsResponse, response(b, msize::AccountUpdateStatsResponse));
        return;
    }
    case 0x0d:
    case mid::PlayerInfo: {
        if (b.size() != msize::GetAccountStats) break;
        const std::uint16_t resp_type = (frame.type == 0x0d) ? static_cast<std::uint16_t>(0x0e) : mid::PlayerInfoResponse;
        if (!valid_key() || !c.account_id) return deny(resp_type, msize::GetAccountStatsResponse);
        ensure_psp_stats_loaded();
        auto r = response(b, msize::GetAccountStatsResponse);
        const auto target_id = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto* player = conn_of_account(target_id);
        if (player && !player->closing && player->game_id == c.game_id) {
            put_i32(r, kStatusOffset, status::Success);
            put_str(r, 0x1c, 32, player->name);
            put_i32(r, 0x3c, player->app_id ? player->app_id : c.app_id);
            put_i32(r, 0x40, player->world_id ? 3 : (channel_of(*player) ? 2 : 1));
            put_i32(r, 0x44, 1);
            const std::vector<std::uint8_t>* prof = &player->sfco_profile;
            if (prof->empty()) {
                if (const auto pit = account_sfco_profile_.find(target_id); pit != account_sfco_profile_.end())
                    prof = &pit->second;
            }
            if (!prof->empty()) {
                const std::size_t n = std::min<std::size_t>(prof->size(), r.size() - 0x48);
                std::copy_n(prof->begin(), n, r.begin() + 0x48);
            }
        } else if (const Account* acc = accounts_.find(target_id);
                   acc && acc->can_access_game(c.game_id, true)) {
            put_i32(r, kStatusOffset, status::Success);
            put_str(r, 0x1c, 32, acc->name);
            put_i32(r, 0x3c, c.app_id);
            put_i32(r, 0x40, 0);
            put_i32(r, 0x44, 1);
            if (const auto pit = account_sfco_profile_.find(target_id); pit != account_sfco_profile_.end()) {
                const std::size_t n = std::min<std::size_t>(pit->second.size(), r.size() - 0x48);
                std::copy_n(pit->second.begin(), n, r.begin() + 0x48);
            }
        } else {
            put_i32(r, kStatusOffset, status::AccountNotFound);
        }
        send(c.id, resp_type, r);
        return;
    }
    case mid::sfco::TextFilter: {
        if (!c.account_id || !valid_key() || b.size() <= 0x2e) break;
        std::size_t hdr = 0;
        std::int32_t decl_len = 0;
        auto match_tf = [&](std::size_t off) {
            if (b.size() <= off) return false;
            const std::size_t rem = b.size() - off;
            if (rem > 384) return false;
            const std::int32_t dl = get_i32(b, off - 4);
            if (dl < 0 || dl > 383) return false;
            const auto udl = static_cast<std::size_t>(dl);
            if (udl != rem && udl + 1 != rem) return false;
            hdr = off;
            decl_len = dl;
            return true;
        };
        if (!match_tf(0x2e) && !match_tf(0x30)) break;
        const auto text = get_str(b, hdr, static_cast<std::size_t>(decl_len));
        const auto filtered = chat_filter_.apply(text);
        const std::size_t out_len = filtered.size() + 1;
        auto r = response(b, 0x1d + out_len);
        put_i32(r, 0x15, status::Success);
        put_i32(r, 0x19, static_cast<std::int32_t>(out_len));
        std::copy(filtered.begin(), filtered.end(), r.begin() + 0x1d);
        send(c.id, mid::sfco::TextFilterResponse, r);
        return;
    }
    case mid::sfco::Chat: {
        if (!c.account_id || !valid_key() || b.size() <= 0x32) break;
        std::size_t hdr = 0;
        std::int32_t type = -1;
        std::int32_t target = 0;
        std::int32_t decl_len = 0;
        auto match_chat = [&](std::size_t off) {
            if (b.size() <= off) return false;
            const std::size_t rem = b.size() - off;
            if (rem > 384) return false;
            const std::int32_t tp = get_i32(b, off - 12);
            const std::int32_t tg = get_i32(b, off - 8);
            const std::int32_t dl = get_i32(b, off - 4);
            if (tp < 0 || tp > 4 || dl <= 0 || dl > 383) return false;
            const auto udl = static_cast<std::size_t>(dl);
            if (udl != rem && udl + 1 != rem) return false;
            hdr = off;
            type = tp;
            target = tg;
            decl_len = dl;
            return true;
        };
        if (!match_chat(0x32) && !match_chat(0x34)) break;
        const auto room = channel_of(c);
        if (type == 0 && !room) break;
        const auto text = get_str(b, hdr, static_cast<std::size_t>(decl_len));
        if (text.empty()) break;
        if (!chat_allowed(c, clock_ ? clock_() : 0)) return;
        const auto filtered = chat_filter_.apply(text);
        const auto* sender_clan = (type == 3) ? social_.clan_for(c.account_id) : nullptr;
        const auto ts = static_cast<std::int32_t>(clock_ ? clock_() : 0);
        for (const auto& [id, other] : conns_) {
            if (id == c.id || other.closing || other.game_id != c.game_id || !other.account_id) continue;
            if (social_.ignored(other.account_id).contains(c.account_id)) continue;
            if (type == 0 && channel_of(other) != room) continue;
            if (type == 1 && target != static_cast<std::int32_t>(other.account_id)) continue;
            if (type == 3 && (!sender_clan || social_.clan_for(other.account_id) != sender_clan)) continue;
            if (type == 4 && !social_.is_contact(c.account_id, other.account_id)) continue;
            const auto& message = filter_for(other) ? filtered : text;
            const std::size_t out_len = message.size() + 1;
            std::vector<std::uint8_t> r(0x30 + out_len, 0);
            put_i32(r, 0x00, ts);
            put_i32(r, 0x04, static_cast<std::int32_t>(c.account_id));
            put_i32(r, 0x08, type);
            put_str(r, 0x0c, 32, c.name);
            put_i32(r, 0x2c, static_cast<std::int32_t>(out_len));
            std::copy(message.begin(), message.end(), r.begin() + 0x30);
            send(id, mid::sfco::ChatReceived, r);
        }
        return;
    }
    case mid::GenericChatMessage: {
        // Medius 2.11 GenericChatMessage (4:0x23, 0x70B) -> GenericChatFwdMessage (4:0x24, 0x6cB).
        if (!c.account_id || !valid_key() || b.size() != msize::ChatMessage) break;
        const std::int32_t type = get_i32(b, 0x28);
        const std::int32_t target = get_i32(b, 0x2c);
        if (type < 0 || type > 4) break;
        const auto room = channel_of(c);
        if (type == 0 && !room) break;
        const auto text = get_str(b, 0x30, 64);
        if (text.empty()) break;
        if (!chat_allowed(c, clock_ ? clock_() : 0)) return;
        const auto filtered = chat_filter_.apply(text);
        const auto* sender_clan = (type == 3) ? social_.clan_for(c.account_id) : nullptr;
        const auto ts = static_cast<std::int32_t>(clock_ ? clock_() : 0);
        for (const auto& [id, other] : conns_) {
            if (id == c.id || other.closing || other.game_id != c.game_id || !other.account_id) continue;
            if (social_.ignored(other.account_id).contains(c.account_id)) continue;
            if (type == 0 && channel_of(other) != room) continue;
            if (type == 1 && target != static_cast<std::int32_t>(other.account_id)) continue;
            if (type == 3 && (!sender_clan || social_.clan_for(other.account_id) != sender_clan)) continue;
            if (type == 4 && !social_.is_contact(c.account_id, other.account_id)) continue;
            const auto& message = filter_for(other) ? filtered : text;
            std::vector<std::uint8_t> r(0x6c, 0);
            put_i32(r, 0x00, ts);
            put_i32(r, 0x04, static_cast<std::int32_t>(c.account_id));
            put_i32(r, 0x08, type);
            put_str(r, 0x0c, 32, c.name);
            put_str(r, 0x2c, 64, message);
            send(id, mid::GenericChatFwdMessage, r);
        }
        return;
    }
    case mid::BinaryMessage: {
        // Medius 2.11 BinaryMessage (4:0x16, 0x1c0B) -> BinaryFwdMessage (4:0x17, 0x1b0B).
        if (!c.account_id || !valid_key() || b.size() != 0x1c0) break;
        const std::int32_t type = get_i32(b, 0x28);
        const std::int32_t target = get_i32(b, 0x2c);
        const std::int32_t msg_size = std::clamp(get_i32(b, 0x30), 0, 396);
        if (type < 0 || type > 4 || msg_size <= 0) break;
        const auto room = channel_of(c);
        if (type == 0 && !room && !c.world_id) break;
        const auto* sender_clan = (type == 3) ? social_.clan_for(c.account_id) : nullptr;
        for (const auto& [id, other] : conns_) {
            if (id == c.id || other.closing || other.game_id != c.game_id || !other.account_id) continue;
            if (social_.ignored(other.account_id).contains(c.account_id)) continue;
            if (type == 0 && !((room != 0 && channel_of(other) == room) ||
                               (c.world_id != 0 && other.world_id == c.world_id)))
                continue;
            if (type == 1 && target != static_cast<std::int32_t>(other.account_id)) continue;
            if (type == 3 && (!sender_clan || social_.clan_for(other.account_id) != sender_clan)) continue;
            if (type == 4 && !social_.is_contact(c.account_id, other.account_id)) continue;
            auto r = response(b, 0x1b0);
            put_i32(r, 0x18, type);
            put_i32(r, 0x1c, static_cast<std::int32_t>(c.account_id));
            put_i32(r, 0x20, msg_size);
            std::copy_n(b.begin() + 0x34, static_cast<std::size_t>(msg_size), r.begin() + 0x24);
            send(id, mid::BinaryFwdMessage, r);
        }
        return;
    }
    case mid::sfco::BinaryMessage: {
        if (!c.account_id || !valid_key() || b.size() <= 0x32) break;
        std::size_t hdr = 0;
        std::int32_t type = -1;
        std::int32_t target = 0;
        std::size_t payload_len = 0;
        auto match_bin = [&](std::size_t off) {
            if (b.size() <= off) return false;
            const std::size_t rem = b.size() - off;
            if (rem == 0 || rem > 400) return false;
            const std::int32_t tp = get_i32(b, off - 12);
            const std::int32_t tg = get_i32(b, off - 8);
            const std::int32_t dl = get_i32(b, off - 4);
            if (tp < 0 || tp > 4 || dl <= 0 || static_cast<std::size_t>(dl) != rem) return false;
            hdr = off;
            type = tp;
            target = tg;
            payload_len = rem;
            return true;
        };
        if (!match_bin(0x32) && !match_bin(0x34)) break;
        const auto room = channel_of(c);
        if (type == 0 && !room) break;
        const auto* sender_clan = (type == 3) ? social_.clan_for(c.account_id) : nullptr;
        for (const auto& [id, other] : conns_) {
            if (id == c.id || other.closing || other.game_id != c.game_id || !other.account_id) continue;
            if (social_.ignored(other.account_id).contains(c.account_id)) continue;
            if (type == 0 && channel_of(other) != room) continue;
            if (type == 1 && target != static_cast<std::int32_t>(other.account_id)) continue;
            if (type == 3 && (!sender_clan || social_.clan_for(other.account_id) != sender_clan)) continue;
            if (type == 4 && !social_.is_contact(c.account_id, other.account_id)) continue;
            auto r = response(b, 0x21 + payload_len);
            put_i32(r, 0x15, type);
            put_i32(r, 0x19, static_cast<std::int32_t>(c.account_id));
            put_i32(r, 0x1d, static_cast<std::int32_t>(payload_len));
            std::copy(b.begin() + static_cast<std::ptrdiff_t>(hdr), b.end(), r.begin() + 0x21);
            send(id, mid::sfco::BinaryMessageReceived, r);
        }
        return;
    }
    case mid::sfco::CreateGame:
        if (b.size() != 0xe8) break;
        if (!valid_key() || !channel_of(c)) return deny(mid::sfco::CreateGameResponse, msize::CreateGameResponse);
        on_sfco_create_game(c, b);
        return;
    case mid::WorldReport: {
        if (!c.account_id || b.size() != 0x194 || !valid_key(0)) break;
        const auto world = static_cast<std::uint32_t>(get_i32(b, 0x14));
        const auto it = games_.find(world);
        if (world != c.world_id || it == games_.end() || it->second.host_conn != c.id) return;
        const std::string gname = get_str(b, 0x1c, 64);
        if (!gname.empty()) it->second.game_name = gname;
        it->second.game_stats.assign(b.begin() + 0x5c, b.begin() + 0x15c);
        const std::int32_t ws = get_i32(b, 0x190);
        if (ws == kWorldClosed) {
            if (games::is_psp_syphon(it->second.app_id)) {
                it->second.world_status = kWorldClosed;
                it->second.in_progress = true;
                broadcast_roster();
            } else {
                close_world(world, "world report closed");
            }
            return;
        }
        if (ws == kWorldStaging || ws == kWorldActive) {
            it->second.world_status = ws;
            it->second.in_progress = (ws == kWorldActive);
            broadcast_roster();
        }
        return;
    }
    case mid::sfco::WorldReport: {
        if (!c.account_id || b.size() != 0x180) break;
        const auto world = static_cast<std::uint32_t>(get_i32(b, 0));
        const auto it = games_.find(world);
        if (world != c.world_id || it == games_.end() || it->second.host_conn != c.id) return;
        const std::string gname = get_str(b, 0x08, 64);
        if (!gname.empty()) it->second.game_name = gname;
        it->second.game_stats.assign(b.begin() + 0x48, b.begin() + 0x148);
        const std::int32_t min_p = get_i32(b, 0x148);
        const std::int32_t max_p = get_i32(b, 0x14c);
        if (min_p >= 0 && max_p >= 1 && min_p <= max_p && max_p <= std::max(config_.max_players, 8)) {
            it->second.min_players = min_p;
            it->second.max_players = max_p;
        }
        if (const std::int32_t gl = get_i32(b, 0x150); gl != 0) it->second.game_level = gl;
        if (const std::int32_t sl = get_i32(b, 0x154); sl != 0) it->second.skill_level = sl;
        if (const std::int32_t rs = get_i32(b, 0x158); rs != 0) it->second.rules_set = rs;
        bool has_gf = false;
        for (std::size_t i = 0; i < it->second.generic_fields.size(); ++i) {
            if (get_i32(b, 0x15c + i * 4) != 0) has_gf = true;
        }
        if (has_gf) {
            for (std::size_t i = 0; i < it->second.generic_fields.size(); ++i) {
                if (i == 2) continue;
                it->second.generic_fields[i] = get_i32(b, 0x15c + i * 4);
            }
        }
        const std::int32_t ws = get_i32(b, 0x17c);
        if (ws == kWorldClosed) {
            it->second.world_status = kWorldClosed;
            it->second.in_progress = true;
            broadcast_roster();
            return;
        }
        if (ws == kWorldStaging || ws == kWorldActive) {
            it->second.world_status = ws;
            it->second.in_progress = (ws == kWorldActive);
            broadcast_roster();
        }
        return;
    }
    case mid::sfco::SetGameListFilter: {
        if (b.size() != 0x28) break;
        if (!c.account_id) return deny(mid::sfco::SetGameListFilterResponse, 0x20);
        Conn::SfcoGameFilter flt;
        flt.active = true;
        flt.field = get_i32(b, 0x18);
        flt.mask = static_cast<std::uint32_t>(get_i32(b, 0x1c));
        flt.op = get_i32(b, 0x20);
        flt.value = get_i32(b, 0x24);
        c.sfco_game_filter = flt;
        // Replace existing filter on the same field to prevent contradictory accumulation across polls.
        for (auto it = c.sfco_game_filters.begin(); it != c.sfco_game_filters.end();) {
            if (it->second.field == flt.field) it = c.sfco_game_filters.erase(it);
            else ++it;
        }
        const std::int32_t fid = c.next_sfco_filter_id++;
        c.sfco_game_filters[fid] = flt;
        auto r = response(b, 0x20);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, fid);
        send(c.id, mid::sfco::SetGameListFilterResponse, r);
        return;
    }
    case mid::sfco::ClearGameListFilter:
    case mid::ClearGameListFilter: {
        const std::uint16_t resp_type = (frame.type == mid::sfco::ClearGameListFilter)
                                            ? mid::sfco::ClearGameListFilterResponse
                                            : mid::ClearGameListFilterResponse;
        if (b.size() != 0x1c && b.size() != 0x2c) break;
        if ((b.size() == 0x2c && !valid_key()) || !c.account_id) return deny(resp_type, 0x1c);
        const std::int32_t fid = (b.size() == 0x1c) ? get_i32(b, 0x18) : get_i32(b, 0x28);
        if (fid <= 0) {
            c.sfco_game_filters.clear();
            c.sfco_game_filter = {};
        } else {
            c.sfco_game_filters.erase(fid);
            if (c.sfco_game_filters.empty()) c.sfco_game_filter = {};
            else c.sfco_game_filter = c.sfco_game_filters.rbegin()->second;
        }
        auto r = response(b, 0x1c);
        put_i32(r, 0x18, status::Success);
        send(c.id, resp_type, r);
        return;
    }
    case mid::GameList:
        if (b.size() != msize::GameList) break;
        if (!valid_key() || !channel_of(c)) {
            auto r = response(b, msize::GameListResponse);
            put_i32(r, kStatusOffset, status::RequestDenied);
            r[0x6c] = 1;
            send(c.id, mid::GameListResponse, r);
        } else {
            on_game_list(c, b);
        }
        return;
    case mid::sfco::Games:
        if (b.size() != 0x1a) break;
        if (!channel_of(c)) {
            auto r = response(b, 0x1a4);
            put_i32(r, kStatusOffset, status::RequestDenied);
            r[0x1a0] = 1;
            send(c.id, mid::sfco::GamesResponse, r);
        } else on_game_list_extra_info(c, b);
        return;
    case mid::GameInfo:
    case mid::sfco::GameInfo: {
        const bool ext_info = (frame.type == mid::sfco::GameInfo);
        if (b.size() != msize::GameInfo) break;
        if (!valid_key() || !channel_of(c))
            return deny(ext_info ? mid::sfco::GameInfoResponse : mid::GameInfoResponse,
                        ext_info ? 0x1a0 : msize::GameInfoResponse);
        on_game_info(c, b, ext_info);
        return;
    }
    case mid::JoinGameRequest: {
        if (b.size() != msize::JoinGame) break;
        const auto* module = find_game_module(c.game_id);
        if (!valid_key() || !channel_of(c) || get_i32(b, 0x50) != 4 || !module || module->status != "online")
            return deny(mid::JoinGameResponse, msize::JoinGameResponse);
        on_join_game(c, b);
        return;
    }
    case mid::EndGameReport:
        if (b.size() != 0x7c || !c.account_id || !(get_str(b, 0, kSessionKeyLength).empty() || valid_key(0))) break;
        if (c.world_id != 0 && static_cast<std::uint32_t>(get_i32(b, 0x14)) == c.world_id) {
            leave_world(c);
            broadcast_roster();
        }
        return;
    case mid::GetBuddyList: {
        if (b.size() != 0x26) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetBuddyListResponse, 0x48);
        const std::string scope = account_game_scope(c.game_id);
        std::vector<const Account*> list;
        for (const std::uint32_t id : social_.contacts(c.account_id)) {
            if (const Account* a = accounts_.find(id);
                a && (a->can_access_game(c.game_id, !scope.empty()) ||
                      (conn_of_account(id) && !conn_of_account(id)->closing && conn_of_account(id)->game_id == c.game_id)))
                list.push_back(a);
        }
        if (list.empty()) {
            empty_list(mid::GetBuddyListResponse, 0x48, 0x44);
            return;
        }
        for (std::size_t i = 0; i < list.size(); ++i) {
            auto r = response(b, 0x48);
            put_i32(r, 0x18, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
            put_str(r, 0x20, 32, list[i]->name);
            if (const Conn* o = conn_of_account(list[i]->id); o && !o->closing && o->game_id == c.game_id) {
                put_i32(r, 0x40, o->world_id ? 3 : (channel_of(*o) ? 2 : 1));
            }
            r[0x44] = (i + 1 == list.size()) ? 1 : 0;
            send(c.id, mid::GetBuddyListResponse, r);
        }
        return;
    }
    case mid::GetBuddyListExtraInfo: {
        if (b.size() != msize::GetBuddyListExtraInfo) break;
        if (!c.account_id) {
            empty_list(mid::GetBuddyListExtraInfoResponse, msize::GetBuddyListExtraInfoResponse, 0xcc);
            return;
        }
        const std::string scope = account_game_scope(c.game_id);
        std::vector<const Account*> list;
        for (const std::uint32_t id : social_.contacts(c.account_id)) {
            if (const Account* a = accounts_.find(id);
                a && (a->can_access_game(c.game_id, !scope.empty()) ||
                      (conn_of_account(id) && !conn_of_account(id)->closing && conn_of_account(id)->game_id == c.game_id)))
                list.push_back(a);
        }
        if (list.empty()) {
            empty_list(mid::GetBuddyListExtraInfoResponse, msize::GetBuddyListExtraInfoResponse, 0xcc);
            return;
        }
        for (std::size_t i = 0; i < list.size(); ++i) {
            auto r = response(b, msize::GetBuddyListExtraInfoResponse);
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
            put_str(r, 0x20, 32, list[i]->name);
            if (const Conn* o = conn_of_account(list[i]->id); o && !o->closing && o->game_id == c.game_id) {
                put_i32(r, 0x40, o->world_id ? 3 : (channel_of(*o) ? 2 : 1));
                const std::uint32_t ch_id = channel_of(*o);
                const auto ch_it = ch_id ? channels_.find(ch_id) : channels_.end();
                if (ch_id) {
                    put_i32(r, 0x44, static_cast<std::int32_t>(ch_id));
                    put_str(r, 0x4c, 64, ch_it != channels_.end() ? ch_it->second.name : config_.server_name);
                }
                if (o->world_id) {
                    put_i32(r, 0x48, static_cast<std::int32_t>(o->world_id));
                    if (const auto g = games_.find(o->world_id); g != games_.end())
                        put_str(r, 0x8c, 64, g->second.game_name);
                }
            }
            r[0xcc] = (i + 1 == list.size()) ? 1 : 0;
            send(c.id, mid::GetBuddyListExtraInfoResponse, r);
        }
        return;
    }
    case mid::AddToBuddyList: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::AddToBuddyListResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const Account* a = accounts_.find(target);
        const std::string scope = account_game_scope(c.game_id);
        const bool allowed = a && (a->can_access_game(c.game_id, !scope.empty()) ||
                                   (conn_of_account(target) && !conn_of_account(target)->closing &&
                                    conn_of_account(target)->game_id == c.game_id));
        auto r = response(b, 0x1c);
        std::int32_t code = status::Success;
        if (!allowed || target == c.account_id) {
            code = status::AccountNotFound;
        } else if (!social_.add_contacts(c.account_id, target)) {
            code = status::RequestDenied;
        } else {
            save_social();
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::AddToBuddyListResponse, r);
        return;
    }
    case mid::RemoveFromBuddyList: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::RemoveFromBuddyListResponse, 0x1c);
        const auto other = static_cast<std::uint32_t>(get_i32(b, 0x28));
        auto r = response(b, 0x1c);
        std::int32_t code = kMediusNoResult;
        if (social_.remove_contact(c.account_id, other)) {
            code = status::Success;
            save_social();
            log("contacts: " + c.name + " removed account " + std::to_string(other));
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::RemoveFromBuddyListResponse, r);
        return;
    }
    case mid::AddToBuddyListConfirmation:
    case mid::sfco::BuddyGetPermission: {
        if (b.size() != 0x30) break;
        const std::uint16_t resp_type = (frame.type == mid::sfco::BuddyGetPermission)
                                            ? mid::sfco::BuddyGetPermissionResponse
                                            : mid::AddToBuddyListConfirmationResponse;
        auto r = response(b, 0x40);
        if (!valid_key() || !c.account_id) {
            put_i32(r, kStatusOffset, status::RequestDenied);
            put_i32(r, 0x1c, -1);
            send(c.id, resp_type, r);
            return;
        }
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const std::int32_t add_type = get_i32(b, 0x2c) != 0 ? get_i32(b, 0x2c) : 1;
        const Account* a = accounts_.find(target);
        const std::string scope = account_game_scope(c.game_id);
        const bool allowed = a && (a->can_access_game(c.game_id, !scope.empty()) ||
                                   (conn_of_account(target) && !conn_of_account(target)->closing &&
                                    conn_of_account(target)->game_id == c.game_id));
        std::int32_t code = status::Success;
        if (!allowed || target == c.account_id) {
            code = status::AccountNotFound;
        } else if (social_.is_contact(c.account_id, target)) {
            code = status::DataAlreadyExists;
        } else if (!social_.invite(c.account_id, target, clock_ ? clock_() : 0)) {
            code = (social_.invitations(target).size() >= SocialStore::kMaxInvitations)
                       ? status::RequestDenied
                       : status::DataAlreadyExists;
        } else {
            save_social();
            log("contacts: " + c.name + " invited " + a->name);
            if (Conn* invitee = conn_of_account(target);
                invitee && !invitee->closing && invitee->game_id == c.game_id) {
                std::vector<std::uint8_t> fwd(msize::AddToBuddyListFwdConfirmation, 0);
                put_str(fwd, 0x00, kMessageIdLength, "0");
                put_i32(fwd, 0x18, static_cast<std::int32_t>(c.account_id));
                put_str(fwd, 0x1c, 32, c.name);
                put_i32(fwd, 0x3c, add_type);
                send(invitee->id, mid::AddToBuddyListFwdConfirmation, fwd);
            }
        }
        // Medius 3.02 (0x4cdc5c cBuddyInviteTask::OnBuddyGetPermission + 0x4ef76c callback):
        // +0x18 StatusCode (0 -> task m_State 0x64 = 100), +0x1c AccountID, +0x20 AccountName[32].
        put_i32(r, kStatusOffset, code);
        if (a) {
            put_i32(r, 0x1c, static_cast<std::int32_t>(a->id));
            put_str(r, 0x20, 32, a->name);
        } else {
            put_i32(r, 0x1c, -1);
        }
        send(c.id, resp_type, r);
        return;
    }
    case mid::AddToBuddyListFwdConfirmationResponse: {
        // MediusBuddyAddConfirmation (4:0x07, 0x38B, no reply):
        // +0x18 StatusCode (2 accepted, -985/-984 declined), +0x1c SessionKey[17], +0x30 OriginatorAccountID, +0x34 AddType.
        // Dark Mirror swBuddyList::sendPermissionResponse (0x49d33c) leaves SessionKey[17] at +0x1c zeroed.
        if (b.size() != 0x38 || !c.account_id || !(get_str(b, 0x1c, kSessionKeyLength).empty() || valid_key(0x1c)))
            break;
        const std::int32_t answer = get_i32(b, 0x18);
        const auto from = static_cast<std::uint32_t>(get_i32(b, 0x30));
        if (!social_.take_invitation(from, c.account_id)) return;
        const bool accepted = (answer >= 0);
        if (accepted) (void)social_.add_contacts(from, c.account_id);
        save_social();
        log("contacts: " + c.name + (accepted ? " accepted " : " declined ") + "buddy invitation from #" +
            std::to_string(from));
        return;
    }
    case mid::GetBuddyInvitations: {
        if (b.size() != kMessageIdLength) break;
        if (!c.account_id) {
            empty_list(mid::GetBuddyInvitationsResponse, 0x48, 0x44);
            return;
        }
        const std::string scope = account_game_scope(c.game_id);
        std::vector<std::pair<std::uint32_t, const Account*>> list;
        for (const auto& inv : social_.invitations(c.account_id)) {
            if (const Account* a = accounts_.find(inv.from);
                a && (a->can_access_game(c.game_id, !scope.empty()) ||
                      (conn_of_account(inv.from) && !conn_of_account(inv.from)->closing &&
                       conn_of_account(inv.from)->game_id == c.game_id))) {
                list.emplace_back(inv.from, a);
            }
        }
        if (list.empty()) {
            empty_list(mid::GetBuddyInvitationsResponse, 0x48, 0x44);
            return;
        }
        for (std::size_t i = 0; i < list.size(); ++i) {
            auto r = response(b, 0x48);
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i].first));
            put_str(r, 0x20, 32, list[i].second->name);
            put_i32(r, 0x40, 1);
            r[0x44] = (i + 1 == list.size()) ? 1 : 0;
            send(c.id, mid::GetBuddyInvitationsResponse, r);
        }
        return;
    }
    case mid::GetIgnoreList: {
        if (b.size() != 0x26) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetIgnoreListResponse, 0x48);
        const std::string scope = account_game_scope(c.game_id);
        std::vector<const Account*> list;
        for (const std::uint32_t id : social_.ignored(c.account_id)) {
            if (const Account* a = accounts_.find(id);
                a && (a->can_access_game(c.game_id, !scope.empty()) ||
                      (conn_of_account(id) && !conn_of_account(id)->closing && conn_of_account(id)->game_id == c.game_id)))
                list.push_back(a);
        }
        if (list.empty()) {
            empty_list(mid::GetIgnoreListResponse, 0x48, 0x44);
            return;
        }
        for (std::size_t i = 0; i < list.size(); ++i) {
            auto r = response(b, 0x48);
            put_i32(r, 0x18, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
            put_str(r, 0x20, 32, list[i]->name);
            if (const Conn* o = conn_of_account(list[i]->id); o && !o->closing && o->game_id == c.game_id) {
                put_i32(r, 0x40, o->world_id ? 3 : (channel_of(*o) ? 2 : 1));
            }
            r[0x44] = (i + 1 == list.size()) ? 1 : 0;
            send(c.id, mid::GetIgnoreListResponse, r);
        }
        return;
    }
    case mid::AddToIgnoreList: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::AddToIgnoreListResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const Account* a = accounts_.find(target);
        const std::string scope = account_game_scope(c.game_id);
        const bool allowed = a && (a->can_access_game(c.game_id, !scope.empty()) ||
                                   (conn_of_account(target) && !conn_of_account(target)->closing &&
                                    conn_of_account(target)->game_id == c.game_id));
        auto r = response(b, 0x1c);
        std::int32_t code = status::Success;
        if (!allowed || target == c.account_id) {
            code = status::AccountNotFound;
        } else if (!social_.add_ignore(c.account_id, target)) {
            code = status::RequestDenied;
        } else {
            save_social();
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::AddToIgnoreListResponse, r);
        return;
    }
    case mid::RemoveFromIgnoreList: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::RemoveFromIgnoreListResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        auto r = response(b, 0x1c);
        if (social_.remove_ignore(c.account_id, target)) save_social();
        put_i32(r, kStatusOffset, status::Success);
        send(c.id, mid::RemoveFromIgnoreListResponse, r);
        return;
    }
    case mid::CreateClan: {
        if (b.size() != 0x4c) break;
        if (!valid_key() || !c.account_id) return deny(mid::CreateClanResponse, 0x20);
        auto r = response(b, 0x20);
        const std::string cname = get_str(b, 0x2c, 32);
        const auto [code, cid] = social_.create_clan(c.account_id, cname, {}, c.game_id);
        if (code == status::Success) {
            save_social();
            log("cell: " + c.name + " (" + c.game_id + ") created cell " + std::to_string(cid) + " '" + cname + "'");
        }
        put_i32(r, kStatusOffset, code);
        put_i32(r, 0x1c, static_cast<std::int32_t>(cid));
        send(c.id, mid::CreateClanResponse, r);
        return;
    }
    case mid::DisbandClan: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::DisbandClanResponse, 0x1c);
        const auto cid = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto* existing = social_.clan(cid);
        auto r = response(b, 0x1c);
        std::int32_t code = status::ClanNotFound;
        if (existing && (existing->game_id.empty() || existing->game_id == c.game_id)) {
            code = social_.disband_clan(c.account_id, cid);
            if (code == status::Success) {
                save_social();
                log("cell: " + c.name + " (" + c.game_id + ") disbanded cell " + std::to_string(cid));
            }
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::DisbandClanResponse, r);
        return;
    }
    case mid::GetClanByID: {
        if (b.size() != 0x30) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetClanByIDResponse, 0x168);
        const auto cid = static_cast<std::uint32_t>(get_i32(b, 0x2c));
        const auto* clan = social_.clan(cid);
        if (clan && !clan->game_id.empty() && clan->game_id != c.game_id) clan = nullptr;
        auto r = response(b, 0x168);
        put_i32(r, kStatusOffset, clan ? status::Success : status::ClanNotFound);
        if (clan) {
            put_i32(r, 0x1c, c.app_id);
            put_str(r, 0x20, 32, clan->name);
            put_i32(r, 0x40, static_cast<std::int32_t>(clan->leader));
            if (const Account* leader = accounts_.find(clan->leader)) put_str(r, 0x44, 32, leader->name);
            std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x64);
            put_i32(r, 0x164, 0);
        }
        send(c.id, mid::GetClanByIDResponse, r);
        return;
    }
    case mid::GetClanByName: {
        if (b.size() != 0x4c) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetClanByNameResponse, 0x148);
        const auto* clan = social_.clan_by_name(get_str(b, 0x2c, 32), c.game_id);
        auto r = response(b, 0x148);
        put_i32(r, kStatusOffset, clan ? status::Success : status::ClanNotFound);
        if (clan) {
            put_i32(r, 0x1c, static_cast<std::int32_t>(clan->id));
            put_i32(r, 0x20, static_cast<std::int32_t>(clan->leader));
            if (const Account* leader = accounts_.find(clan->leader)) put_str(r, 0x24, 32, leader->name);
            std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x44);
            put_i32(r, 0x144, 0);
        }
        send(c.id, mid::GetClanByNameResponse, r);
        return;
    }
    case mid::TransferClanLeadership: {
        if (b.size() != 0x4c) break;
        if (!valid_key() || !c.account_id) return deny(mid::TransferClanLeadershipResponse, 0x1c);
        auto new_leader = static_cast<std::uint32_t>(get_i32(b, 0x28));
        if (!new_leader) {
            if (const Account* by_name = accounts_.find(get_str(b, 0x2c, 32), account_game_scope(c.game_id)))
                new_leader = by_name->id;
        }
        auto r = response(b, 0x1c);
        const std::int32_t code = social_.transfer_clan_leadership(c.account_id, new_leader);
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::TransferClanLeadershipResponse, r);
        return;
    }
    case mid::AddPlayerToClan: {
        if (b.size() != 0xf4) break;
        if (!valid_key() || !c.account_id) return deny(mid::AddPlayerToClanResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const Account* a = accounts_.find(target);
        auto r = response(b, 0x1c);
        std::int32_t code = status::AccountNotFound;
        if (a && a->can_access_game(c.game_id, true)) {
            code = social_.add_clan_member(c.account_id, target);
            if (code == status::Success) save_social();
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::AddPlayerToClanResponse, r);
        return;
    }
    case mid::RemovePlayerFromClan: {
        if (b.size() != 0x30) break;
        if (!valid_key() || !c.account_id) return deny(mid::RemovePlayerFromClanResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto cid = static_cast<std::uint32_t>(get_i32(b, 0x2c));
        const auto* clan = social_.clan(cid);
        auto r = response(b, 0x1c);
        std::int32_t code = status::ClanNotFound;
        if (clan && (clan->game_id.empty() || clan->game_id == c.game_id)) {
            code = social_.remove_clan_member(c.account_id, cid, target);
            if (code == status::Success) save_social();
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::RemovePlayerFromClanResponse, r);
        return;
    }
    case mid::InvitePlayerToClan: {
        if (b.size() != 0xf4) break;
        if (!valid_key() || !c.account_id) return deny(mid::InvitePlayerToClanResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const Account* a = accounts_.find(target);
        auto r = response(b, 0x1c);
        std::int32_t code = status::AccountNotFound;
        if (a && a->can_access_game(c.game_id, true)) {
            const auto [icode, inv_id] = social_.invite_to_clan(c.account_id, target, get_str(b, 0x2c, 200));
            (void)inv_id;
            code = icode;
            if (code == status::Success) {
                save_social();
                log("cell: " + c.name + " (" + c.game_id + ") invited " + a->name);
            }
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::InvitePlayerToClanResponse, r);
        return;
    }
    case mid::CheckMyClanInvitations: {
        if (b.size() != 0x30) break;
        if (!valid_key() || !c.account_id) return deny(mid::CheckMyClanInvitationsResponse, 0x118);
        std::vector<SocialStore::ClanInvitation> list;
        for (const auto& inv : social_.clan_invitations(c.account_id)) {
            const auto* clan = social_.clan(inv.clan);
            if (clan && (clan->game_id.empty() || clan->game_id == c.game_id)) list.push_back(inv);
        }
        const auto [start_idx, end_idx] = paged_bounds(get_i32(b, 0x28), get_i32(b, 0x2c), list.size());
        if (start_idx >= end_idx) {
            empty_list(mid::CheckMyClanInvitationsResponse, 0x118, 0x114);
            return;
        }
        for (std::size_t i = start_idx; i < end_idx; ++i) {
            auto r = response(b, 0x118);
            const auto* clan = social_.clan(list[i].clan);
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i].id));
            put_i32(r, 0x20, static_cast<std::int32_t>(list[i].clan));
            put_i32(r, 0x24, 0);
            put_str(r, 0x28, 200, list[i].message);
            if (clan) {
                put_i32(r, 0xf0, static_cast<std::int32_t>(clan->leader));
                if (const Account* leader = accounts_.find(clan->leader)) put_str(r, 0xf4, 32, leader->name);
            }
            r[0x114] = (i + 1 == end_idx) ? 1 : 0;
            send(c.id, mid::CheckMyClanInvitationsResponse, r);
        }
        return;
    }
    case mid::RespondToClanInvitation: {
        if (b.size() != 0xf8) break;
        if (!valid_key() || !c.account_id) return deny(mid::RespondToClanInvitationResponse, 0x1c);
        auto inv_id = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const bool accept = (get_i32(b, 0x2c) == 1);
        for (const auto& inv : social_.clan_invitations(c.account_id)) {
            const auto* clan = social_.clan(inv.clan);
            if (!clan || (!clan->game_id.empty() && clan->game_id != c.game_id)) continue;
            if (inv.id == inv_id || clan->leader == inv_id) {
                inv_id = inv.id;
                break;
            }
        }
        auto r = response(b, 0x1c);
        const std::int32_t code = social_.answer_clan_invitation(c.account_id, inv_id, accept);
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::RespondToClanInvitationResponse, r);
        return;
    }
    case mid::RevokeClanInvitation: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::RevokeClanInvitationResponse, 0x1c);
        const auto target = static_cast<std::uint32_t>(get_i32(b, 0x28));
        auto r = response(b, 0x1c);
        const std::int32_t code = social_.revoke_clan_invitation(c.account_id, target);
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::RevokeClanInvitationResponse, r);
        return;
    }
    case mid::GetClanInvitationsSent: {
        if (b.size() != 0x30) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetClanInvitationsSentResponse, 0x114);
        const auto list = social_.clan_invitations_sent(c.account_id);
        const auto [start_idx, end_idx] = paged_bounds(get_i32(b, 0x28), get_i32(b, 0x2c), list.size());
        if (start_idx >= end_idx) {
            empty_list(mid::GetClanInvitationsSentResponse, 0x114, 0x110);
            return;
        }
        for (std::size_t i = start_idx; i < end_idx; ++i) {
            auto r = response(b, 0x114);
            put_i32(r, 0x18, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(list[i].account));
            if (const Account* a = accounts_.find(list[i].account)) put_str(r, 0x20, 32, a->name);
            put_str(r, 0x40, 200, list[i].message);
            put_i32(r, 0x108, 0);
            put_i32(r, 0x10c, static_cast<std::int32_t>(list[i].id));
            r[0x110] = (i + 1 == end_idx) ? 1 : 0;
            send(c.id, mid::GetClanInvitationsSentResponse, r);
        }
        return;
    }
    case mid::GetMyClans: {
        if (b.size() != msize::GetMyClans) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetMyClansResponse, msize::GetMyClansResponse);
        const auto* clan = social_.clan_for(c.account_id);
        if (clan && !clan->game_id.empty() && clan->game_id != c.game_id) clan = nullptr;
        const auto [start_idx, end_idx] = paged_bounds(get_i32(b, 0x28), get_i32(b, 0x2c), clan ? 1u : 0u);
        if (!clan || start_idx >= end_idx) {
            empty_list(mid::GetMyClansResponse, msize::GetMyClansResponse, 0x16c);
            return;
        }
        auto r = response(b, msize::GetMyClansResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(clan->id));
        put_i32(r, 0x20, c.app_id);
        put_str(r, 0x24, 32, clan->name);
        put_i32(r, 0x44, static_cast<std::int32_t>(clan->leader));
        if (const Account* leader = accounts_.find(clan->leader)) put_str(r, 0x48, 32, leader->name);
        std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x68);
        put_i32(r, 0x168, 0);
        r[0x16c] = 1;
        send(c.id, mid::GetMyClansResponse, r);
        return;
    }
    case mid::GetClanMemberListExtraInfo: {
        if (b.size() != 0x24) break;
        if (!c.account_id) return deny(mid::GetClanMemberListExtraInfoResponse, 0x1dc);
        ensure_psp_stats_loaded();
        const auto cid = static_cast<std::uint32_t>(get_i32(b, 0x18));
        const auto* clan = social_.clan(cid);
        if (clan && !clan->game_id.empty() && clan->game_id != c.game_id) clan = nullptr;
        std::vector<const Account*> members;
        if (clan) {
            for (const std::uint32_t mid_acc : clan->members) {
                if (const Account* a = accounts_.find(mid_acc)) members.push_back(a);
            }
        }
        if (!clan || members.empty()) {
            auto r = response(b, 0x1dc);
            put_i32(r, kStatusOffset, clan ? kMediusNoResult : status::ClanNotFound);
            r[0x1d8] = 1;
            send(c.id, mid::GetClanMemberListExtraInfoResponse, r);
            return;
        }
        for (std::size_t i = 0; i < members.size(); ++i) {
            auto r = response(b, 0x1dc);
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(members[i]->id));
            put_str(r, 0x20, 32, members[i]->name);
            const std::vector<std::uint8_t>* prof = nullptr;
            if (const Conn* o = conn_of_account(members[i]->id); o && !o->closing && o->game_id == c.game_id) {
                if (!o->sfco_profile.empty()) prof = &o->sfco_profile;
                put_i32(r, 0x140, o->world_id ? 3 : (channel_of(*o) ? 2 : 1));
                const std::uint32_t ch_id = channel_of(*o);
                const auto ch_it = ch_id ? channels_.find(ch_id) : channels_.end();
                if (ch_id) {
                    put_i32(r, 0x144, static_cast<std::int32_t>(ch_id));
                    put_str(r, 0x14c, 64, ch_it != channels_.end() ? ch_it->second.name : config_.server_name);
                }
                if (o->world_id) {
                    put_i32(r, 0x148, static_cast<std::int32_t>(o->world_id));
                    if (const auto g = games_.find(o->world_id); g != games_.end())
                        put_str(r, 0x18c, 64, g->second.game_name);
                }
            }
            if (!prof) {
                if (const auto pit = account_sfco_profile_.find(members[i]->id); pit != account_sfco_profile_.end())
                    prof = &pit->second;
            }
            if (prof && !prof->empty()) {
                std::copy_n(prof->begin(), std::min<std::size_t>(prof->size(), 256), r.begin() + 0x40);
            }
            put_i32(r, 0x1cc, 0);
            put_i32(r, 0x1d0, static_cast<std::int32_t>(i + 1));
            put_i32(r, 0x1d4, static_cast<std::int32_t>(members.size()));
            r[0x1d8] = (i + 1 == members.size()) ? 1 : 0;
            send(c.id, mid::GetClanMemberListExtraInfoResponse, r);
        }
        return;
    }
    case mid::GetMyClanMessages: {
        if (b.size() != msize::GetMyClanMessages) break;
        const bool is_med211 = (c.game_id == "sfdm");
        const std::uint16_t resp_type = is_med211 ? mid::GetMyClanMessagesResponse : mid::sfco::ClanMessagesResponse;
        const std::size_t resp_sz = is_med211 ? msize::GetMyClanMessagesResponse : 0xea;
        const std::size_t st_off = is_med211 ? kStatusOffset : 0x15;
        const std::size_t eol_off = is_med211 ? 0xe8 : 0xe9;
        if (!valid_key() || !c.account_id) {
            auto r = response(b, resp_sz);
            put_i32(r, st_off, status::RequestDenied);
            r[eol_off] = 1;
            send(c.id, resp_type, r);
            return;
        }
        const auto req_cid = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto* clan = req_cid ? social_.clan(req_cid) : social_.clan_for(c.account_id);
        if (clan && (!clan->members.contains(c.account_id) ||
                     (!clan->game_id.empty() && clan->game_id != c.game_id))) {
            clan = nullptr;
        }
        if (!clan || clan->notes.empty()) {
            empty_list(resp_type, resp_sz, eol_off, st_off);
            return;
        }
        const auto [start_idx, end_idx] = paged_bounds(get_i32(b, 0x2c), get_i32(b, 0x30), clan->notes.size());
        if (start_idx >= end_idx) {
            empty_list(resp_type, resp_sz, eol_off, st_off);
            return;
        }
        for (std::size_t i = start_idx; i < end_idx; ++i) {
            auto r = response(b, resp_sz);
            put_i32(r, st_off, status::Success);
            if (is_med211) {
                put_i32(r, 0x1c, static_cast<std::int32_t>(clan->notes[i].id));
                put_str(r, 0x20, 200, clan->notes[i].text);
            } else {
                put_i32(r, 0x19, static_cast<std::int32_t>(clan->notes[i].id));
                put_i32(r, 0x1d, 0);
                put_str(r, 0x21, 200, clan->notes[i].text);
            }
            r[eol_off] = (i + 1 == end_idx) ? 1 : 0;
            send(c.id, resp_type, r);
        }
        return;
    }
    case mid::GetAllClanMessages: {
        if (b.size() != msize::GetAllClanMessages) break;
        if (!valid_key() || !c.account_id) {
            auto r = response(b, msize::GetAllClanMessagesResponse);
            put_i32(r, kStatusOffset, status::RequestDenied);
            r[0xec] = 1;
            send(c.id, mid::GetAllClanMessagesResponse, r);
            return;
        }
        const auto* clan = social_.clan_for(c.account_id);
        if (clan && !clan->game_id.empty() && clan->game_id != c.game_id) clan = nullptr;
        if (!clan || clan->notes.empty()) {
            empty_list(mid::GetAllClanMessagesResponse, msize::GetAllClanMessagesResponse, 0xec);
            return;
        }
        const auto [start_idx, end_idx] = paged_bounds(get_i32(b, 0x28), get_i32(b, 0x2c), clan->notes.size());
        if (start_idx >= end_idx) {
            empty_list(mid::GetAllClanMessagesResponse, msize::GetAllClanMessagesResponse, 0xec);
            return;
        }
        for (std::size_t i = start_idx; i < end_idx; ++i) {
            auto r = response(b, msize::GetAllClanMessagesResponse);
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(clan->notes[i].id));
            put_str(r, 0x20, 200, clan->notes[i].text);
            put_i32(r, 0xe8, 0);
            r[0xec] = (i + 1 == end_idx) ? 1 : 0;
            send(c.id, mid::GetAllClanMessagesResponse, r);
        }
        return;
    }
    case mid::SendClanMessage: {
        if (b.size() != 0xee) break;
        if (!valid_key() || !c.account_id) return deny(mid::SendClanMessageResponse, 0x1c);
        auto r = response(b, 0x1c);
        const auto [code, nid] = social_.add_clan_note(c.account_id, get_str(b, 0x26, 200));
        (void)nid;
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::SendClanMessageResponse, r);
        return;
    }
    case mid::ModifyClanMessage: {
        if (b.size() != 0xf4) break;
        if (!valid_key() || !c.account_id) return deny(mid::ModifyClanMessageResponse, 0x1c);
        const auto note_id = static_cast<std::uint32_t>(get_i32(b, 0x28));
        auto r = response(b, 0x1c);
        const std::int32_t code = social_.modify_clan_note(c.account_id, note_id, get_str(b, 0x2c, 200));
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::ModifyClanMessageResponse, r);
        return;
    }
    case mid::DeleteClanMessage: {
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::DeleteClanMessageResponse, 0x1c);
        const auto note_id = static_cast<std::uint32_t>(get_i32(b, 0x28));
        auto r = response(b, 0x1c);
        const std::int32_t code = social_.delete_clan_note(c.account_id, note_id);
        if (code == status::Success) save_social();
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::DeleteClanMessageResponse, r);
        return;
    }
    case mid::UpdateClanStats: {
        if (b.size() != 0x12c) break;
        if (!valid_key() || !c.account_id) return deny(mid::UpdateClanStatsResponse, 0x1c);
        const auto cid = static_cast<std::uint32_t>(get_i32(b, 0x28));
        const auto* clan = cid ? social_.clan(cid) : social_.clan_for(c.account_id);
        auto r = response(b, 0x1c);
        std::int32_t code = status::ClanNotFound;
        if (clan && (clan->game_id.empty() || clan->game_id == c.game_id)) {
            code = social_.set_clan_stats(c.account_id, clan->id, b.subspan(0x2c, 256));
            if (code == status::Success) save_social();
        }
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::UpdateClanStatsResponse, r);
        return;
    }
    case mid::RequestClanTeamChallenge:
        if (b.size() != 0xf4) break;
        if (!valid_key() || !c.account_id) return deny(mid::RequestClanTeamChallengeResponse, 0x1c);
        send(c.id, mid::RequestClanTeamChallengeResponse, response(b, 0x1c));
        return;
    case mid::RespondToClanTeamChallenge:
        if (b.size() != 0xf8) break;
        if (!valid_key() || !c.account_id) return deny(mid::RespondToClanTeamChallengeResponse, 0x1c);
        send(c.id, mid::RespondToClanTeamChallengeResponse, response(b, 0x1c));
        return;
    case mid::RevokeClanTeamChallenge:
        if (b.size() != 0x2c) break;
        if (!valid_key() || !c.account_id) return deny(mid::RevokeClanTeamChallengeResponse, 0x1c);
        send(c.id, mid::RevokeClanTeamChallengeResponse, response(b, 0x1c));
        return;
    case mid::GetClanTeamChallengeHistory:
        if (b.size() != 0x38) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetClanTeamChallengeHistoryResponse, 0x28);
        empty_list(mid::GetClanTeamChallengeHistoryResponse, 0x28, 0x24);
        return;
    case mid::GetClanTeamChallenges:
        if (b.size() != 0x3c) break;
        if (!valid_key() || !c.account_id) return deny(mid::GetClanTeamChallengesResponse, 0x1c4);
        empty_list(mid::GetClanTeamChallengesResponse, 0x1c4, 0x1bc);
        return;
    case mid::UpdateLadderStatsWide:
        if (b.size() != 0x1ac) break;
        on_update_ladder_stats_wide(c, b);
        return;
    case mid::GetLadderStatsWide:
        if (b.size() != 0x20) break;
        on_get_ladder_stats_wide(c, b);
        return;
    case 0xa5:     // FileCreate (0x1d5) -> FileCreateResponse (0xa6, 0xc8)
    case 0xa7:     // FileUpload (0xc9) -> FileUploadServerReq (0xa9, 0x28)
    case 0xa8:     // FileUploadResponse client->server (0x1fc) -> FileUploadServerReq (0xa9, 0x28)
    case 0xaa:     // FileClose (0xc1) -> FileCloseResponse (0xab, 0xc8)
    case 0xac:     // FileDownload (0xc1) -> FileDownloadResponse (0xad, 0x1fc)
    case 0xae:     // FileDownloadStreaming (0xc1) -> FileDownloadStreamingResponse (0xaf, 0x1fc)
    case 0xb0:     // FileDelete (0xc1) -> FileDeleteResponse (0xb1, 0x1c)
    case 0xb2: {   // FileList (0xad) -> FileListResponse (0xb3, 0xc8)
        ensure_sfco_files_loaded();
        static constexpr std::int32_t kFileQuotaExceeded = -960;
        static constexpr std::int32_t kFileInvalidFilename = -961;
        static constexpr std::int32_t kFileDoesNotExist = -963;
        static constexpr std::int32_t kFileNoPermissions = -964;
        static constexpr std::size_t kMaxFileBytes = 65536;
        static constexpr std::size_t kMaxFilesPerAccount = 16;

        auto put_u16_le = [](std::span<std::uint8_t> dst, std::size_t off, std::uint16_t v) {
            dst[off] = static_cast<std::uint8_t>(v & 0xffu);
            dst[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
        };
        auto get_u16_le = [](std::span<const std::uint8_t> src, std::size_t off) -> std::uint16_t {
            return static_cast<std::uint16_t>(src[off] | (static_cast<std::uint16_t>(src[off + 1]) << 8));
        };
        auto valid_fname = [](std::string_view fn) {
            if (fn.empty() || fn.size() > 127 || fn.find("..") != std::string_view::npos) return false;
            return std::all_of(fn.begin(), fn.end(), [](unsigned char ch) { return ch >= 0x20 && ch <= 0x7e; });
        };
        auto write_medius_file = [&](std::span<std::uint8_t> dst, const SfcoCloudFile& f) {
            put_str(dst, 0x00, 128, f.filename);
            std::copy(f.checksum.begin(), f.checksum.end(), dst.begin() + 0x80);
            put_i32(dst, 0x90, static_cast<std::int32_t>(f.file_id));
            put_i32(dst, 0x94, static_cast<std::int32_t>(f.data.size()));
            put_i32(dst, 0x98, static_cast<std::int32_t>(f.created_at));
            put_i32(dst, 0x9c, static_cast<std::int32_t>(f.owner_id));
            put_i32(dst, 0xa0, static_cast<std::int32_t>(f.group_id));
            put_u16_le(dst, 0xa4, f.owner_perm);
            put_u16_le(dst, 0xa6, f.group_perm);
            put_u16_le(dst, 0xa8, f.global_perm);
            put_u16_le(dst, 0xaa, 0);
        };
        auto is_corrupt_sfdm_stats_blob = [](std::string_view gid, std::string_view fname,
                                             std::span<const std::uint8_t> data) {
            if (gid != "sfdm" || !fname.starts_with("stats_")) return false;
            if (data.size() < 0xa0) return true;
            return std::all_of(data.begin(), data.end(), [](std::uint8_t b) { return b == 0; });
        };
        auto commit_file = [&](const std::string& fname, std::uint32_t owner_id, std::uint32_t group_id,
                               std::uint16_t ow_perm, std::uint16_t gr_perm, std::uint16_t gl_perm,
                               std::vector<std::uint8_t> payload) -> const SfcoCloudFile& {
            const auto key = std::make_tuple(c.game_id, owner_id, fname);
            auto& entry = sfco_files_[key];
            if (entry.file_id == 0) entry.file_id = next_sfco_file_id_++;
            entry.filename = fname;
            entry.owner_id = owner_id;
            entry.group_id = group_id;
            if (entry.created_at == 0) entry.created_at = static_cast<std::uint32_t>(clock_ ? clock_() : 0);
            entry.owner_perm = ow_perm ? ow_perm : 0x777;
            entry.group_perm = gr_perm;
            entry.global_perm = gl_perm;
            entry.data = std::move(payload);
            entry.checksum = rtcrypto::md5(entry.data);
            save_sfco_files(c.game_id);
            if (c.game_id == "sfdm" && fname == ("stats_" + std::to_string(owner_id)) &&
                !is_corrupt_sfdm_stats_blob(c.game_id, fname, entry.data)) {
                sync_sfdm_stats_file(owner_id, entry.data);
            }
            return entry;
        };
        auto count_account_files = [&](std::uint32_t owner_id) {
            std::size_t cnt = 0;
            for (const auto& [k, f] : sfco_files_) {
                (void)f;
                if (std::get<0>(k) == c.game_id && std::get<1>(k) == owner_id) ++cnt;
            }
            return cnt;
        };
        auto send_upload_req = [&](std::int32_t req_start, std::int32_t pkt_num, std::int32_t xfer_status,
                                   std::int32_t st_code, std::span<const std::uint8_t> mid_bytes) {
            std::vector<std::uint8_t> r(0x28, 0);
            put_i32(r, 0x00, req_start);
            put_i32(r, 0x04, pkt_num);
            put_i32(r, 0x08, xfer_status);
            put_i32(r, 0x0c, st_code);
            std::copy_n(mid_bytes.begin(), kMessageIdLength, r.begin() + 0x10);
            send(c.id, 0xa9, r);
        };

        if (frame.type == 0xa5) {
            if (b.size() != 0x1d5 && b.size() != 0x1d8) break;
            std::vector<std::uint8_t> r(0xc8, 0);
            std::copy_n(b.begin(), 0xac, r.begin());
            std::copy_n(b.begin() + 0x1c0, kMessageIdLength, r.begin() + 0xb0);
            const std::string fname = get_str(b, 0, 128);
            const std::int32_t sz = get_i32(b, 0x94);
            if (!c.account_id) {
                put_i32(r, 0xac, status::RequestDenied);
            } else if (!valid_fname(fname)) {
                put_i32(r, 0xac, kFileInvalidFilename);
            } else if (sz < 0 || static_cast<std::size_t>(sz) > kMaxFileBytes ||
                       (!sfco_files_.contains({c.game_id, c.account_id, fname}) &&
                        count_account_files(c.account_id) >= kMaxFilesPerAccount)) {
                put_i32(r, 0xac, kFileQuotaExceeded);
            } else {
                std::vector<std::uint8_t> existing;
                if (const auto it = sfco_files_.find({c.game_id, c.account_id, fname}); it != sfco_files_.end()) {
                    existing = it->second.data;
                }
                const auto& entry = commit_file(fname, c.account_id, static_cast<std::uint32_t>(get_i32(b, 0xa0)),
                                                get_u16_le(b, 0xa4), get_u16_le(b, 0xa6), get_u16_le(b, 0xa8),
                                                std::move(existing));
                write_medius_file(r, entry);
                put_i32(r, 0x94, sz);
                put_i32(r, 0xac, status::Success);
            }
            send(c.id, 0xa6, r);
            return;
        }
        if (frame.type == 0xa7) {
            if (b.size() != 0xc9 && b.size() != 0xcc) break;
            const bool is_med211_upload = (b.size() == 0xcc);
            const auto mid_span = b.subspan(0xb4, kMessageIdLength);
            const std::string fname = get_str(b, 0, 128);
            std::int32_t total_sz = get_i32(b, 0x94);
            // In Medius 2.11 (sfdm.elf 0x49af30..0x49affc & 0x467588), 0xcc-byte MediusFileUploadRequest stores
            // void* PUploadData at +0xac and u32 uiDataSize at +0xb0 (not iReqStartByteIndex, which is always 0).
            if (is_med211_upload && total_sz == 0) total_sz = get_i32(b, 0xb0);
            const std::int32_t req_start = is_med211_upload ? 0 : std::max<std::int32_t>(0, get_i32(b, 0xb0));
            if (!c.account_id) {
                send_upload_req(0, 0, 0, status::RequestDenied, mid_span);
                return;
            }
            if (!valid_fname(fname)) {
                send_upload_req(0, 0, 0, kFileInvalidFilename, mid_span);
                return;
            }
            if (total_sz < 0 || static_cast<std::size_t>(total_sz) > kMaxFileBytes ||
                (!sfco_files_.contains({c.game_id, c.account_id, fname}) &&
                 count_account_files(c.account_id) >= kMaxFilesPerAccount)) {
                send_upload_req(0, 0, 0, kFileQuotaExceeded, mid_span);
                return;
            }
            if (total_sz == 0) {
                commit_file(fname, c.account_id, static_cast<std::uint32_t>(get_i32(b, 0xa0)),
                            get_u16_le(b, 0xa4), get_u16_le(b, 0xa6), get_u16_le(b, 0xa8), {});
                send_upload_req(0, 0, 3, status::Success, mid_span);
                return;
            }
            if (c.sfco_uploads.size() >= 4) c.sfco_uploads.erase(c.sfco_uploads.begin());
            Conn::SfcoActiveUpload up;
            up.filename = fname;
            up.owner_id = c.account_id;
            up.group_id = static_cast<std::uint32_t>(get_i32(b, 0xa0));
            up.owner_perm = get_u16_le(b, 0xa4);
            up.group_perm = get_u16_le(b, 0xa6);
            up.global_perm = get_u16_le(b, 0xa8);
            up.expected_size = static_cast<std::uint32_t>(total_sz);
            up.data.reserve(up.expected_size);
            c.sfco_uploads[get_str(mid_span, 0, kMessageIdLength)] = std::move(up);
            send_upload_req(req_start, 0, 1, status::Success, mid_span);
            return;
        }
        if (frame.type == 0xa8) {
            if (b.size() != 0x1fc) break;
            const auto mid_span = b.subspan(0x1e4, kMessageIdLength);
            const std::int32_t start_off = get_i32(b, 0x1d0);
            const std::int32_t dsize = get_i32(b, 0x1d4);
            const std::int32_t pkt_num = get_i32(b, 0x1d8);
            const std::int32_t cli_xfer = get_i32(b, 0x1dc);
            const std::int32_t cli_status = get_i32(b, 0x1e0);
            if (!c.account_id) {
                if (cli_xfer == 1 && dsize > 0 && cli_status >= 0) {
                    send_upload_req(0, 0, 0, status::RequestDenied, mid_span);
                }
                return;
            }
            const std::string mid_key = get_str(mid_span, 0, kMessageIdLength);
            auto it = c.sfco_uploads.find(mid_key);
            if (it == c.sfco_uploads.end() && c.sfco_uploads.size() == 1) it = c.sfco_uploads.begin();
            if (it == c.sfco_uploads.end()) {
                // Medius 2.11 SDK Callback_FileUploadServerReq (sfdm.elf 0x4653fc..0x4654d4) echoes one final 0xa8
                // (cli_xfer == 3, dsize == 0) after receiving XFER_COMPLETED (3). Never answer terminal/empty/error
                // 0xa8 frames so an 0xa8 <-> 0xa9 loop cannot occur.
                if (cli_xfer == 1 && start_off == 0 && dsize > 0 && cli_status >= 0) {
                    send_upload_req(0, 0, 0, kFileDoesNotExist, mid_span);
                }
                return;
            }
            if (cli_status < 0 || cli_xfer == 0) {
                c.sfco_uploads.erase(it);
                return;
            }
            if (start_off < 0 || dsize < 0 || dsize > 464 ||
                static_cast<std::size_t>(start_off + dsize) > kMaxFileBytes) {
                c.sfco_uploads.erase(it);
                send_upload_req(0, pkt_num + 1, 0, kFileQuotaExceeded, mid_span);
                return;
            }
            auto& up = it->second;
            const auto needed = static_cast<std::size_t>(start_off + dsize);
            if (up.data.size() < needed) up.data.resize(needed, 0);
            std::copy_n(b.begin(), static_cast<std::size_t>(dsize), up.data.begin() + start_off);
            if (up.data.size() >= up.expected_size || dsize < 464 || cli_xfer == 3) {
                if (up.expected_size > 0 && up.data.size() > up.expected_size) up.data.resize(up.expected_size);
                const auto final_len = static_cast<std::int32_t>(up.data.size());
                commit_file(up.filename, up.owner_id, up.group_id, up.owner_perm, up.group_perm, up.global_perm,
                            std::move(up.data));
                c.sfco_uploads.erase(it);
                send_upload_req(final_len, pkt_num + 1, 3, status::Success, mid_span);
            } else {
                send_upload_req(static_cast<std::int32_t>(up.data.size()), pkt_num + 1, 2, status::Success, mid_span);
            }
            return;
        }
        if (frame.type == 0xaa) {
            if (b.size() != 0xc1 && b.size() != 0xc4) break;
            std::vector<std::uint8_t> r(0xc8, 0);
            std::copy_n(b.begin(), 0xac, r.begin());
            std::copy_n(b.begin() + 0xac, kMessageIdLength, r.begin() + 0xb0);
            if (!c.account_id) {
                put_i32(r, 0xac, status::RequestDenied);
            } else {
                const std::string fname = get_str(b, 0, 128);
                const std::int32_t req_owner = get_i32(b, 0x9c);
                const std::uint32_t owner_id = req_owner > 0 ? static_cast<std::uint32_t>(req_owner) : c.account_id;
                if (const auto it = sfco_files_.find({c.game_id, owner_id, fname}); it != sfco_files_.end()) {
                    write_medius_file(r, it->second);
                }
                put_i32(r, 0xac, status::Success);
            }
            send(c.id, 0xab, r);
            return;
        }
        if (frame.type == 0xac || frame.type == 0xae) {
            if (b.size() != 0xc1 && b.size() != 0xc4) break;
            const std::uint16_t resp_id = (frame.type == 0xae) ? 0xaf : 0xad;
            const auto mid_span = b.subspan(0xac, kMessageIdLength);
            if (!c.account_id) {
                std::vector<std::uint8_t> r(0x1fc, 0);
                put_i32(r, 0x1dc, 0);  // XFER_ERROR
                put_i32(r, 0x1e0, status::RequestDenied);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0x1e4);
                send(c.id, resp_id, r);
                return;
            }
            const std::string fname = get_str(b, 0, 128);
            const std::int32_t req_owner = get_i32(b, 0x9c);
            const std::uint32_t owner_id = req_owner > 0 ? static_cast<std::uint32_t>(req_owner) : c.account_id;
            auto it = sfco_files_.find({c.game_id, owner_id, fname});
            if (it == sfco_files_.end() && owner_id != c.account_id) {
                it = sfco_files_.find({c.game_id, c.account_id, fname});
            }
            if (it != sfco_files_.end() && is_corrupt_sfdm_stats_blob(c.game_id, fname, it->second.data)) {
                sfco_files_.erase(it);
                save_sfco_files(c.game_id);
                it = sfco_files_.end();
            }
            if (it == sfco_files_.end()) {
                std::vector<std::uint8_t> r(0x1fc, 0);
                put_i32(r, 0x1dc, 0);  // XFER_ERROR
                put_i32(r, 0x1e0, kFileDoesNotExist);  // -963 FILE_DOES_NOT_EXIST
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0x1e4);
                send(c.id, resp_id, r);
                return;
            }
            const auto& data = it->second.data;
            if (data.empty()) {
                std::vector<std::uint8_t> r(0x1fc, 0);
                put_i32(r, 0x1dc, 3);  // XFER_END
                put_i32(r, 0x1e0, status::Success);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0x1e4);
                send(c.id, resp_id, r);
                return;
            }
            std::size_t off = 0;
            std::int32_t pkt = 0;
            while (off < data.size()) {
                const std::size_t chunk = std::min<std::size_t>(464, data.size() - off);
                const bool is_last = (off + chunk >= data.size());
                const std::int32_t xfer = is_last ? 3 : (pkt == 0 ? 1 : 2);
                std::vector<std::uint8_t> r(0x1fc, 0);
                std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(off), chunk, r.begin());
                put_i32(r, 0x1d0, static_cast<std::int32_t>(off));
                put_i32(r, 0x1d4, static_cast<std::int32_t>(chunk));
                put_i32(r, 0x1d8, pkt++);
                put_i32(r, 0x1dc, xfer);
                put_i32(r, 0x1e0, status::Success);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0x1e4);
                send(c.id, resp_id, r);
                off += chunk;
            }
            return;
        }
        if (frame.type == 0xb0) {
            if (b.size() != 0xc1 && b.size() != 0xc4) break;
            std::vector<std::uint8_t> r(0x1c, 0);
            std::copy_n(b.begin() + 0xac, kMessageIdLength, r.begin() + 0x04);
            if (!c.account_id) {
                put_i32(r, 0x00, status::RequestDenied);
            } else {
                const std::string fname = get_str(b, 0, 128);
                const std::int32_t req_owner = get_i32(b, 0x9c);
                const std::uint32_t owner_id = req_owner > 0 ? static_cast<std::uint32_t>(req_owner) : c.account_id;
                if (owner_id != c.account_id) {
                    put_i32(r, 0x00, kFileNoPermissions);
                } else if (sfco_files_.erase({c.game_id, c.account_id, fname}) > 0) {
                    save_sfco_files(c.game_id);
                    put_i32(r, 0x00, status::Success);
                } else {
                    put_i32(r, 0x00, kFileDoesNotExist);
                }
            }
            send(c.id, 0xb1, r);
            return;
        }
        if (frame.type == 0xb2) {
            if (b.size() != 0xad && b.size() != 0xb0) break;
            const auto mid_span = b.subspan(0x98, kMessageIdLength);
            if (!c.account_id) {
                std::vector<std::uint8_t> r(0xc8, 0);
                put_i32(r, 0xac, status::RequestDenied);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0xb0);
                r[0xc5] = 1;
                send(c.id, 0xb3, r);
                return;
            }
            const std::int32_t req_owner = get_i32(b, 0x80);
            const std::uint32_t owner_id = req_owner > 0 ? static_cast<std::uint32_t>(req_owner) : c.account_id;
            std::vector<const SfcoCloudFile*> matches;
            for (const auto& [k, f] : sfco_files_) {
                if (std::get<0>(k) == c.game_id && std::get<1>(k) == owner_id) matches.push_back(&f);
            }
            if (matches.empty()) {
                std::vector<std::uint8_t> r(0xc8, 0);
                put_i32(r, 0xac, kMediusNoResult);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0xb0);
                r[0xc5] = 1;
                send(c.id, 0xb3, r);
                return;
            }
            for (std::size_t i = 0; i < matches.size(); ++i) {
                std::vector<std::uint8_t> r(0xc8, 0);
                write_medius_file(r, *matches[i]);
                put_i32(r, 0xac, status::Success);
                std::copy_n(mid_span.begin(), kMessageIdLength, r.begin() + 0xb0);
                r[0xc5] = (i + 1 == matches.size()) ? 1 : 0;
                send(c.id, 0xb3, r);
            }
            return;
        }
    }
    }
    unsigned msg_class = 1, msg_id = frame.type;
    if (frame.type >= mid::kClass4Base && frame.type < mid::kClass4Base + mid::kClass4Count) {
        msg_class = 4;
        msg_id = frame.type - mid::kClass4Base;
    } else if (frame.type >= mid::kClass4ExtBase && frame.type < mid::kClass4ExtBase + 0x100) {
        msg_class = 4;
        msg_id = frame.type - mid::kClass4ExtBase;
    } else if (frame.type >= mid::kMgclBase && frame.type < mid::kMgclBase + mid::kMgclCount) {
        msg_class = 3;
        msg_id = frame.type - mid::kMgclBase;
    }
    char desc[112];
    const char* psp_label = (c.game_id == "sfdm")   ? "Dark Mirror"
                          : (c.game_id == "sfls")   ? "Logan's Shadow"
                                                    : "Combat Ops";
    std::snprintf(desc, sizeof desc, "%s: unhandled Medius request class %u id 0x%02x (%zu bytes)",
                  psp_label, msg_class, msg_id, b.size());
    log(desc);
}

void OmegaServer::ensure_sfco_files_loaded() {
    if (sfco_files_loaded_) return;
    sfco_files_loaded_ = true;
    const auto& base = !sfco_missions_.file().empty()   ? sfco_missions_.file()
                     : !sfls_missions_.file().empty()   ? sfls_missions_.file()
                                                        : psp_stats_file_;
    if (base.empty()) return;
    std::filesystem::path p = base;
    p += ".files";
    std::ifstream in(p, std::ios::binary);
    if (!in) return;
    std::vector<std::uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (buf.size() < 12 || buf[0] != 'S' || buf[1] != 'F' || buf[2] != 'C' || buf[3] != 'F') return;
    auto rd_u32 = [&](std::size_t& off, std::uint32_t& v) {
        if (off + 4 > buf.size()) return false;
        v = static_cast<std::uint32_t>(buf[off]) | (static_cast<std::uint32_t>(buf[off + 1]) << 8) |
            (static_cast<std::uint32_t>(buf[off + 2]) << 16) | (static_cast<std::uint32_t>(buf[off + 3]) << 24);
        off += 4;
        return true;
    };
    auto rd_u16 = [&](std::size_t& off, std::uint16_t& v) {
        if (off + 2 > buf.size()) return false;
        v = static_cast<std::uint16_t>(buf[off]) | static_cast<std::uint16_t>(buf[off + 1] << 8);
        off += 2;
        return true;
    };
    auto rd_str = [&](std::size_t& off, std::string& s) {
        std::uint16_t len = 0;
        if (!rd_u16(off, len) || off + len > buf.size()) return false;
        s.assign(reinterpret_cast<const char*>(buf.data() + off), len);
        off += len;
        return true;
    };
    std::size_t off = 4;
    std::uint32_t ver = 0, count = 0;
    if (!rd_u32(off, ver) || ver != 1 || !rd_u32(off, count) || count > 100000) return;
    for (std::uint32_t i = 0; i < count; ++i) {
        std::string gid;
        SfcoCloudFile f;
        std::uint32_t dlen = 0;
        if (!rd_str(off, gid) || !rd_str(off, f.filename) || !rd_u32(off, f.file_id) || !rd_u32(off, f.owner_id) ||
            !rd_u32(off, f.group_id) || !rd_u32(off, f.created_at) || !rd_u16(off, f.owner_perm) ||
            !rd_u16(off, f.group_perm) || !rd_u16(off, f.global_perm) || !rd_u32(off, dlen) ||
            dlen > 65536 || off + dlen > buf.size()) {
            break;
        }
        f.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(off),
                      buf.begin() + static_cast<std::ptrdiff_t>(off + dlen));
        off += dlen;
        if (gid == "sfdm" && f.filename.starts_with("stats_") &&
            (f.data.size() < 0xa0 || std::all_of(f.data.begin(), f.data.end(), [](std::uint8_t b) { return b == 0; }))) {
            continue;
        }
        f.checksum = rtcrypto::md5(f.data);
        if (f.file_id >= next_sfco_file_id_) next_sfco_file_id_ = f.file_id + 1;
        const bool is_dm_stats = (gid == "sfdm" && f.filename == ("stats_" + std::to_string(f.owner_id)));
        const std::uint32_t owner_id = f.owner_id;
        auto& stored = sfco_files_[{std::move(gid), owner_id, f.filename}];
        stored = std::move(f);
        if (is_dm_stats) sync_sfdm_stats_file(owner_id, stored.data);
    }
}

void OmegaServer::save_sfco_files(std::string_view writer_game_id) const {
    const auto& base = !sfco_missions_.file().empty()   ? sfco_missions_.file()
                     : !sfls_missions_.file().empty()   ? sfls_missions_.file()
                                                        : psp_stats_file_;
    if (base.empty()) return;
    std::filesystem::path lock_p = base;
    lock_p += ".files.lock";
    CrossProcessFileLock files_lock(lock_p);
    std::filesystem::path p = base;
    p += ".files";
    if (!writer_game_id.empty()) {
        std::ifstream in(p, std::ios::binary);
        if (in) {
            std::vector<std::uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (buf.size() >= 12 && buf[0] == 'S' && buf[1] == 'F' && buf[2] == 'C' && buf[3] == 'F') {
                auto rd_u32 = [&](std::size_t& off, std::uint32_t& v) {
                    if (off + 4 > buf.size()) return false;
                    v = static_cast<std::uint32_t>(buf[off]) | (static_cast<std::uint32_t>(buf[off + 1]) << 8) |
                        (static_cast<std::uint32_t>(buf[off + 2]) << 16) |
                        (static_cast<std::uint32_t>(buf[off + 3]) << 24);
                    off += 4;
                    return true;
                };
                auto rd_u16 = [&](std::size_t& off, std::uint16_t& v) {
                    if (off + 2 > buf.size()) return false;
                    v = static_cast<std::uint16_t>(buf[off] | (buf[off + 1] << 8));
                    off += 2;
                    return true;
                };
                auto rd_str = [&](std::size_t& off, std::string& s) {
                    std::uint16_t len = 0;
                    if (!rd_u16(off, len) || off + len > buf.size()) return false;
                    s.assign(reinterpret_cast<const char*>(buf.data() + off), len);
                    off += len;
                    return true;
                };
                std::size_t off = 4;
                std::uint32_t ver = 0, count = 0;
                if (rd_u32(off, ver) && ver == 1 && rd_u32(off, count) && count <= 100000) {
                    for (auto it = sfco_files_.begin(); it != sfco_files_.end();) {
                        if (std::get<0>(it->first) != writer_game_id) it = sfco_files_.erase(it);
                        else ++it;
                    }
                    for (std::uint32_t i = 0; i < count; ++i) {
                        std::string gid;
                        SfcoCloudFile f;
                        std::uint32_t dlen = 0;
                        if (!rd_str(off, gid) || !rd_str(off, f.filename) || !rd_u32(off, f.file_id) ||
                            !rd_u32(off, f.owner_id) || !rd_u32(off, f.group_id) || !rd_u32(off, f.created_at) ||
                            !rd_u16(off, f.owner_perm) || !rd_u16(off, f.group_perm) || !rd_u16(off, f.global_perm) ||
                            !rd_u32(off, dlen) || dlen > 65536 || off + dlen > buf.size()) {
                            break;
                        }
                        f.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(off),
                                      buf.begin() + static_cast<std::ptrdiff_t>(off + dlen));
                        off += dlen;
                        if (gid == writer_game_id) continue;
                        if (gid == "sfdm" && f.filename.starts_with("stats_") &&
                            (f.data.size() < 0xa0 ||
                             std::all_of(f.data.begin(), f.data.end(), [](std::uint8_t b) { return b == 0; }))) {
                            continue;
                        }
                        f.checksum = rtcrypto::md5(f.data);
                        if (f.file_id >= next_sfco_file_id_) next_sfco_file_id_ = f.file_id + 1;
                        sfco_files_[{std::move(gid), f.owner_id, f.filename}] = std::move(f);
                    }
                }
            }
        }
    }
    std::filesystem::path tmp = p;
    tmp += ".tmp";
    std::vector<std::uint8_t> out = {'S', 'F', 'C', 'F'};
    auto wr_u32 = [&](std::uint32_t v) {
        out.push_back(static_cast<std::uint8_t>(v & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xffu));
    };
    auto wr_u16 = [&](std::uint16_t v) {
        out.push_back(static_cast<std::uint8_t>(v & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
    };
    auto wr_str = [&](std::string_view s) {
        const auto len = static_cast<std::uint16_t>(std::min<std::size_t>(s.size(), 65535));
        wr_u16(len);
        out.insert(out.end(), s.begin(), s.begin() + static_cast<std::ptrdiff_t>(len));
    };
    wr_u32(1);
    wr_u32(static_cast<std::uint32_t>(sfco_files_.size()));
    for (const auto& [k, f] : sfco_files_) {
        wr_str(std::get<0>(k));
        wr_str(f.filename);
        wr_u32(f.file_id);
        wr_u32(f.owner_id);
        wr_u32(f.group_id);
        wr_u32(f.created_at);
        wr_u16(f.owner_perm);
        wr_u16(f.group_perm);
        wr_u16(f.global_perm);
        wr_u32(static_cast<std::uint32_t>(f.data.size()));
        out.insert(out.end(), f.data.begin(), f.data.end());
    }
    if (std::ofstream fs(tmp, std::ios::binary | std::ios::trunc); fs) {
        fs.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
        fs.close();
        std::error_code ec;
        std::filesystem::rename(tmp, p, ec);
        if (ec) {
            std::filesystem::remove(p, ec);
            std::filesystem::rename(tmp, p, ec);
        }
    }
}

// Parses Dark Mirror's 256-byte `stats_<AccountID>` file (sfdm.elf cFileStore 0x001c89ac..0x001c8ee8 &
// cBonusSystemPvP 0x0001bc08..0x0001e498) into psp_player_stats_[{"sfdm", account_id}] for SVO & web leaderboards.
void OmegaServer::sync_sfdm_stats_file(std::uint32_t account_id, std::span<const std::uint8_t> data) {
    if (!account_id || data.size() < 0xa0) return;
    const unsigned char rk0 = data[0x64];
    if (rk0 != 'R' && rk0 != 'O' && rk0 != 'T' && rk0 != 'S') return;
    ensure_psp_stats_loaded();

    std::int64_t total_xp = 0;
    for (std::size_t i = 0; i < 7; ++i) {
        total_xp += std::max<std::int32_t>(0, get_i32(data, i * 4));
    }
    static constexpr std::int32_t kSfdmRankXp[11] = {0, 116, 348, 580, 928, 1392, 1856, 2320, 2900, 3480, 4640};
    std::uint32_t rank_idx = 0;
    for (std::uint32_t i = 0; i < 11; ++i) {
        if (total_xp >= kSfdmRankXp[i]) rank_idx = i;
    }

    auto clamp_u64 = [&](std::size_t off) -> std::uint64_t {
        return static_cast<std::uint64_t>(std::max<std::int32_t>(0, get_i32(data, off)));
    };
    const std::uint64_t played =
        clamp_u64(0x3c) + clamp_u64(0x40) + clamp_u64(0x44) + clamp_u64(0x48);  // OBJ + RA + TDM + DM
    const std::uint64_t won =
        clamp_u64(0x4c) + clamp_u64(0x50) + clamp_u64(0x54) + clamp_u64(0x58);  // OBJ + RA + TDM + DM wins
    const std::uint64_t losses = played > won ? (played - won) : 0;
    const std::uint64_t kills = clamp_u64(0x88);
    const std::uint64_t deaths = clamp_u64(0x8c);
    const std::uint64_t suicides = clamp_u64(0x90);
    const std::uint64_t revives = clamp_u64(0x94);
    const std::uint64_t headshots = clamp_u64(0x9c);

    auto& rec = psp_player_stats_[{"sfdm", account_id}];
    rec.game_id = "sfdm";
    rec.account_id = account_id;
    rec.svo_level = std::max<std::uint32_t>(rec.svo_level, rank_idx + 1u);
    rec.svo_wins = std::max(rec.svo_wins, won);
    rec.svo_losses = std::max(rec.svo_losses, losses);
    rec.svo_kills = std::max(rec.svo_kills, kills);
    rec.svo_deaths = std::max(rec.svo_deaths, deaths);
    rec.svo_suicides = std::max(rec.svo_suicides, suicides);
    rec.svo_revives = std::max(rec.svo_revives, revives);
    rec.svo_headshots = std::max(rec.svo_headshots, headshots);
    rec.updated = clock_ ? clock_() : std::max<std::uint64_t>(1, rec.updated + 1);
    save_psp_stats();
}

void OmegaServer::ensure_psp_stats_loaded() const {
    const auto& base = !sfco_missions_.file().empty()   ? sfco_missions_.file()
                     : !sfls_missions_.file().empty()   ? sfls_missions_.file()
                                                        : psp_stats_file_;
    if (base.empty() || psp_stats_loaded_from_ == base) return;
    psp_stats_loaded_from_ = base;
    std::filesystem::path p = base;
    p += ".stats";
    std::ifstream in(p, std::ios::binary);
    if (!in) return;
    std::vector<std::uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (buf.size() < 20 || buf[0] != 'S' || buf[1] != 'F' || buf[2] != 'S' || buf[3] != 'T') return;
    auto rd_u32 = [&](std::size_t& off, std::uint32_t& v) {
        if (off + 4 > buf.size()) return false;
        v = static_cast<std::uint32_t>(buf[off]) | (static_cast<std::uint32_t>(buf[off + 1]) << 8) |
            (static_cast<std::uint32_t>(buf[off + 2]) << 16) | (static_cast<std::uint32_t>(buf[off + 3]) << 24);
        off += 4;
        return true;
    };
    auto rd_u64 = [&](std::size_t& off, std::uint64_t& v) {
        std::uint32_t lo = 0, hi = 0;
        if (!rd_u32(off, lo) || !rd_u32(off, hi)) return false;
        v = static_cast<std::uint64_t>(lo) | (static_cast<std::uint64_t>(hi) << 32);
        return true;
    };
    auto rd_str = [&](std::size_t& off, std::string& s) {
        if (off + 2 > buf.size()) return false;
        const std::uint16_t len = static_cast<std::uint16_t>(buf[off] | (buf[off + 1] << 8));
        off += 2;
        if (off + len > buf.size()) return false;
        s.assign(reinterpret_cast<const char*>(buf.data() + off), len);
        off += len;
        return true;
    };
    std::size_t off = 4;
    std::uint32_t ver = 0, pcount = 0, ccount = 0, sp_count = 0, sc_count = 0;
    if (!rd_u32(off, ver) || ver != 1 || !rd_u32(off, pcount) || pcount > 200000) return;
    for (std::uint32_t i = 0; i < pcount; ++i) {
        PspPlayerStatsRecord rec;
        std::uint32_t has_prof = 0;
        if (!rd_str(off, rec.game_id) || !rd_u32(off, rec.account_id) || !rd_u32(off, has_prof) ||
            !rd_u32(off, rec.svo_level) || !rd_u64(off, rec.svo_wins) || !rd_u64(off, rec.svo_ties) ||
            !rd_u64(off, rec.svo_losses) || !rd_u64(off, rec.svo_kills) || !rd_u64(off, rec.svo_deaths) ||
            !rd_u64(off, rec.svo_headshots) || !rd_u64(off, rec.svo_suicides) || !rd_u64(off, rec.svo_revives) ||
            !rd_u64(off, rec.svo_heals) || !rd_u64(off, rec.svo_team_kills) || !rd_u64(off, rec.updated)) {
            return;
        }
        for (auto& wk : rec.svo_weapon_kills) {
            if (!rd_u64(off, wk)) return;
        }
        rec.has_profile = (has_prof != 0);
        if (rec.has_profile) {
            if (off + 256 > buf.size()) return;
            std::copy_n(buf.begin() + static_cast<std::ptrdiff_t>(off), 256, rec.profile.begin());
            off += 256;
            account_sfco_profile_[rec.account_id].assign(rec.profile.begin(), rec.profile.end());
        }
        psp_player_stats_[{rec.game_id, rec.account_id}] = std::move(rec);
    }
    if (!rd_u32(off, ccount) || ccount > 100000) return;
    for (std::uint32_t i = 0; i < ccount; ++i) {
        PspCellWarRecord cr;
        if (!rd_str(off, cr.game_id) || !rd_u32(off, cr.cell_id) || !rd_u64(off, cr.wins) ||
            !rd_u64(off, cr.losses) || !rd_u64(off, cr.discos) || !rd_u64(off, cr.sabotage_plays) ||
            !rd_u64(off, cr.sabotage_wins) || !rd_u64(off, cr.retrieval_plays) || !rd_u64(off, cr.retrieval_wins) ||
            !rd_u64(off, cr.tdm_plays) || !rd_u64(off, cr.tdm_wins)) {
            return;
        }
        psp_cell_stats_[{cr.game_id, cr.cell_id}] = std::move(cr);
    }
    if (!rd_u32(off, sp_count) || sp_count > 16384) return;
    for (std::uint32_t i = 0; i < sp_count; ++i) {
        std::string gid;
        std::uint32_t g = 0, aid = 0;
        if (!rd_str(off, gid) || !rd_u32(off, g) || !rd_u32(off, aid)) return;
        if (std::find(psp_seen_player_games_.begin(), psp_seen_player_games_.end(),
                      std::make_tuple(gid, static_cast<std::int32_t>(g), aid)) == psp_seen_player_games_.end()) {
            psp_seen_player_games_.emplace_back(std::move(gid), static_cast<std::int32_t>(g), aid);
        }
    }
    if (!rd_u32(off, sc_count) || sc_count > 16384) return;
    for (std::uint32_t i = 0; i < sc_count; ++i) {
        std::string gid;
        std::uint32_t g = 0, cid = 0;
        if (!rd_str(off, gid) || !rd_u32(off, g) || !rd_u32(off, cid)) return;
        if (std::find(psp_seen_cell_games_.begin(), psp_seen_cell_games_.end(),
                      std::make_tuple(gid, static_cast<std::int32_t>(g), cid)) == psp_seen_cell_games_.end()) {
            psp_seen_cell_games_.emplace_back(std::move(gid), static_cast<std::int32_t>(g), cid);
        }
    }
}

void OmegaServer::reload_psp_stats(bool prefer_memory_on_tie) const {
    const auto& base = !sfco_missions_.file().empty()   ? sfco_missions_.file()
                     : !sfls_missions_.file().empty()   ? sfls_missions_.file()
                                                        : psp_stats_file_;
    if (base.empty()) return;
    auto saved_players = psp_player_stats_;
    auto saved_cells = psp_cell_stats_;
    psp_stats_loaded_from_.clear();
    ensure_psp_stats_loaded();
    auto player_rank_key = [](const PspPlayerStatsRecord& r) {
        return std::make_tuple(r.updated, r.svo_wins + r.svo_ties + r.svo_losses,
                               r.svo_kills + r.svo_deaths + r.svo_headshots + r.svo_heals + r.svo_revives,
                               r.svo_level, r.has_profile ? 1u : 0u);
    };
    for (auto& [k, mem_rec] : saved_players) {
        auto it = psp_player_stats_.find(k);
        if (it == psp_player_stats_.end()) {
            psp_player_stats_[k] = mem_rec;
            continue;
        }
        const auto mk = player_rank_key(mem_rec);
        const auto dk = player_rank_key(it->second);
        if (mk > dk || (prefer_memory_on_tie && mk == dk)) {
            psp_player_stats_[k] = mem_rec;
            if (mem_rec.has_profile) {
                account_sfco_profile_[mem_rec.account_id].assign(mem_rec.profile.begin(), mem_rec.profile.end());
            }
        }
    }
    auto cell_rank_key = [](const PspCellWarRecord& c) {
        return std::make_tuple(c.wins + c.losses + c.discos,
                               c.sabotage_plays + c.retrieval_plays + c.tdm_plays);
    };
    for (auto& [k, mem_cr] : saved_cells) {
        auto it = psp_cell_stats_.find(k);
        if (it == psp_cell_stats_.end()) {
            psp_cell_stats_[k] = mem_cr;
            continue;
        }
        const auto mk = cell_rank_key(mem_cr);
        const auto dk = cell_rank_key(it->second);
        if (mk > dk || (prefer_memory_on_tie && mk == dk)) {
            psp_cell_stats_[k] = mem_cr;
        }
    }
}

void OmegaServer::save_psp_stats() const {
    const auto& base = !sfco_missions_.file().empty()   ? sfco_missions_.file()
                     : !sfls_missions_.file().empty()   ? sfls_missions_.file()
                                                        : psp_stats_file_;
    if (base.empty()) return;
    std::filesystem::path lock_p = base;
    lock_p += ".stats.lock";
    CrossProcessFileLock stats_lock(lock_p);
    reload_psp_stats(true);
    std::filesystem::path p = base;
    p += ".stats";
    std::filesystem::path tmp = p;
    tmp += ".tmp";
    std::vector<std::uint8_t> out = {'S', 'F', 'S', 'T'};
    auto wr_u32 = [&](std::uint32_t v) {
        out.push_back(static_cast<std::uint8_t>(v & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xffu));
        out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xffu));
    };
    auto wr_u64 = [&](std::uint64_t v) {
        wr_u32(static_cast<std::uint32_t>(v & 0xffffffffull));
        wr_u32(static_cast<std::uint32_t>(v >> 32));
    };
    auto wr_str = [&](std::string_view s) {
        const auto len = static_cast<std::uint16_t>(std::min<std::size_t>(s.size(), 65535));
        out.push_back(static_cast<std::uint8_t>(len & 0xffu));
        out.push_back(static_cast<std::uint8_t>((len >> 8) & 0xffu));
        out.insert(out.end(), s.begin(), s.begin() + static_cast<std::ptrdiff_t>(len));
    };
    wr_u32(1);
    wr_u32(static_cast<std::uint32_t>(psp_player_stats_.size()));
    for (const auto& [k, rec] : psp_player_stats_) {
        (void)k;
        wr_str(rec.game_id);
        wr_u32(rec.account_id);
        wr_u32(rec.has_profile ? 1u : 0u);
        wr_u32(rec.svo_level);
        wr_u64(rec.svo_wins);
        wr_u64(rec.svo_ties);
        wr_u64(rec.svo_losses);
        wr_u64(rec.svo_kills);
        wr_u64(rec.svo_deaths);
        wr_u64(rec.svo_headshots);
        wr_u64(rec.svo_suicides);
        wr_u64(rec.svo_revives);
        wr_u64(rec.svo_heals);
        wr_u64(rec.svo_team_kills);
        wr_u64(rec.updated);
        for (std::uint64_t wk : rec.svo_weapon_kills) wr_u64(wk);
        if (rec.has_profile) out.insert(out.end(), rec.profile.begin(), rec.profile.end());
    }
    wr_u32(static_cast<std::uint32_t>(psp_cell_stats_.size()));
    for (const auto& [k, cr] : psp_cell_stats_) {
        (void)k;
        wr_str(cr.game_id);
        wr_u32(cr.cell_id);
        wr_u64(cr.wins);
        wr_u64(cr.losses);
        wr_u64(cr.discos);
        wr_u64(cr.sabotage_plays);
        wr_u64(cr.sabotage_wins);
        wr_u64(cr.retrieval_plays);
        wr_u64(cr.retrieval_wins);
        wr_u64(cr.tdm_plays);
        wr_u64(cr.tdm_wins);
    }
    wr_u32(static_cast<std::uint32_t>(psp_seen_player_games_.size()));
    for (const auto& [gid, g, aid] : psp_seen_player_games_) {
        wr_str(gid);
        wr_u32(static_cast<std::uint32_t>(g));
        wr_u32(aid);
    }
    wr_u32(static_cast<std::uint32_t>(psp_seen_cell_games_.size()));
    for (const auto& [gid, g, cid] : psp_seen_cell_games_) {
        wr_str(gid);
        wr_u32(static_cast<std::uint32_t>(g));
        wr_u32(cid);
    }
    if (std::ofstream fs(tmp, std::ios::binary | std::ios::trunc); fs) {
        fs.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
        fs.close();
        std::error_code ec;
        std::filesystem::rename(tmp, p, ec);
        if (ec) {
            std::filesystem::remove(p, ec);
            std::filesystem::rename(tmp, p, ec);
        }
    }
}

void OmegaServer::record_psp_profile_blob(std::string_view game_id, std::uint32_t account_id,
                                          std::span<const std::uint8_t> blob) {
    if (!account_id || !games::is_psp_syphon_game(game_id)) return;
    ensure_psp_stats_loaded();
    const std::string gid(game_id);
    auto& rec = psp_player_stats_[{gid, account_id}];
    rec.game_id = gid;
    rec.account_id = account_id;
    rec.has_profile = true;
    rec.profile.fill(0);
    std::copy_n(blob.begin(), std::min<std::size_t>(blob.size(), 256), rec.profile.begin());
    rec.updated = clock_ ? clock_() : 0;
    account_sfco_profile_[account_id].assign(rec.profile.begin(), rec.profile.end());
    save_psp_stats();
}

void OmegaServer::record_psp_finish_game(std::string_view game_id, std::uint32_t cookie_account_id,
                                         const std::map<std::string, std::string>& form) {
    ensure_psp_stats_loaded();
    auto parse_i32 = [&](std::string_view key, std::int32_t fallback = 0) -> std::int32_t {
        const auto it = form.find(std::string(key));
        if (it == form.end() || it->second.empty()) return fallback;
        std::int32_t v = fallback;
        auto [ptr, ec] = std::from_chars(it->second.data(), it->second.data() + it->second.size(), v);
        return (ec == std::errc{} && ptr == it->second.data() + it->second.size()) ? v : fallback;
    };
    auto pos_u64 = [&](std::string_view key) -> std::uint64_t {
        return static_cast<std::uint64_t>(std::max<std::int32_t>(0, parse_i32(key, 0)));
    };

    const std::int32_t raw_acct = parse_i32("AccountID", 0);
    std::uint32_t acct_id = raw_acct > 0 ? static_cast<std::uint32_t>(raw_acct) : cookie_account_id;
    std::string gid(games::is_psp_syphon_game(game_id) ? game_id : "sfco");
    if (acct_id != 0) {
        if (const Account* acc = accounts_.find(acct_id); acc && games::is_psp_syphon_game(acc->game_id)) {
            gid = acc->game_id;
        }
    }
    const std::int32_t scert_gid = parse_i32("scertGameID", 0);
    bool changed = false;

    if (acct_id != 0 && accounts_.find(acct_id) != nullptr) {
        const auto pkey = std::make_tuple(gid, scert_gid, acct_id);
        const bool dup_player = (scert_gid != 0) &&
                                (std::find(psp_seen_player_games_.begin(), psp_seen_player_games_.end(), pkey) !=
                                 psp_seen_player_games_.end());
        if (!dup_player) {
            if (scert_gid != 0) {
                if (psp_seen_player_games_.size() >= 4096)
                    psp_seen_player_games_.erase(psp_seen_player_games_.begin());
                psp_seen_player_games_.push_back(pkey);
            }
            auto& rec = psp_player_stats_[{gid, acct_id}];
            rec.game_id = gid;
            rec.account_id = acct_id;
            const auto lvl = static_cast<std::uint32_t>(std::max<std::int32_t>(0, parse_i32("level", 0)));
            if (lvl > rec.svo_level) rec.svo_level = lvl;

            std::uint64_t add_w = pos_u64("wins");
            std::uint64_t add_t = pos_u64("ties");
            std::uint64_t add_l = pos_u64("losses");
            if (add_w == 0 && add_t == 0 && add_l == 0) {
                add_w = pos_u64("winCount");
                add_l = pos_u64("lossCount");
                if (add_w == 0 && add_l == 0 && form.contains("gameResult")) {
                    const std::int32_t gr = parse_i32("gameResult", 0);
                    if (gr == 1) add_w = 1;
                    else if (gr == 2) add_l = 1;
                    else if (gr == 3) add_t = 1;
                }
            }
            rec.svo_wins += add_w;
            rec.svo_ties += add_t;
            rec.svo_losses += add_l;
            rec.svo_kills += pos_u64("totalKills");
            rec.svo_deaths += pos_u64("deaths");
            rec.svo_headshots += pos_u64("headshots");
            rec.svo_suicides += pos_u64("suicides");
            rec.svo_revives += pos_u64("revives");
            rec.svo_heals += pos_u64("heals");
            rec.svo_team_kills += pos_u64("teamKills");
            static constexpr std::string_view kWeaponKeys[11] = {
                "killsRifle", "killsKnife",   "killsGun",    "killsSMG",   "killsGrenade", "killsMine",
                "killsShotgun", "killsSniper", "killsMGun", "killsMelee", "killsSpecial"};
            for (std::size_t i = 0; i < 11; ++i) rec.svo_weapon_kills[i] += pos_u64(kWeaponKeys[i]);
            rec.updated = clock_ ? clock_() : 0;
            changed = true;
        }
    }

    const std::int32_t combat_type = parse_i32("CombatType", -1);
    auto record_cell_side = [&](std::int32_t raw_cid, std::uint64_t w, std::uint64_t l, std::uint64_t d) {
        if (raw_cid <= 0 || (w == 0 && l == 0 && d == 0)) return;
        const auto cid = static_cast<std::uint32_t>(raw_cid);
        const auto* clan = social_.clan(cid);
        const std::string cgid = (clan && games::is_psp_syphon_game(clan->game_id)) ? clan->game_id : gid;
        const auto ckey = std::make_tuple(cgid, scert_gid, cid);
        if (scert_gid != 0 &&
            std::find(psp_seen_cell_games_.begin(), psp_seen_cell_games_.end(), ckey) != psp_seen_cell_games_.end()) {
            return;
        }
        if (scert_gid != 0) {
            if (psp_seen_cell_games_.size() >= 4096) psp_seen_cell_games_.erase(psp_seen_cell_games_.begin());
            psp_seen_cell_games_.push_back(ckey);
        }
        auto& cr = psp_cell_stats_[{cgid, cid}];
        cr.game_id = cgid;
        cr.cell_id = cid;
        cr.wins += w;
        cr.losses += l;
        cr.discos += d;
        const std::uint64_t plays = w + l;
        if (combat_type == 1) {
            cr.sabotage_plays += std::max<std::uint64_t>(1, plays);
            cr.sabotage_wins += w;
        } else if (combat_type == 0) {
            cr.retrieval_plays += std::max<std::uint64_t>(1, plays);
            cr.retrieval_wins += w;
        } else {
            cr.tdm_plays += std::max<std::uint64_t>(1, plays);
            cr.tdm_wins += w;
        }
        changed = true;
    };

    record_cell_side(parse_i32("clanA", 0), pos_u64("clanAWins"), pos_u64("clanALosses"), pos_u64("clanADiscos"));
    record_cell_side(parse_i32("clanB", 0), pos_u64("clanBWins"), pos_u64("clanBLosses"), pos_u64("clanBDiscos"));
    if (parse_i32("clanA", 0) <= 0 && parse_i32("clanB", 0) <= 0 && parse_i32("clanid", 0) > 0) {
        record_cell_side(parse_i32("clanid", 0), pos_u64("wins"), pos_u64("losses"), 0);
    }

    if (changed) save_psp_stats();
}

std::string OmegaServer::active_psp_game_for_account(std::uint32_t account_id) const {
    if (account_id == 0) return {};
    if (const Conn* c = conn_of_account(account_id); c && !c->closing && games::is_psp_syphon_game(c->game_id)) {
        return c->game_id;
    }
    const std::uint64_t now = clock_ ? clock_() : 0;
    for (const auto& [sk, res] : resumable_) {
        (void)sk;
        if (res.account == account_id && res.until > now && games::is_psp_syphon(res.app_id)) {
            return games::is_sfdm(res.app_id) ? "sfdm" : (games::is_sfls(res.app_id) ? "sfls" : "sfco");
        }
    }
    for (const auto& ws : worker_sessions_) {
        if (ws.account_id == account_id && games::is_psp_syphon_game(ws.game_id)) return ws.game_id;
    }
    return {};
}

std::string OmegaServer::active_psp_game_for_ip(std::uint32_t peer_ip) const {
    if (peer_ip == 0) return {};
    const Conn* best = nullptr;
    for (const auto& [cid, c] : conns_) {
        (void)cid;
        if (c.closing || c.peer_ip != peer_ip || !games::is_psp_syphon_game(c.game_id)) continue;
        if (!best || c.connected_at >= best->connected_at) best = &c;
    }
    if (best) return best->game_id;
    const AdminSessionView* best_ws = nullptr;
    for (const auto& ws : worker_sessions_) {
        if (ws.peer_ip != peer_ip || !games::is_psp_syphon_game(ws.game_id)) continue;
        if (!best_ws || ws.connected_at >= best_ws->connected_at) best_ws = &ws;
    }
    if (best_ws) return best_ws->game_id;
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::uint64_t best_until = 0;
    std::string res_gid;
    for (const auto& [sk, res] : resumable_) {
        (void)sk;
        if (res.peer_ip == peer_ip && res.until > now && games::is_psp_syphon(res.app_id) && res.until >= best_until) {
            best_until = res.until;
            res_gid = games::is_sfdm(res.app_id) ? "sfdm" : (games::is_sfls(res.app_id) ? "sfls" : "sfco");
        }
    }
    return res_gid;
}

std::optional<OmegaServer::PspPlayerStatsView> OmegaServer::psp_player_stats(std::uint32_t account_id,
                                                                             std::string_view game_id) const {
    ensure_psp_stats_loaded();
    const Account* acc = accounts_.find(account_id);
    if (!acc) return std::nullopt;
    const std::string resolved_gid = !game_id.empty() ? std::string(game_id) : acc->game_id;
    if (!games::is_psp_syphon_game(resolved_gid)) return std::nullopt;
    if (acc->game_id != resolved_gid && !acc->can_access_game(resolved_gid, true)) return std::nullopt;
    if (acc->game_id != resolved_gid && !psp_player_stats_.contains({resolved_gid, account_id})) {
        const Conn* c = conn_of_account(account_id);
        if (!c || c->closing || c->game_id != resolved_gid) return std::nullopt;
    }

    PspPlayerStatsView v;
    v.account_id = acc->id;
    v.name = acc->name;
    v.game_id = resolved_gid;
    if (const Conn* c = conn_of_account(account_id); c && !c->closing && c->game_id == resolved_gid) {
        v.status = c->world_id ? "in_game" : "online";
    }
    if (const auto* clan = social_.clan_for(account_id);
        clan && (clan->game_id.empty() || clan->game_id == resolved_gid)) {
        v.cell_id = clan->id;
        v.cell_name = clan->name;
        const std::string tag16 = get_str(std::span<const std::uint8_t>(clan->stats).subspan(0x10, 8), 0, 8);
        const std::string tag0 = get_str(std::span<const std::uint8_t>(clan->stats).subspan(0x00, 8), 0, 8);
        auto clean_tag = [](std::string_view t) {
            return !t.empty() && t.size() <= 6 &&
                   std::all_of(t.begin(), t.end(), [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; });
        };
        if (clean_tag(tag16)) v.cell_tag = tag16;
        else if (clean_tag(tag0)) v.cell_tag = tag0;
    }

    const auto it = psp_player_stats_.find({resolved_gid, account_id});
    std::span<const std::uint8_t> prof_span;
    if (it != psp_player_stats_.end() && it->second.has_profile) {
        prof_span = it->second.profile;
        v.has_profile = true;
    } else if (const auto pit = account_sfco_profile_.find(account_id);
               pit != account_sfco_profile_.end() && pit->second.size() >= 0x58) {
        prof_span = pit->second;
        v.has_profile = true;
    }

    std::uint32_t prof_level = 0;
    std::uint64_t prof_games = 0, prof_wins = 0;
    std::uint64_t prof_kills = 0, prof_deaths = 0, prof_suicides = 0;
    std::uint64_t prof_revives = 0, prof_obj = 0, prof_hs = 0;
    if (prof_span.size() >= 0x58) {
        auto u16_at = [&](std::size_t off) -> std::uint16_t {
            return static_cast<std::uint16_t>(prof_span[off] | (static_cast<std::uint16_t>(prof_span[off + 1]) << 8));
        };
        auto u32_at = [&](std::size_t off) -> std::uint32_t {
            return static_cast<std::uint32_t>(prof_span[off]) |
                   (static_cast<std::uint32_t>(prof_span[off + 1]) << 8) |
                   (static_cast<std::uint32_t>(prof_span[off + 2]) << 16) |
                   (static_cast<std::uint32_t>(prof_span[off + 3]) << 24);
        };
        if (u32_at(0x00) == 0x12345678u) {
            const std::string cname = get_str(prof_span, 0x0c, 16);
            if (std::all_of(cname.begin(), cname.end(), [](unsigned char ch) { return ch >= 0x20 && ch <= 0x7e; }))
                v.codename = cname;
            const std::string ctag = get_str(prof_span, 0x1c, 5);
            if (!ctag.empty() &&
                std::all_of(ctag.begin(), ctag.end(), [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; })) {
                v.cell_tag = ctag;
            }
            prof_level = u32_at(0x24);
            for (std::size_t m = 0; m < 5; ++m) {
                prof_games += u16_at(0x28 + m * 2);
                prof_wins += u16_at(0x32 + m * 2);
            }
            prof_kills = u32_at(0x40);
            prof_deaths = u32_at(0x44);
            prof_suicides = u32_at(0x48);
            prof_revives = u32_at(0x4c);
            prof_obj = u32_at(0x50);
            prof_hs = u32_at(0x54);
        }
    }

    if (it != psp_player_stats_.end()) {
        const auto& r = it->second;
        v.level = std::max(prof_level, r.svo_level);
        const std::uint64_t svo_total_games = r.svo_wins + r.svo_losses + r.svo_ties;
        if (svo_total_games >= prof_games) {
            v.wins = std::max(prof_wins, r.svo_wins);
            v.ties = r.svo_ties;
            v.losses = r.svo_losses;
            v.games = v.wins + v.losses + v.ties;
        } else {
            v.games = prof_games;
            v.wins = std::max(prof_wins, r.svo_wins);
            v.ties = r.svo_ties;
            v.losses = (v.games > v.wins + v.ties) ? (v.games - v.wins - v.ties) : r.svo_losses;
        }
        v.kills = std::max(prof_kills, r.svo_kills);
        v.deaths = std::max(prof_deaths, r.svo_deaths);
        v.headshots = std::max(prof_hs, r.svo_headshots);
        v.suicides = std::max(prof_suicides, r.svo_suicides);
        v.revives = std::max(prof_revives, r.svo_revives);
        v.heals = r.svo_heals;
        v.team_kills = r.svo_team_kills;
        v.objectives = prof_obj;
        v.weapon_kills = r.svo_weapon_kills;
        v.updated = r.updated;
    } else if (v.has_profile) {
        v.level = prof_level;
        v.games = prof_games;
        v.wins = prof_wins;
        v.losses = (prof_games > prof_wins) ? (prof_games - prof_wins) : 0;
        v.kills = prof_kills;
        v.deaths = prof_deaths;
        v.headshots = prof_hs;
        v.suicides = prof_suicides;
        v.revives = prof_revives;
        v.objectives = prof_obj;
    }
    return v;
}

std::vector<OmegaServer::PspPlayerStatsView> OmegaServer::psp_player_leaderboard(std::string_view game_id,
                                                                                 std::size_t limit) const {
    ensure_psp_stats_loaded();
    std::vector<PspPlayerStatsView> rows;
    for (const auto& acc : accounts_.accounts()) {
        if (acc.game_id != game_id && !acc.can_access_game(game_id, true)) continue;
        if (auto st = psp_player_stats(acc.id, game_id)) rows.push_back(std::move(*st));
    }
    std::sort(rows.begin(), rows.end(), [](const PspPlayerStatsView& a, const PspPlayerStatsView& b) {
        if (a.kills != b.kills) return a.kills > b.kills;
        if (a.wins != b.wins) return a.wins > b.wins;
        if (a.level != b.level) return a.level > b.level;
        if (a.headshots != b.headshots) return a.headshots > b.headshots;
        if (a.deaths != b.deaths) return a.deaths < b.deaths;
        return a.account_id < b.account_id;
    });
    if (rows.size() > limit) rows.resize(limit);
    return rows;
}

OmegaServer::PspCellStatsView OmegaServer::psp_cell_stats(std::uint32_t cell_id, std::string_view game_id) const {
    ensure_psp_stats_loaded();
    PspCellStatsView v;
    v.cell_id = cell_id;
    v.name = "Cell";
    const auto* clan = social_.clan(cell_id);
    if (clan && (game_id.empty() || clan->game_id.empty() || clan->game_id == game_id)) {
        v.game_id = clan->game_id;
        v.name = clan->name;
        v.leader_id = clan->leader;
        if (const Account* ldr = accounts_.find(clan->leader)) v.leader_name = ldr->name;
        v.member_count = clan->members.size();
        auto clean_tag = [](std::string_view t) {
            return !t.empty() && t.size() <= 6 &&
                   std::all_of(t.begin(), t.end(), [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; });
        };
        const std::string t16 = get_str(std::span<const std::uint8_t>(clan->stats).subspan(0x10, 8), 0, 8);
        const std::string t0 = get_str(std::span<const std::uint8_t>(clan->stats).subspan(0x00, 8), 0, 8);
        if (clean_tag(t16)) v.tag = t16;
        else if (clean_tag(t0)) v.tag = t0;
        if (v.tag.empty() && clan->leader != 0) {
            if (auto pst = psp_player_stats(clan->leader); pst && !pst->cell_tag.empty()) v.tag = pst->cell_tag;
        }
    }
    const std::string lookup_gid = !v.game_id.empty() ? v.game_id : std::string(game_id.empty() ? "sfco" : game_id);
    if (const auto it = psp_cell_stats_.find({lookup_gid, cell_id}); it != psp_cell_stats_.end()) {
        v.wins = it->second.wins;
        v.losses = it->second.losses;
        v.discos = it->second.discos;
        v.sabotage_plays = it->second.sabotage_plays;
        v.sabotage_wins = it->second.sabotage_wins;
        v.retrieval_plays = it->second.retrieval_plays;
        v.retrieval_wins = it->second.retrieval_wins;
        v.tdm_plays = it->second.tdm_plays;
        v.tdm_wins = it->second.tdm_wins;
    }
    return v;
}

std::vector<OmegaServer::PspCellStatsView> OmegaServer::psp_cell_leaderboard(std::string_view game_id,
                                                                             std::size_t limit) const {
    ensure_psp_stats_loaded();
    std::vector<PspCellStatsView> rows;
    for (const auto& [cid, clan] : social_.clans()) {
        if (clan.game_id != game_id) continue;
        rows.push_back(psp_cell_stats(cid, game_id));
    }
    std::sort(rows.begin(), rows.end(), [](const PspCellStatsView& a, const PspCellStatsView& b) {
        if (a.wins != b.wins) return a.wins > b.wins;
        if (a.member_count != b.member_count) return a.member_count > b.member_count;
        if (a.losses != b.losses) return a.losses < b.losses;
        return a.cell_id < b.cell_id;
    });
    if (rows.size() > limit) rows.resize(limit);
    return rows;
}

OmegaServer::SfcoLiveSummary OmegaServer::sfco_live_summary(std::string_view game_id) const {
    const auto match_app = [&](std::int32_t app_id) {
        if (game_id == "sfdm") return games::is_sfdm(app_id);
        if (game_id == "sfls") return games::is_sfls(app_id);
        return games::is_sfco(app_id);
    };
    SfcoLiveSummary s;
    for (const auto& [wid, g] : games_) {
        (void)wid;
        if (g.world_status != kWorldClosed && match_app(g.app_id)) ++s.active_games;
    }
    std::map<std::uint32_t, bool> seen_in_game;
    for (const auto& [cid, c] : conns_) {
        (void)cid;
        if (c.closing || !c.account_id || !match_app(c.app_id)) continue;
        bool& in_game = seen_in_game[c.account_id];
        if (c.world_id != 0) in_game = true;
    }
    for (const auto& ws : worker_sessions_) {
        if (!ws.account_id || ws.game_id != game_id) continue;
        bool& in_game = seen_in_game[ws.account_id];
        if (ws.world_id != 0) in_game = true;
    }
    s.players_online = static_cast<std::int32_t>(seen_in_game.size());
    for (const auto& [aid, ig] : seen_in_game) {
        (void)aid;
        if (ig) ++s.players_in_game;
    }
    return s;
}

void OmegaServer::on_sfco_create_game(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::CreateGameResponse);
    const auto* module = find_game_module(c.game_id);
    ServerGame g;
    g.app_id = get_i32(req, 0x28);
    g.min_players = get_i32(req, 0x2c);
    g.max_players = get_i32(req, 0x30);
    g.game_level = get_i32(req, 0x34);
    g.game_name = get_str(req, 0x38, 64);
    g.password = get_str(req, 0x78, 32);
    g.game_host_type = get_i32(req, 0xe0);
    const int max_allowed = std::max(config_.max_players, 8);
    if (!module || module->status != "online" || g.app_id != c.app_id ||
        g.game_host_type != 4 || g.min_players < 0 || g.min_players > g.max_players ||
        g.max_players < 1 || g.max_players > max_allowed ||
        g.game_name.empty() || g.game_name.size() > 63 || g.password.size() > 31) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::sfco::CreateGameResponse, r);
        return;
    }
    if (c.world_id != 0) {
        if (const auto existing = games_.find(c.world_id);
            existing != games_.end() && existing->second.world_status != kWorldClosed &&
            existing->second.host_conn == c.id && existing->second.game_name == g.game_name) {
            put_i32(r, kStatusOffset, status::Success);
            put_i32(r, 0x1c, static_cast<std::int32_t>(c.world_id));
            send(c.id, mid::sfco::CreateGameResponse, r);
            return;
        }
        leave_world(c);
    }
    g.world_id = allocate_world_id();
    g.channel_id = channel_of(c);
    g.host_conn = c.id;
    g.host_account = c.account_id;
    g.players.push_back(c.account_id);
    g.created = clock_ ? clock_() : 0;
    g.skill_level = get_i32(req, 0xb8);
    g.rules_set = get_i32(req, 0xbc);
    for (std::size_t i = 0; i < g.generic_fields.size(); ++i)
        g.generic_fields[i] = get_i32(req, 0xc0 + i * 4);
    g.generic_fields[2] = static_cast<std::int32_t>(c.account_id);
    c.world_id = g.world_id;
    games_.emplace(c.world_id, std::move(g));
    put_i32(r, kStatusOffset, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(c.world_id));
    send(c.id, mid::sfco::CreateGameResponse, r);
    log("game " + std::to_string(c.world_id) + " created (" +
        std::string(c.game_id == "sfdm" ? "Dark Mirror" : (c.game_id == "sfls" ? "Logan's Shadow" : "Combat Ops")) +
        ") by " + c.name + ": '" + games_[c.world_id].game_name + "'");
    broadcast_roster();
}

bool OmegaServer::resume_original(Conn& c, std::span<const std::uint8_t> body, std::size_t key_offset) {
    if (body.size() < key_offset + kSessionKeyLength) return false;
    const std::string key = get_str(body, key_offset, kSessionKeyLength);
    if (key.empty()) return false;
    // 134on4: the MAS connection may still be open when the MLS connection speaks (the two sockets are separate);
    // its login moves over by the same SessionKey.
    for (auto& [id, other] : conns_) {
        if (id == c.id || !other.retail_flow() || other.kind != c.kind || !other.account_id || other.session_key != key) continue;
        if ((games::is_psp_syphon(c.app_id) || games::is_psp_syphon(other.app_id)) && c.app_id != other.app_id) return false;
        c.account_id = other.account_id;
        c.name = other.name;
        c.admin = other.admin;
        c.moderator = other.moderator;
        c.session_key = key;
        c.in_channel = true;
        c.medius_session = other.medius_session;
        c.policy_seen = other.policy_seen;
        c.hello = other.hello;
        c.hw_probed = other.hw_probed;
        c.hw_dcache_coherent = other.hw_dcache_coherent;
        c.applied_fixes_mask = other.applied_fixes_mask;
        c.loaded_caves_mask = other.loaded_caves_mask;
        if (c.account_id && !c.hello.os.empty()) account_hw_os_[c.account_id] = c.hello.os;
        else if (const auto hw = account_hw_os_.find(c.account_id); hw != account_hw_os_.end() && c.hello.os.empty())
            c.hello.os = hw->second;
        c.location_id = other.location_id ? other.location_id : location_of(other);
        if (c.account_id && c.location_id) account_location_[c.account_id] = c.location_id;
        c.lobby_filter = other.lobby_filter;
        c.sfco_profile = other.sfco_profile;
        if (c.sfco_profile.empty()) {
            if (const auto pit = account_sfco_profile_.find(c.account_id); pit != account_sfco_profile_.end())
                c.sfco_profile = pit->second;
        }
        c.sfco_open_psid = other.sfco_open_psid;
        c.has_sfco_open_psid = other.has_sfco_open_psid;
        c.sfco_game_filter = other.sfco_game_filter;
        c.sfco_game_filters = other.sfco_game_filters;
        c.next_sfco_filter_id = other.next_sfco_filter_id;
        c.sfco_uploads = std::move(other.sfco_uploads);
        if (std::all_of(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), [](std::uint8_t v) { return v == 0; })) {
            c.sfco_rsa_public_key = other.sfco_rsa_public_key;
            if (std::all_of(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(),
                            [](std::uint8_t v) { return v == 0; })) {
                if (const auto kit = account_sfco_rsa_public_key_.find(c.account_id);
                    kit != account_sfco_rsa_public_key_.end()) {
                    c.sfco_rsa_public_key = kit->second;
                }
            }
        } else {
            account_sfco_rsa_public_key_[c.account_id] = c.sfco_rsa_public_key;
        }
        if (!c.app_id) c.app_id = other.app_id;
        if (c.game_id == "sfos" && other.game_id != "sfos") c.game_id = other.game_id;
        // 134on4 batch 3: a game it is in (or hosts through MGCL) follows the login to the new connection.
        c.world_id = other.world_id;
        other.world_id = 0;
        for (auto& [world, g] : games_)
            if (g.host_conn == id) g.host_conn = c.id;
        other.account_id = 0;  // the old connection leaves without a logout of this login
        other.session_key.clear();
        apply_sfos_region_fixes(c);
        log("login: " + c.name + " moved from conn " + std::to_string(id) + " to conn " + std::to_string(c.id) +
            " (the original's move to the MLS connection, 0044ce60; by its SessionKey)");
        broadcast_roster();
        return true;
    }
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (!resumable_.contains(key)) load_handoff_sessions(now);
    if (resumable_.empty()) return false;
    const auto it = resumable_.find(key);
    if (it == resumable_.end() || it->second.until <= now || it->second.kind != c.kind) return false;
    const Resumable res = it->second;
    if ((games::is_psp_syphon(c.app_id) || games::is_psp_syphon(res.app_id)) && c.app_id != res.app_id) return false;
    const Account* a = accounts_.find(res.account);
    resumable_.erase(it);
    consumed_handoffs_.insert(key);
    if (!a || conn_of_account(a->id)) return false;
    c.account_id = a->id;
    c.name = a->name;
    c.admin = a->admin;
    c.moderator = a->moderator;
    c.session_key = key;
    c.medius_session = true;
    c.in_channel = true;
    c.policy_seen = res.policy_seen ? res.policy_seen : a->accepted_policy;
    if (!c.app_id && res.app_id) c.app_id = res.app_id;
    if (games::is_sfco(c.app_id)) c.game_id = "sfco";
    else if (games::is_sfls(c.app_id)) c.game_id = "sfls";
    else if (games::is_sfdm(c.app_id)) c.game_id = "sfdm";
    if (const auto loc = account_location_.find(c.account_id); loc != account_location_.end())
        c.location_id = loc->second;
    if (const auto lf = account_lobby_filter_.find(c.account_id); lf != account_lobby_filter_.end())
        c.lobby_filter = lf->second;
    if (c.sfco_profile.empty()) {
        if (const auto pit = account_sfco_profile_.find(c.account_id); pit != account_sfco_profile_.end())
            c.sfco_profile = pit->second;
    }
    if (std::all_of(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), [](std::uint8_t v) { return v == 0; })) {
        if (const auto kit = account_sfco_rsa_public_key_.find(c.account_id); kit != account_sfco_rsa_public_key_.end())
            c.sfco_rsa_public_key = kit->second;
    } else {
        account_sfco_rsa_public_key_[c.account_id] = c.sfco_rsa_public_key;
    }
    // Cross-process handoff or fresh login after emulator/console restart: always start with clean masks so
    // code caves are uploaded before any jump hook is poked.
    c.applied_fixes_mask = 0;
    c.loaded_caves_mask = 0;
    account_sfos_fixes_mask_.erase(c.account_id);
    account_sfos_caves_mask_.erase(c.account_id);
    if (const auto hw = account_hw_os_.find(c.account_id); hw != account_hw_os_.end() && c.hello.os.empty()) {
        c.hello.os = hw->second;
        c.hw_probed = true;
    } else if (c.hello.os.empty() && !c.hw_probed) {
        send_ps2_hardware_probe(c);
    }
    c.banned_login = res.banned_login;
    c.ban_until = res.ban_until;
    c.ban_reason = res.ban_reason;
    apply_sfos_region_fixes(c);
    log("login: " + c.name + " resumed on conn " + std::to_string(c.id) +
        " (the original's move to the MLS connection, 0044ce60; by its SessionKey)");
    broadcast_roster();
    return true;
}

void OmegaServer::on_session_begin(Conn& c, std::span<const std::uint8_t> req) {
    c.session_key = to_hex(random_bytes(8));  // 16 characters + NUL = SessionKey[17]
    auto r = response(req, msize::SessionBeginResponse);
    put_str(r, kSessionKeyOffset, kSessionKeyLength, c.session_key);  // 0x00446d00 copies resp+0x15 to lobby+0x2429
    put_i32(r, 0x2c, status::Success);                               // 0x00446d00 tests +0x2c
    send(c.id, mid::SessionBeginResponse, r);
}

// 134on4 (ONLINE.md §8.5): the original wire's SessionBegin, the first request of SFOLobby_Authenticate 0x0044d510.
// Request (0x1c, SFOLobby_SessionBeginRequest 0x0044cbe0): MessageID "1" at +0, ConnectionClass 1 at +0x18.
// Response (0x30, handler 0x0046c8b0): status +0x18 (the request fails unless 0), SessionKey[17] +0x1c, which the
// handler keeps for MediusGetMySessionKey and the client puts in every later request.
void OmegaServer::on_medius_session_begin(Conn& c, std::span<const std::uint8_t> req) {
    c.session_key = to_hex(random_bytes(8));  // 16 characters + NUL = SessionKey[17]
    c.medius_session = true;
    auto r = response(req, msize::MediusSessionBeginResponse);
    put_i32(r, kStatusOffset, status::Success);
    put_str(r, 0x1c, kSessionKeyLength, c.session_key);
    send(c.id, mid::MediusSessionBeginResponse, r);
}

// 134on4: GetMyIP (registration 27 / 28) on the original wire. Request (0x26): MessageID, SessionKey +0x15.
// Response (0x30): the address text at +0x15 (SFOLobby_Callback_GetMyIP 0x00446d00 copies it to myIp +0x2429, read
// back by SFOLobby_PackIPAddress in the MLS move), status +0x2c. SFOLobby_GetMyIP 0x0044c620 fails (error 1) on an
// empty address. The server gives the address it sees the client at, as a Medius server would.
void OmegaServer::on_get_my_ip(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetMyIPResponse);
    put_str(r, 0x15, 0x2c - 0x15, ipv4_text(c.peer_ip));
    put_i32(r, 0x2c, status::Success);
    send(c.id, mid::SessionBeginResponse, r);
}

// 134on4: SessionEnd (5 -> 6). SFOLobby_ConnectUniverse 0x00442b50 sends it before a second Authenticate on a live
// connection; the response (0x1c, handler 0x0046c940) carries status +0x18; 0 makes the client drop its key.
void OmegaServer::on_session_end(Conn& c, std::span<const std::uint8_t> req) {
    c.medius_session = false;
    auto r = response(req, msize::SessionEndResponse);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::SessionEndResponse, r);
}

// 134on4: UpdateUserState (73, 0x18 bytes: SessionKey[17] +0, the state +0x14; Login_CE60 in
// SFOLobby_MediusConnectMLS 0x0044ce60 sends state 1). Nothing answers it (UpdateUserStateHandler only sizes it).
void OmegaServer::on_update_user_state(Conn& c, std::span<const std::uint8_t> req) {
    const std::int32_t state = get_i32(req, 0x14);
    log("conn " + std::to_string(c.id) + ": user state " + std::to_string(state) +
        (c.account_id ? " (" + c.name + ")" : std::string(" (no login on this connection)")));
    // SFOLobby_ExitGame 0x0044e340 sends UpdateClientState(2) then UpdateClientState(1) when leaving a game world
    // (including after a failed/timed-out P2P join). For a non-host player, remove them from the world so they do not
    // remain counted as a ghost agent in the game.
    if (state == 2 && c.world_id != 0) {
        const auto it = games_.find(c.world_id);
        if (it == games_.end() || it->second.host_conn != c.id || c.game_id == "rcuya") {
            if (it != games_.end() && !it->second.in_progress && !it->second.p2p_relayed && c.account_id != 0) {
                const std::uint64_t now = clock_ ? clock_() : 0;
                const auto j_it = last_p2p_join_at_.find(c.account_id);
                if (j_it != last_p2p_join_at_.end() && now >= j_it->second && now - j_it->second <= 45) {
                    cgnat_accounts_.insert(c.account_id);
                    if (it->second.host_account) cgnat_accounts_.insert(it->second.host_account);
                    it->second.host_cgnat = true;
                    log("p2p relay: direct P2P join timed out for " + c.name + " in world " +
                        std::to_string(c.world_id) + "; flagging CGNAT relay for subsequent joins");
                }
            }
            leave_world(c);
            broadcast_roster();
        }
    }
}

const char* OmegaServer::location_name(std::int32_t location_id) {
    switch (location_id) {
    case kLocationUsa: return "USA";
    case kLocationEurope: return "EUROPE";
    case kLocationAsia: return "ASIA";
    case kLocationUsaCheats: return "USA (CHEATS ALLOWED)";
    case kLocationEuropeCheats: return "EUROPE (CHEATS ALLOWED)";
    case kLocationAsiaCheats: return "ASIA (CHEATS ALLOWED)";
    case kLocationExperimental: return "EXPERIMENTAL";
    case kLocationFuntuna: return "FUNTUNA / OPENTUNA";
    case 40: return "Aquatos";
    case 41: return "Metropolis";
    case 42: return "Marcadia";
    case 43: return "Tyhrranosis";
    case 44: return "Veldin";
    default: return "USA";
    }
}

bool OmegaServer::sfos_region_enabled(std::int32_t location_id) const {
    return location_id >= kLocationUsa && location_id <= kLocationFuntuna &&
           config_.disabled_sfos_regions.count(location_id) == 0;
}

bool OmegaServer::sfos_region_fix_enabled(std::int32_t location_id, std::string_view fix_id) const {
    const auto it = config_.sfos_region_fixes.find(location_id);
    if (it == config_.sfos_region_fixes.end()) return false;
    return it->second.contains(std::string(fix_id));
}

std::set<std::string> OmegaServer::sfos_region_fixes_for(std::int32_t location_id) const {
    const auto it = config_.sfos_region_fixes.find(location_id);
    return it != config_.sfos_region_fixes.end() ? it->second : std::set<std::string>{};
}

std::string OmegaServer::set_sfos_region_fix(std::int32_t location_id, std::string_view fix_id, bool enabled,
                                             std::string_view who) {
    if (location_id < kLocationUsa || location_id > kLocationFuntuna)
        return "region: invalid SFOS region ID (expected 1..8)";
    if (fix_id != "tokyo_hazmat" && fix_id != "carthage3_swat" && fix_id != "ukraine_ivankov" &&
        fix_id != "audio_dialogue")
        return "region: unknown fix '" + std::string(fix_id) +
               "' (expected tokyo_hazmat, carthage3_swat, ukraine_ivankov, or audio_dialogue)";
    auto& set = config_.sfos_region_fixes[location_id];
    if (enabled) set.insert(std::string(fix_id));
    else set.erase(std::string(fix_id));
    if (set.empty()) config_.sfos_region_fixes.erase(location_id);
    save_policy();
    if (!config_.handoff_path.empty() && sfos_region_worker_port(location_id) != 0) {
        const std::string cmd_path = config_.handoff_path + ".cmd." + std::to_string(location_id);
        std::ofstream out(cmd_path, std::ios::binary | std::ios::trunc);
        if (out) out << "reload_policy\n";
    }
    std::size_t updated_players = 0;
    for (auto& [cid, c] : conns_) {
        (void)cid;
        if (!c.closing && c.kind == ClientKind::Original && c.game_id == "sfos" && location_of(c) == location_id) {
            apply_sfos_region_fixes(c, true);
            ++updated_players;
        }
    }
    const std::string rname = location_name(location_id);
    log("admin (" + std::string(who) + "): sfos region " + std::to_string(location_id) + " (" + rname + ") fix " +
        std::string(fix_id) + "=" + (enabled ? "1" : "0") + " (" + std::to_string(updated_players) + " player(s) updated)");
    return "SFOS region '" + rname + "' fix '" + std::string(fix_id) + "' " + (enabled ? "enabled" : "disabled");
}

void OmegaServer::send_memory_poke_u32(std::uint32_t conn_id, std::uint32_t addr, std::uint32_t val, bool also_uncached) {
    if (also_uncached && addr < 0x02000000u) {
        std::vector<std::uint8_t> upoke(12, 0);
        put_i32(upoke, 0, static_cast<std::int32_t>(0x20000000u | addr));
        put_i32(upoke, 4, 4);
        put_i32(upoke, 8, static_cast<std::int32_t>(val));
        send(conn_id, rt::MemoryPoke, upoke);
    }
    std::vector<std::uint8_t> poke(12, 0);
    put_i32(poke, 0, static_cast<std::int32_t>(addr));
    put_i32(poke, 4, 4);
    put_i32(poke, 8, static_cast<std::int32_t>(val));
    send(conn_id, rt::MemoryPoke, poke);
}

void OmegaServer::send_memory_poke_words(std::uint32_t conn_id, std::uint32_t base_addr,
                                         std::span<const std::uint32_t> words) {
    constexpr std::size_t kWordsPerChunk = 64;  // 256 bytes per RT MemoryPoke message
    for (std::size_t i = 0; i < words.size(); i += kWordsPerChunk) {
        const std::size_t n = std::min(kWordsPerChunk, words.size() - i);
        const std::uint32_t addr = base_addr + static_cast<std::uint32_t>(i * 4);
        const std::uint32_t byte_len = static_cast<std::uint32_t>(n * 4);
        std::vector<std::uint8_t> poke(8 + byte_len, 0);
        put_i32(poke, 0, static_cast<std::int32_t>(addr));
        put_i32(poke, 4, static_cast<std::int32_t>(byte_len));
        for (std::size_t w = 0; w < n; ++w)
            put_i32(poke, 8 + w * 4, static_cast<std::int32_t>(words[i + w]));
        send(conn_id, rt::MemoryPoke, poke);
    }
}

void OmegaServer::send_memory_poke_bytes(std::uint32_t conn_id, std::uint32_t base_addr,
                                         std::span<const std::uint8_t> bytes) {
    constexpr std::size_t kBytesPerChunk = 512;  // >= 512 triggers plaintext 0x1E in RtSession::seal
    for (std::size_t i = 0; i < bytes.size(); i += kBytesPerChunk) {
        const std::size_t n = std::min(kBytesPerChunk, bytes.size() - i);
        const std::uint32_t addr = base_addr + static_cast<std::uint32_t>(i);
        std::vector<std::uint8_t> poke(8 + n, 0);
        put_i32(poke, 0, static_cast<std::int32_t>(addr));
        put_i32(poke, 4, static_cast<std::int32_t>(n));
        std::copy(bytes.begin() + static_cast<std::ptrdiff_t>(i),
                  bytes.begin() + static_cast<std::ptrdiff_t>(i + n),
                  poke.begin() + 8);
        send(conn_id, rt::MemoryPoke, poke);
    }
}

bool OmegaServer::stream_ps2_elf_and_exec(Conn& c, std::span<const std::uint8_t> req) {
    if (c.kind != ClientKind::Original || c.helloed || c.closing) return false;
    if (config_.sfos_funtuna_elf_path.empty()) return false;
    std::ifstream in(config_.sfos_funtuna_elf_path, std::ios::binary | std::ios::ate);
    if (!in) {
        log("funtuna: ELF file '" + config_.sfos_funtuna_elf_path + "' not found");
        return false;
    }
    const auto file_size = static_cast<std::size_t>(in.tellg());
    if (file_size < 0x34 || file_size > 12 * 1024 * 1024) {
        log("funtuna: invalid ELF size " + std::to_string(file_size));
        return false;
    }
    std::vector<std::uint8_t> elf(file_size);
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(elf.data()), static_cast<std::streamsize>(file_size))) return false;
    if (elf[0] != 0x7Fu || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') {
        log("funtuna: '" + config_.sfos_funtuna_elf_path + "' is not a valid ELF");
        return false;
    }
    auto rd_u16 = [&](std::size_t off) -> std::uint16_t {
        return static_cast<std::uint16_t>(elf[off]) | static_cast<std::uint16_t>(elf[off + 1] << 8);
    };
    auto rd_u32 = [&](std::size_t off) -> std::uint32_t {
        return static_cast<std::uint32_t>(get_i32(std::span<const std::uint8_t>(elf).subspan(off, 4), 0));
    };
    const std::uint32_t e_entry = rd_u32(0x18);
    const std::uint32_t e_phoff = rd_u32(0x1C);
    const std::uint16_t e_phentsize = rd_u16(0x2A);
    const std::uint16_t e_phnum = rd_u16(0x2C);
    if (!e_entry || !e_phoff || e_phentsize < 32 ||
        static_cast<std::size_t>(e_phoff) + static_cast<std::size_t>(e_phnum) * e_phentsize > elf.size()) {
        log("funtuna: malformed ELF program headers");
        return false;
    }

    const std::int32_t app = c.app_id ? c.app_id : 10411;
    const std::uint32_t timeout_addr = (app == 10414) ? 0x0049A488u : (app == 10794) ? 0x0049FF88u : 0x00497890u;
    const std::uint32_t gui_cb_addr  = (app == 10414) ? 0x00379478u : (app == 10794) ? 0x0037BE18u : 0x004428D8u;
    const std::uint32_t pick_cb_addr = (app == 10414) ? 0x0037DA40u : (app == 10794) ? 0x003803E0u : 0x00446E50u;

    // 1. Disable SFOLobby_Poll timeout (D_00497890 = 0) and NOP the 60 Hz SFOLobby_GuiCallback inside
    //    SFOLobby_RegionSelect so the PS2 drains the TCP stream at full network speed without VSync throttling:
    send_memory_poke_u32(c.id, timeout_addr, 0u);
    send_memory_poke_u32(c.id, gui_cb_addr, 0x00000000u);

    // 2. Stream all PT_LOAD segments into PS2 RAM:
    std::size_t total_streamed = 0;
    for (std::uint16_t i = 0; i < e_phnum; ++i) {
        const std::size_t poff = static_cast<std::size_t>(e_phoff) + static_cast<std::size_t>(i) * e_phentsize;
        const std::uint32_t p_type   = rd_u32(poff + 0x00);
        const std::uint32_t p_offset = rd_u32(poff + 0x04);
        const std::uint32_t p_vaddr  = rd_u32(poff + 0x08);
        const std::uint32_t p_filesz = rd_u32(poff + 0x10);
        if (p_type != 1u || p_filesz == 0) continue;
        if (static_cast<std::size_t>(p_offset) + static_cast<std::size_t>(p_filesz) > elf.size()) return false;
        send_memory_poke_bytes(c.id, p_vaddr,
                               std::span<const std::uint8_t>(elf).subspan(p_offset, p_filesz));
        total_streamed += p_filesz;
    }
    if (total_streamed == 0) return false;

    // 3. Upload ExecPS2 launcher stub at 0x000D0800 (FlushCache(0); FlushCache(2); ExecPS2(e_entry, 0, 0, NULL)):
    const std::uint32_t entry_hi = (e_entry >> 16) & 0xFFFFu;
    const std::uint32_t entry_lo = e_entry & 0xFFFFu;
    const std::array<std::uint32_t, 12> launcher = {
        0x24040000u,                  // li  $a0, 0
        0x24030064u,                  // li  $v1, 0x64 (FlushCache)
        0x0000000Cu,                  // syscall       (FlushCache(0): writeback D-cache)
        0x24040002u,                  // li  $a0, 2
        0x24030064u,                  // li  $v1, 0x64 (FlushCache)
        0x0000000Cu,                  // syscall       (FlushCache(2): invalidate I-cache)
        0x3C040000u | entry_hi,       // lui $a0, hi(e_entry)
        0x34840000u | entry_lo,       // ori $a0, $a0, lo(e_entry)
        0x00002825u,                  // move $a1, $zero (gp = 0)
        0x00003025u,                  // move $a2, $zero (argc = 0)
        0x24030007u,                  // li  $v1, 0x07 (ExecPS2)
        0x0000000Cu,                  // syscall       (ExecPS2(e_entry, 0, 0, NULL))
    };
    send_memory_poke_words(c.id, 0x000D0800u, launcher);

    // 4. Hook SFOLobby_Callback_PickLocation to jump to 0x000D0800 and send PickLocationResponse to trigger it:
    send_memory_poke_u32(c.id, pick_cb_addr, 0x08034200u);      // j 0x000D0800
    send_memory_poke_u32(c.id, pick_cb_addr + 4u, 0x00003825u); // move $a3, $zero (argv = NULL)

    auto r = response(req, msize::PickLocationResponse);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::PickLocationResponse, r);
    log("funtuna: streamed '" + config_.sfos_funtuna_elf_path + "' (" + std::to_string(total_streamed) +
        " bytes, entry 0x" + to_hex(std::array<std::uint8_t, 4>{
            static_cast<std::uint8_t>((e_entry >> 24) & 0xFF),
            static_cast<std::uint8_t>((e_entry >> 16) & 0xFF),
            static_cast<std::uint8_t>((e_entry >> 8) & 0xFF),
            static_cast<std::uint8_t>(e_entry & 0xFF)}) +
        ") to conn " + std::to_string(c.id) + " (app " + std::to_string(app) + ") and triggered ExecPS2");
    return true;
}

void OmegaServer::apply_sfos_region_fixes(Conn& c, bool force_hooks) {
    if (c.kind != ClientKind::Original || c.helloed || c.closing) return;
    const std::string gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
    if (gid != "sfos") return;
    const std::int32_t app = c.app_id ? c.app_id : 10411;
    if (app != 10411 && app != 10414 && app != 10794) return;
    const std::int32_t loc = c.location_id ? c.location_id : location_of(c);
    if (loc < kLocationUsa || loc > kLocationExperimental) return;
    if (sfos_region_worker_port(loc) != 0 && !c.in_channel) return;

    const ServerGame* g = (c.world_id != 0 && games_.contains(c.world_id)) ? &games_.at(c.world_id) : nullptr;
    const bool in_game = (g != nullptr);
    const bool is_host = in_game && (g->host_account == c.account_id || g->host_conn == c.id);
    int mission_idx = -1;
    if (g) {
        if (const auto fields = parse_game_name(g->game_name)) mission_idx = fields->b;
    }

    // Scope each fix by role (Host-only vs Host & Clients) and mission:
    // - tokyo_hazmat (1u): Host & Clients, Tokyo (mission 6) only
    // - carthage3_swat (2u): Host Only, Carthage 3 (mission 2) only
    // - ukraine_ivankov (4u): Host & Clients, Ukraine (mission 8) only
    // - audio_dialogue (8u): Host & Clients, Global (all missions + lobby)
    std::uint32_t want_mask = 0;
    if (sfos_region_fix_enabled(loc, "tokyo_hazmat") && in_game && (mission_idx < 0 || mission_idx == 6))
        want_mask |= 1u;
    if (sfos_region_fix_enabled(loc, "carthage3_swat") && is_host && (mission_idx < 0 || mission_idx == 2))
        want_mask |= 2u;
    if (sfos_region_fix_enabled(loc, "ukraine_ivankov") && in_game && (mission_idx < 0 || mission_idx == 8))
        want_mask |= 4u;
    if (sfos_region_fix_enabled(loc, "audio_dialogue"))
        want_mask |= 8u;

    const std::uint32_t prev_mask = c.applied_fixes_mask;
    std::uint32_t caves_mask = c.loaded_caves_mask;
    if (want_mask == prev_mask && !force_hooks) return;

    // 1. Tokyo Co-Op Hazmat Suit Fix (Host & Clients, Tokyo):
    if (((want_mask ^ prev_mask) & 1u) != 0 || (force_hooks && (want_mask & 1u) != 0)) {
        const bool on = (want_mask & 1u) != 0;
        const std::uint32_t h1 = (app == 10414) ? 0x003FFD4Cu : (app == 10794) ? 0x004039ACu : 0x003DE33Cu;
        const std::uint32_t v1_on = (app == 10414) ? 0x0C0FED6Cu : (app == 10794) ? 0x0C0FFC6Cu : 0x0C0F66E8u;
        const std::uint32_t v1_off = (app == 10414) ? 0x0C0FED80u : (app == 10794) ? 0x0C0FFC80u : 0x0C0F66FCu;
        const std::uint32_t h2 = (app == 10414) ? 0x0013FFF0u : (app == 10794) ? 0x001400E0u : 0x00175560u;
        send_memory_poke_u32(c.id, h1, on ? v1_on : v1_off);
        send_memory_poke_u32(c.id, h2, on ? 0x27A40050u : 0x27A40020u);
    }

    // 2. Carthage 3 (Toronto 3) Officers 3 & 4 Fix (Host Only, Carthage 3):
    //    Hooks UpdateDarkness epilogue +0x00 (0x00133DE0 US / 0x00134060 PAL / 0x00134170 KR) and walks
    //    g_ScriptInterpreter's SymbolTable list (s->x84) to apply the TORONTO3 MALL.SO bytecode patches
    //    (+0x5A14=2, +0x5D10=2, +0x5A44=0x00061767) once loaded.
    if (((want_mask ^ prev_mask) & 2u) != 0 || (force_hooks && (want_mask & 2u) != 0)) {
        const bool on = (want_mask & 2u) != 0;
        const std::uint32_t cave_addr = (app == 10414) ? 0x00472790u : (app == 10794) ? 0x00477F10u : 0x00365600u;
        const std::uint32_t hook_addr = (app == 10414) ? 0x00134060u : (app == 10794) ? 0x00134170u : 0x00133DE0u;
        const std::uint32_t hook_on = (app == 10414) ? 0x0811C9E4u : (app == 10794) ? 0x0811DFC4u : 0x080D9580u;
        if (on && (!(caves_mask & 2u) || force_hooks)) {
            const auto span = (app == 10414) ? std::span<const std::uint32_t>(sfos_fixes::kSwatCavePal)
                            : (app == 10794) ? std::span<const std::uint32_t>(sfos_fixes::kSwatCaveKr)
                                             : std::span<const std::uint32_t>(sfos_fixes::kSwatCaveUs);
            send_memory_poke_words(c.id, cave_addr, span);
            caves_mask |= 2u;
        }
        send_memory_poke_u32(c.id, hook_addr, on ? hook_on : 0xDFBF0030u);
    }

    // 3. Ukraine: Restore Cut Boss Fight (Host & Clients, Ukraine):
    if (((want_mask ^ prev_mask) & 4u) != 0 || (force_hooks && (want_mask & 4u) != 0)) {
        const bool on = (want_mask & 4u) != 0;
        const std::uint32_t cave_addr = (app == 10414) ? 0x00472890u : (app == 10794) ? 0x00478010u : 0x00365700u;
        const std::uint32_t hook_addr = (app == 10414) ? 0x00134068u : (app == 10794) ? 0x00134178u : 0x00133DE8u;
        const std::uint32_t hook_on = (app == 10414) ? 0x0811CA24u : (app == 10794) ? 0x0811E004u : 0x080D95C0u;
        if (on && (!(caves_mask & 4u) || force_hooks)) {
            const auto span = (app == 10414) ? std::span<const std::uint32_t>(sfos_fixes::kIvankovCavePal)
                            : (app == 10794) ? std::span<const std::uint32_t>(sfos_fixes::kIvankovCaveKr)
                                             : std::span<const std::uint32_t>(sfos_fixes::kIvankovCaveUs);
            send_memory_poke_words(c.id, cave_addr, span);
            caves_mask |= 4u;
        }
        send_memory_poke_u32(c.id, hook_addr, on ? hook_on : 0x7BB10010u);
    }

    // 4. Audio: Dialogue Manager — Queued Voice Lines + Radio Log Fix (Host & Clients, Global):
    if (((want_mask ^ prev_mask) & 8u) != 0 || (force_hooks && (want_mask & 8u) != 0)) {
        const bool on = (want_mask & 8u) != 0;
        if (on && (!(caves_mask & 8u) || force_hooks)) {
            const auto span = (app == 10414) ? std::span<const std::uint32_t>(sfos_fixes::kAudioDialogueCavePal)
                            : (app == 10794) ? std::span<const std::uint32_t>(sfos_fixes::kAudioDialogueCaveKr)
                                             : std::span<const std::uint32_t>(sfos_fixes::kAudioDialogueCaveUs);
            send_memory_poke_words(c.id, 0x000D0000u, span);
            caves_mask |= 8u;
        }
        const std::uint32_t h1 = (app == 10414) ? 0x001C8F00u : (app == 10794) ? 0x001C9010u : 0x001C8870u;
        const std::uint32_t h2 = (app == 10414) ? 0x001C9A50u : (app == 10794) ? 0x001C9B60u : 0x001C93C0u;
        const std::uint32_t h2_off = (app == 10414) ? 0x0C0F27ECu : (app == 10794) ? 0x0C0F35E4u : 0x0C0EA178u;
        const std::uint32_t h3 = (app == 10414) ? 0x001CA4FCu : (app == 10794) ? 0x001CA60Cu : 0x001C9E2Cu;
        const std::uint32_t h3_off = (app == 10414) ? 0x0C0721E0u : (app == 10794) ? 0x0C072224u : 0x0C07203Cu;
        const std::uint32_t h4 = (app == 10414 || app == 10794) ? 0x0012FC18u : 0x0012F9A8u;
        const std::uint32_t h4_off = (app == 10414 || app == 10794) ? 0x0C04BF0Cu : 0x0C04BE70u;
        const std::uint32_t h5 = (app == 10414) ? 0x001348F8u : (app == 10794) ? 0x00134A08u : 0x00134678u;
        const std::uint32_t h5_off = (app == 10414) ? 0x0C072744u : (app == 10794) ? 0x0C072788u : 0x0C0725A0u;
        const std::uint32_t h6 = (app == 10414) ? 0x001C9D60u : (app == 10794) ? 0x001C9E70u : 0x001C96D0u;
        const std::uint32_t h7 = h6 + 4u;
        send_memory_poke_u32(c.id, h1, on ? 0x08034000u : 0x24080001u);
        send_memory_poke_u32(c.id, h2, on ? 0x0C034040u : h2_off);
        send_memory_poke_u32(c.id, h3, on ? 0x0C0340DCu : h3_off);
        send_memory_poke_u32(c.id, h4, on ? 0x0C0340FEu : h4_off);
        send_memory_poke_u32(c.id, h5, on ? 0x0C034129u : h5_off);
        send_memory_poke_u32(c.id, h6, on ? 0x0803413Au : 0x27BDFFF0u);
        send_memory_poke_u32(c.id, h7, on ? 0x00000000u : 0x10A00006u);
    }

    c.applied_fixes_mask = want_mask;
    c.loaded_caves_mask = caves_mask;
    if (c.account_id != 0) {
        account_sfos_fixes_mask_[c.account_id] = want_mask;
        account_sfos_caves_mask_[c.account_id] = caves_mask;
    }
    if (want_mask != prev_mask) {
        log("sfos fixes: conn " + std::to_string(c.id) + " (" + (c.name.empty() ? "unauth" : c.name) +
            ", region " + std::to_string(loc) + ", app " + std::to_string(c.app_id) + ") mask " +
            std::to_string(prev_mask) + " -> " + std::to_string(want_mask));
    }
}

std::uint16_t OmegaServer::sfos_region_worker_port(std::int32_t location_id) const {
    const auto it = config_.sfos_region_ports.find(location_id);
    const std::uint16_t self_orig =
        config_.advertised_original_port ? config_.advertised_original_port : config_.original_port;
    if (it != config_.sfos_region_ports.end() && it->second != 0 && it->second != self_orig)
        return it->second;
    return 0;
}

std::uint16_t OmegaServer::sfos_region_worker_port(std::int32_t location_id, ClientKind kind) const {
    if (kind == ClientKind::Original) return sfos_region_worker_port(location_id);
    const auto it = config_.sfos_region_port_ports.find(location_id);
    const std::uint16_t self_port =
        config_.advertised_port ? config_.advertised_port : (config_.port_public ? config_.port_public : config_.port);
    if (it != config_.sfos_region_port_ports.end() && it->second != 0 && it->second != self_port)
        return it->second;
    return 0;
}

std::pair<std::size_t, std::size_t> OmegaServer::sfos_region_worker_counts(std::int32_t location_id) const {
    if (config_.handoff_path.empty() || sfos_region_worker_port(location_id) == 0) return {0, 0};
    std::ifstream in(config_.handoff_path + ".region." + std::to_string(location_id), std::ios::binary);
    if (!in) return {0, 0};
    std::size_t players = 0, games = 0;
    std::uint64_t updated = 0;
    if (!(in >> players >> games >> updated)) return {0, 0};
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (now > updated && now - updated > 15) return {0, 0};
    return {players, games};
}

void OmegaServer::sync_worker_region_state(std::uint64_t now) {
    if (config_.handoff_path.empty() || config_.original_port == 0) return;
    for (const auto& [rid, rport] : config_.sfos_region_ports) {
        if (rport != config_.original_port) continue;
        // Check for a pending admin command from the front-door server:
        const std::string cmd_path = config_.handoff_path + ".cmd." + std::to_string(rid);
        {
            std::ifstream cmd_in(cmd_path, std::ios::binary);
            if (cmd_in) {
                std::string op;
                cmd_in >> op;
                cmd_in.close();
                std::error_code ec;
                std::filesystem::remove(cmd_path, ec);
                if (op == "restart" || op == "shutdown" || op == "disable") {
                    manage_sfos_region(rid, op == "restart" ? "restart" : "disable", "frontdoor");
                    if (op == "restart" && stop_.kind == Lifecycle::None)
                        request_stop(Lifecycle::Shutdown, 0, "region worker restarted by admin");
                } else if (op == "reload_policy" && !policy_file_.empty()) {
                    try {
                        std::ifstream pin(policy_file_, std::ios::binary);
                        if (pin) {
                            std::ostringstream pbuf;
                            pbuf << pin.rdbuf();
                            parse_policy_file(pbuf.str(), config_);
                            for (auto& [cid, c] : conns_) {
                                (void)cid;
                                if (!c.closing && c.kind == ClientKind::Original && c.game_id == "sfos" &&
                                    location_of(c) == rid)
                                    apply_sfos_region_fixes(c, true);
                            }
                            log("worker region " + std::to_string(rid) + ": reloaded policy and updated region fixes");
                        }
                    } catch (const std::exception& e) {
                        log("worker region " + std::to_string(rid) + ": reload_policy failed: " + e.what());
                    }
                }
            }
        }
        if (now == worker_state_synced_at_) continue;
        std::size_t r_players = 0, r_games = 0;
        for (const auto& [cid, c] : conns_) {
            (void)cid;
            if (!c.closing && c.account_id != 0 && c.game_id == "sfos" && location_of(c) == rid) ++r_players;
        }
        for (const auto& [wid, g] : games_) {
            (void)wid;
            if (game_id_for_app(g.app_id) == "sfos" && g.location_id == rid) ++r_games;
        }
        const std::string st_path = config_.handoff_path + ".region." + std::to_string(rid);
        const std::string tmp_path = st_path + ".tmp";
        {
            std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
            if (out) out << r_players << ' ' << r_games << ' ' << now << '\n';
        }
        std::error_code ec;
        std::filesystem::rename(tmp_path, st_path, ec);
        if (ec) {
            std::filesystem::copy_file(tmp_path, st_path, std::filesystem::copy_options::overwrite_existing, ec);
            std::filesystem::remove(tmp_path, ec);
        }
    }
    worker_state_synced_at_ = now;
}

void OmegaServer::write_handoff_file(std::uint64_t now) {
    if (config_.handoff_path.empty()) return;
    std::erase_if(handoff_logins_, [&](const auto& kv) { return kv.second.until <= now; });
    std::erase_if(handoff_mgcl_, [&](const auto& kv) { return kv.second.until <= now; });
    const std::string tmp = config_.handoff_path + ".tmp." + std::to_string(config_.original_port);
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return;
        for (const auto& [k, v] : handoff_logins_) {
            out << "L\t" << k << '\t' << v.account << '\t' << v.location_id << '\t' << v.app_id << '\t'
                << v.until << '\t' << (v.banned_login ? 1 : 0) << '\t' << v.ban_until << '\t' << v.hw_os << '\t'
                << v.ban_reason << '\t' << v.channel_id << '\t' << v.channel_name << '\t'
                << (v.kind == ClientKind::Port ? 1 : 0) << '\n';
        }
        for (const auto& [k, v] : handoff_mgcl_) {
            out << "M\t" << k << '\t' << v.location << '\t' << v.app_id << '\t' << v.host_port << '\t'
                << v.until << '\t' << v.host_addr << '\n';
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp, config_.handoff_path, ec);
    if (ec) {
        std::filesystem::copy_file(tmp, config_.handoff_path, std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::remove(tmp, ec);
    }
}

void OmegaServer::save_handoff_login(const Conn& c) {
    if (c.session_key.empty() || !c.account_id || config_.handoff_path.empty()) return;
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::string hw_os = c.hello.os;
    if (hw_os.empty()) {
        if (const auto it = account_hw_os_.find(c.account_id); it != account_hw_os_.end()) hw_os = it->second;
    }
    const std::uint32_t ch_id = channel_of(c);
    std::string ch_name;
    if (ch_id != 0) {
        if (const auto chit = channels_.find(ch_id); chit != channels_.end()) ch_name = chit->second.name;
    }
    handoff_logins_[c.session_key] = HandoffLogin{
        c.account_id,
        c.location_id ? c.location_id : kLocationUsa,
        c.app_id,
        now + 300,
        c.banned_login,
        c.ban_until,
        std::move(hw_os),
        c.ban_reason,
        ch_id,
        std::move(ch_name),
        c.kind,
    };
    write_handoff_file(now);
}

void OmegaServer::save_handoff_mgcl(std::string_view key, const MgclSession& s) {
    if (key.empty() || config_.handoff_path.empty()) return;
    const std::uint64_t now = clock_ ? clock_() : 0;
    handoff_mgcl_[std::string(key)] = HandoffMgcl{
        s.location,
        s.app_id,
        s.host_port,
        now + 300,
        s.host_addr,
    };
    write_handoff_file(now);
}

void OmegaServer::load_handoff_sessions(std::uint64_t now) {
    if (config_.handoff_path.empty()) return;
    std::ifstream in(config_.handoff_path, std::ios::binary);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() < 3 || line[1] != '\t') continue;
        std::vector<std::string> cols;
        std::size_t p = 0;
        while (p <= line.size()) {
            const std::size_t tab = line.find('\t', p);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(p));
                break;
            }
            cols.push_back(line.substr(p, tab - p));
            p = tab + 1;
        }
        if (cols[0] == "L" && cols.size() >= 10) {
            const std::string& key = cols[1];
            if (key.empty() || consumed_handoffs_.contains(key)) continue;
            const auto account = static_cast<std::uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
            const auto loc = static_cast<std::int32_t>(std::strtol(cols[3].c_str(), nullptr, 10));
            const auto app_id = static_cast<std::int32_t>(std::strtol(cols[4].c_str(), nullptr, 10));
            const auto until = static_cast<std::uint64_t>(std::strtoull(cols[5].c_str(), nullptr, 10));
            const bool banned = std::strtol(cols[6].c_str(), nullptr, 10) != 0;
            const auto ban_until = static_cast<std::uint64_t>(std::strtoull(cols[7].c_str(), nullptr, 10));
            const std::string& hw_os = cols[8];
            const std::string& ban_reason = cols[9];
            const ClientKind res_kind =
                (cols.size() >= 13 && std::strtol(cols[12].c_str(), nullptr, 10) == 1) ? ClientKind::Port
                                                                                        : ClientKind::Original;
            if (!account || until <= now) continue;
            resumable_[key] = Resumable{account, until, banned, ban_until, ban_reason, app_id, res_kind};
            if (loc >= kLocationUsa && loc <= kLocationExperimental) account_location_[account] = loc;
            if (!hw_os.empty()) account_hw_os_[account] = hw_os;
            if (cols.size() >= 12) {
                const auto ch_id = static_cast<std::uint32_t>(std::strtoul(cols[10].c_str(), nullptr, 10));
                const std::string& ch_name = cols[11];
                if (ch_id != 0 && !ch_name.empty()) {
                    if (!channels_.contains(ch_id)) {
                        ServerChannel ch;
                        ch.id = ch_id;
                        ch.name = ch_name;
                        ch.app_id = app_id ? app_id : 10411;
                        ch.max_players = 255;
                        channels_[ch_id] = std::move(ch);
                        if (ch_id >= next_channel_) next_channel_ = ch_id + 1;
                    }
                    account_channel_[account] = ch_id;
                }
            }
        } else if (cols[0] == "M" && cols.size() >= 7) {
            const std::string& key = cols[1];
            if (key.empty() || mgcl_.contains(key)) continue;
            const auto loc = static_cast<std::int32_t>(std::strtol(cols[2].c_str(), nullptr, 10));
            const auto app_id = static_cast<std::int32_t>(std::strtol(cols[3].c_str(), nullptr, 10));
            const auto host_port = static_cast<std::uint16_t>(std::strtoul(cols[4].c_str(), nullptr, 10));
            const auto until = static_cast<std::uint64_t>(std::strtoull(cols[5].c_str(), nullptr, 10));
            const std::string& host_addr = cols[6];
            if (until <= now) continue;
            mgcl_[key] = MgclSession{loc, app_id, host_addr, host_port, 0};
        }
    }
}

namespace {

std::int32_t parse_region_from_channel_name(std::string_view name) {
    constexpr std::string_view kLobbyPrefix = "MediusLobby_";
    if (name.substr(0, kLobbyPrefix.size()) == kLobbyPrefix) {
        const std::string_view rest = name.substr(kLobbyPrefix.size());
        const std::size_t end = rest.find_first_of("_:");
        const std::string_view tok = (end == std::string_view::npos) ? rest : rest.substr(0, end);
        if (tok.size() == 1 && tok[0] >= '1' && tok[0] <= '8') return tok[0] - '0';
        return 0;
    }
    const std::size_t last_u = name.rfind('_');
    if (last_u != std::string_view::npos && last_u >= 2) {
        const std::size_t prev_u = name.rfind('_', last_u - 1);
        if (prev_u != std::string_view::npos && last_u == prev_u + 2) {
            const char ch = name[prev_u + 1];
            if (ch >= '1' && ch <= '8') return ch - '0';
        }
    }
    return 0;
}

}  // namespace

std::string OmegaServer::manage_sfos_region(std::int32_t location_id, std::string_view op, std::string_view who) {
    if (location_id < kLocationUsa || location_id > kLocationFuntuna)
        return "region: invalid SFOS region ID (expected 1..8)";
    const std::string rname = location_name(location_id);
    if (op == "enable" || op == "online") {
        config_.disabled_sfos_regions.erase(location_id);
        save_policy();
        log("admin (" + std::string(who) + "): sfos region " + std::to_string(location_id) + " (" + rname + ") enabled");
        return "SFOS region '" + rname + "' enabled and visible to players";
    }
    if (op != "disable" && op != "shutdown" && op != "restart")
        return "region: expected enable | disable | shutdown | restart";

    const bool disable_region = (op == "disable" || op == "shutdown");
    if (disable_region) config_.disabled_sfos_regions.insert(location_id);
    else config_.disabled_sfos_regions.erase(location_id);
    save_policy();

    std::vector<std::uint32_t> target_worlds;
    for (const auto& [wid, g] : games_) {
        if (game_id_for_app(g.app_id) == "sfos" && g.location_id == location_id)
            target_worlds.push_back(wid);
    }
    const char* close_why = disable_region ? "region shut down by admin" : "region restarted by admin";
    for (std::uint32_t wid : target_worlds) close_world(wid, close_why);

    std::size_t removed_channels = 0;
    for (auto it = channels_.begin(); it != channels_.end();) {
        if (game_id_for_app(it->second.app_id) == "sfos" &&
            parse_region_from_channel_name(it->second.name) == location_id) {
            it = channels_.erase(it);
            ++removed_channels;
        } else {
            ++it;
        }
    }

    std::vector<std::uint32_t> target_conns;
    for (auto& [cid, c] : conns_) {
        if (c.closing) continue;
        const std::string gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
        if (gid == "sfos" && location_of(c) == location_id && c.account_id != 0)
            target_conns.push_back(cid);
    }
    const std::string notice_msg = disable_region
        ? ("Region " + rname + " has been shut down by an administrator.")
        : ("Region " + rname + " is restarting; please reconnect.");
    for (std::uint32_t cid : target_conns) {
        auto it = conns_.find(cid);
        if (it == conns_.end() || it->second.closing) continue;
        if (it->second.account_id != 0) account_location_.erase(it->second.account_id);
        kick_conn(it->second, notice_msg);
    }
    if (!config_.handoff_path.empty() && sfos_region_worker_port(location_id) != 0) {
        const std::string cmd_path = config_.handoff_path + ".cmd." + std::to_string(location_id);
        std::ofstream out(cmd_path, std::ios::binary | std::ios::trunc);
        if (out) out << op << '\n';
    }
    broadcast_roster();
    log("admin (" + std::string(who) + "): sfos region " + std::to_string(location_id) + " (" + rname + ") " +
        std::string(op) + " (" + std::to_string(target_worlds.size()) + " game(s) closed, " +
        std::to_string(target_conns.size()) + " player(s) disconnected, " +
        std::to_string(removed_channels) + " channel(s) reset)");
    std::ostringstream out;
    out << "SFOS region '" << rname << "' " << (disable_region ? "disabled/shut down" : "restarted")
        << " (" << target_worlds.size() << " game(s) closed, " << target_conns.size() << " player(s) disconnected)";
    return out.str();
}

std::int32_t OmegaServer::location_of(const Conn& c) const {
    if (c.location_id != 0) return c.location_id;
    if (c.account_id != 0) {
        if (const auto it = account_location_.find(c.account_id); it != account_location_.end() && it->second != 0)
            return it->second;
        if (c.game_id == "rcuya") {
            if (const auto* w = stats_.find_uya_wide(c.account_id); w && (*w)[0] >= 40 && (*w)[0] < 100)
                return (*w)[0];
        }
    }
    return c.game_id == "rcuya" ? 40 : kLocationUsa;
}

// 134on4: the region list. SFOLobby_ServerMuisGetRegionList 0x00442d80 sends GetLocations (0x26: MessageID "1",
// SessionKey +0x15) and waits for EndOfList; SFOLobby_Callback_GetLocations 0x00446ea0 takes each 0x64-byte row:
// +0x18 LocationID, +0x1c LocationName[64] (appended to lobbyList when status +0x5c is 0), +0x60 EndOfList; the
// request fails when the last row's status is negative.
void OmegaServer::on_get_locations(Conn& c, std::span<const std::uint8_t> req) {
    if (c.game_id == "rcuya") {
        static constexpr std::pair<std::int32_t, const char*> kUyaCities[] = {
            {40, "Aquatos"},
            {41, "Metropolis"},
            {42, "Marcadia"},
            {43, "Tyhrranosis"},
            {44, "Veldin"},
        };
        for (std::size_t i = 0; i < std::size(kUyaCities); ++i) {
            auto r = response(req, msize::GetLocationsResponse);
            put_i32(r, 0x18, kUyaCities[i].first);
            put_str(r, 0x1c, 64, kUyaCities[i].second);
            put_i32(r, 0x5c, status::Success);
            r[0x60] = (i + 1 == std::size(kUyaCities)) ? 1 : 0;
            send(c.id, mid::GetLocationsResponse, r);
        }
        if (c.kind == ClientKind::Original && !c.hw_probed) send_ps2_hardware_probe(c);
        return;
    }
    static constexpr std::pair<std::int32_t, const char*> kLocations[] = {
        {kLocationUsa, "USA"},
        {kLocationEurope, "EUROPE"},
        {kLocationAsia, "ASIA"},
        {kLocationUsaCheats, "USA (CHEATS ALLOWED)"},
        {kLocationEuropeCheats, "EUROPE (CHEATS ALLOWED)"},
        {kLocationAsiaCheats, "ASIA (CHEATS ALLOWED)"},
        {kLocationExperimental, "EXPERIMENTAL"},
        {kLocationFuntuna, "FUNTUNA / OPENTUNA"},
    };
    std::vector<std::pair<std::int32_t, const char*>> enabled_locs;
    for (const auto& loc : kLocations) {
        if (sfos_region_enabled(loc.first)) enabled_locs.push_back(loc);
    }
    if (enabled_locs.empty()) enabled_locs.push_back(kLocations[0]);
    for (std::size_t i = 0; i < enabled_locs.size(); ++i) {
        auto r = response(req, msize::GetLocationsResponse);
        put_i32(r, 0x18, enabled_locs[i].first);
        put_str(r, 0x1c, 64, enabled_locs[i].second);
        put_i32(r, 0x5c, status::Success);
        r[0x60] = (i + 1 == enabled_locs.size()) ? 1 : 0;  // EndOfList
        send(c.id, mid::GetLocationsResponse, r);
    }
}

// 134on4: SFOLobby_RegionSelect 0x00442840: PickLocation (0x2c: MessageID, SessionKey +0x15, the LocationID +0x28);
// the response (0x1c) is only waited for (SFOLobby_Callback_PickLocation 0x00446e50 keeps it), status +0x18.
void OmegaServer::on_pick_location(Conn& c, std::span<const std::uint8_t> req) {
    const std::int32_t id = get_i32(req, 0x28);
    std::int32_t fallback_loc = kLocationUsa;
    for (std::int32_t cand = kLocationUsa; cand <= kLocationExperimental; ++cand) {
        if (sfos_region_enabled(cand)) { fallback_loc = cand; break; }
    }
    const std::int32_t loc = (c.game_id == "rcuya" && id >= 40 && id < 100) ? id
                           : (id >= kLocationUsa && id <= kLocationFuntuna &&
                              (sfos_region_enabled(id) || c.admin || c.moderator))
                               ? id
                               : fallback_loc;
    if (loc == kLocationFuntuna && c.kind == ClientKind::Original) {
        if (stream_ps2_elf_and_exec(c, req)) return;
    }
    c.location_id = loc;
    if (c.account_id != 0) account_location_[c.account_id] = loc;
    auto r = response(req, msize::PickLocationResponse);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::PickLocationResponse, r);
    if (c.kind == ClientKind::Original && c.medius_session && !c.hw_probed) {
        send_ps2_hardware_probe(c);
    }
    apply_sfos_region_fixes(c);
}

void OmegaServer::send_ps2_hardware_probe(Conn& c) {
    if (c.kind != ClientKind::Original || c.helloed || games::is_psp_syphon_game(c.game_id)) return;
    c.hw_probed = true;
    // 1. Write 0x50430000 ("PC\0\0") to VIF0_MARK (0x10003830, mapped uncached/writable in user-mode TLB[3] Lo1).
    //    On real PS2 silicon, VIF0_MARK is a 16-bit register (bits 0..15 stay 0x0000; bits 16..31 are hardwired 0).
    //    On PCSX2, vifWrite32<0> falls through to psHu32(0x10003830) = value and vifRead32<0> returns all 32 bits.
    {
        std::vector<std::uint8_t> mark_poke(12, 0);
        put_i32(mark_poke, 0, static_cast<std::int32_t>(0x10003830u));
        put_i32(mark_poke, 4, 4);
        put_i32(mark_poke, 8, static_cast<std::int32_t>(0x50430000u));
        send(c.id, rt::MemoryPoke, mark_poke);
    }
    // 2. Read 4 bytes from VIF0_MARK (0x10003830): returns 0x50430000 on PCSX2, 0x00000000 on real PS2:
    {
        std::vector<std::uint8_t> q1(13, 0);
        q1[0] = 0;
        put_i32(q1, 1, static_cast<std::int32_t>(0x48575031u));
        put_i32(q1, 5, static_cast<std::int32_t>(0x10003830u));
        put_i32(q1, 9, 4);
        send(c.id, rt::CheatQuery, q1);
    }
    // 3. Read 256 bytes of the ROMDIR table at 0x1FC02700 to locate the exact ROMVER file offset in rom0:
    //    (0x1FC03160 on v1.00, 0x1FC03470 on v1.60 PAL, 0x1FC03490 on v1.60 US, 0x1FC035B0 on v2.00, 0210 on PS3):
    {
        std::vector<std::uint8_t> q_dir(13, 0);
        q_dir[0] = 0;
        put_i32(q_dir, 1, static_cast<std::int32_t>(0x48575033u));
        put_i32(q_dir, 5, static_cast<std::int32_t>(0x1FC02700u));
        put_i32(q_dir, 9, 256);
        send(c.id, rt::CheatQuery, q_dir);
    }
}

void OmegaServer::send_psp_hardware_probe(Conn& c) {
    if (c.kind != ClientKind::Original || c.helloed || !games::is_psp_syphon_game(c.game_id) ||
        !c.hello.os.empty() || c.hw_probed)
        return;
    c.hw_probed = true;
    // Read-only pre-checks in PSP user RAM (never kernel >= 0x80000000 or upper 32 MB >= 0x0A000000):
    // 1. Read 192 bytes (three 64B Allegrex D-cache lines) at 0x08803F00 (unused tail of Partition 2's 16 KB
    //    usersystemlib reservation below 0x08804000) to locate a confirmed all-zero cache line before any poke.
    {
        std::vector<std::uint8_t> q0(13, 0);
        q0[0] = 0;
        put_i32(q0, 1, static_cast<std::int32_t>(0x50535030u));
        put_i32(q0, 5, static_cast<std::int32_t>(0x08803F00u));
        put_i32(q0, 9, 192);
        send(c.id, rt::CheatQuery, q0);
    }
    // 2. For Combat Ops, read .rodata.sceModuleInfo ("SpyWars\0") assuming stock load base 0x08804000 (US +0x60660c,
    //    EU +0x60731c). Stock PSP OFW and PS Vita LiveArea load EBOOT.BIN at 0x08804000; PS Vita Adrenaline loads
    //    stargate/CFW user modules into Partition 2 first, shifting EBOOT.BIN upward.
    if (c.game_id == "sfco") {
        const std::uint32_t modinfo_off = (c.app_id == 21074) ? 0x60731cu : 0x60660cu;
        std::vector<std::uint8_t> q_mod(13, 0);
        q_mod[0] = 0;
        put_i32(q_mod, 1, static_cast<std::int32_t>(0x50535031u));
        put_i32(q_mod, 5, static_cast<std::int32_t>(0x08804000u + modinfo_off));
        put_i32(q_mod, 9, 32);
        send(c.id, rt::CheatQuery, q_mod);
    }
    // 3. Read 128 bytes at 0x08804000 to detect Adrenaline user-module strings (stargate / adrenaline) if loaded first.
    {
        std::vector<std::uint8_t> q_base(13, 0);
        q_base[0] = 0;
        put_i32(q_base, 1, static_cast<std::int32_t>(0x50535033u));
        put_i32(q_base, 5, static_cast<std::int32_t>(0x08804000u));
        put_i32(q_base, 9, 128);
        send(c.id, rt::CheatQuery, q_base);
    }
}

// ---- 134on4 batch 2 (ONLINE.md §8.6): the lobby channels of the original client --------------------------------

std::uint32_t OmegaServer::channel_of(const Conn& c) const {
    if (!c.account_id) return 0;
    const auto it = account_channel_.find(c.account_id);
    return it == account_channel_.end() ? 0 : it->second;
}

std::size_t OmegaServer::channel_members(std::uint32_t id) {
    return channel_member_count(id);
}

std::size_t OmegaServer::channel_member_count(std::uint32_t id) const {
    if (const auto wit = worker_channel_counts_.find(id); wit != worker_channel_counts_.end()) {
        return wit->second;
    }
    std::size_t n = 0;
    for (const auto& [account, channel] : account_channel_) {
        if (channel != id) continue;
        for (const auto& [_, c] : conns_) {
            if (!c.closing && c.account_id == account) {
                ++n;
                break;
            }
        }
    }
    return n;
}

// MediusCreateChannel 0x00469b58 (253 = class 4 entry 0), from SFOLobby_CreateChannel 0x004524c0: 0x94 bytes,
// MessageID "1" +0, SessionKey +0x15, ApplicationID +0x28 (KM_GetSoftwareID), MaxPlayers +0x2c (D_00497758),
// LobbyName[64] +0x30, LobbyPassword +0x70. The answer is 34 (CreateChannelResponse, handler 0x0046cc28, 0x20):
// SFOLobby_Callback_CreateChannel 0x00446f80 keeps it at lobby +0x1b1c; SFOLobby_CreateChannel fails unless the
// status +0x18 (+0x1b34) is 0, and JoinChannel then uses the new world id +0x1c (+0x1b38).
void OmegaServer::on_create_channel(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::CreateGameResponse);
    const std::string name = get_str(req, 0x30, 64);
    const std::int32_t app_id = get_i32(req, 0x28);
    if (games::is_psp_syphon(app_id)) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::CreateGameResponse, r);
        return;
    }
    if (app_id != 0) {
        c.app_id = app_id;
        c.game_id = game_id_for_app(app_id);
    }
    const std::uint32_t gf1 = req.size() >= 0xa4 ? static_cast<std::uint32_t>(get_i32(req, 0x90)) : 0;
    const std::uint32_t gf2 = req.size() >= 0xa4 ? static_cast<std::uint32_t>(get_i32(req, 0x94)) : 0;
    const std::uint32_t gf3 = req.size() >= 0xa4 ? static_cast<std::uint32_t>(get_i32(req, 0x98)) : 0;
    const std::uint32_t gf4 = req.size() >= 0xa4 ? static_cast<std::uint32_t>(get_i32(req, 0x9c)) : 0;
    const std::int32_t gfl = req.size() >= 0xa4 ? get_i32(req, 0xa0) : 0;
    const auto* gm = find_game_module(c.game_id);
    std::int32_t code = status::Success;
    std::uint32_t id = 0;
    if (!c.account_id) {
        code = status::WMError;
    } else if (gm && gm->status != "online" && !c.admin && !c.moderator) {
        code = status::RequestDenied;
        server_message(c, notice::Info, gm->name + " is currently under maintenance.");
    } else if (name.empty() || channels_.size() >= kMaxChannels) {
        code = status::RequestDenied;
    } else if (const auto existing = std::find_if(channels_.begin(), channels_.end(), [&](const auto& kv) {
                   return kv.second.name == name &&
                          game_id_for_app(kv.second.app_id) == c.game_id;
               });
               existing != channels_.end()) {
        id = existing->first;
        code = (c.game_id == "rcuya") ? status::Success : status::ClanNameInUse;
    } else {
        ServerChannel ch;
        ch.id = id = next_channel_++;
        ch.name = name;
        ch.password = get_str(req, 0x70, req.size() >= 0xa4 ? 0x20 : 0x24);
        ch.app_id = app_id ? app_id : c.app_id;
        ch.max_players = get_i32(req, 0x2c);
        ch.generic_field_1 = gf1;
        ch.generic_field_2 = gf2;
        ch.generic_field_3 = gf3;
        ch.generic_field_4 = gf4;
        ch.generic_field_level = gfl;
        channels_[id] = ch;
        if (const std::int32_t reg = parse_region_from_channel_name(name)) {
            c.location_id = reg;
            if (c.account_id != 0) account_location_[c.account_id] = reg;
        }
        log("channel " + std::to_string(id) + " '" + name + "' created by " + c.name + " (max " +
            std::to_string(ch.max_players) + ", gf1=" + std::to_string(gf1) + ", gf2=" + std::to_string(gf2) + ")");
    }
    put_i32(r, kStatusOffset, code);
    put_i32(r, 0x1c, static_cast<std::int32_t>(id));
    send(c.id, mid::CreateGameResponse, r);
}

// MediusFindWorldByName (55, 0x6c): MessageID +0, SessionKey +0x15, the name +0x26 [0x42], +0x68 1. One 0x90 row per
// match (handler 0x0046ce78): +0x18 status, +0x1c ApplicationID, +0x20 ApplicationName[32], +0x40 ApplicationType,
// +0x44 the world id, +0x48 WorldName[64], +0x88 WorldStatus, +0x8c EndOfList.
//  * SFOLobby_FindChannel 0x00451ed0 (exact names such as the mission room "%s_%d_0:") reads the last row: found
//    unless its status is 1 (MediusNoResult in this SDK: SFOLobby_Callback_GetLocations tests the same value), then
//    joins its world id +0x44 (lobby +0x1b80).
//  * 0x004526d0 (the main lobby, "MediusLobby_%d") asks with the prefix and func_00452a70 files each status-0 row by
//    the number after the last '_' of "<prefix>_<n>:" into its table of D_00585F90 rooms.
// PORT-ONLY match rule (the server's own is not in the client): the exact name, or "<name>_<digits>:".
void OmegaServer::on_find_world_by_name(Conn& c, std::span<const std::uint8_t> req) {
    const std::string want = get_str(req, 0x26, 0x42);
    if (const std::int32_t reg = parse_region_from_channel_name(want)) {
        c.location_id = reg;
        if (c.account_id != 0) account_location_[c.account_id] = reg;
    }
    auto matches = [&](const std::string& n) {
        if (n == want) return true;
        if (n.size() < want.size() + 3 || n.compare(0, want.size(), want) != 0 || n[want.size()] != '_' || n.back() != ':')
            return false;
        for (std::size_t i = want.size() + 1; i + 1 < n.size(); ++i)
            if (n[i] < '0' || n[i] > '9') return false;
        return true;
    };
    std::vector<const ServerChannel*> rows;
    if (c.account_id && !want.empty())
        for (const auto& [id, ch] : channels_)
            if (matches(ch.name)) rows.push_back(&ch);
    if (rows.empty()) {
        auto r = response(req, msize::FindWorldByNameResponse);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[0x8c] = 1;
        send(c.id, mid::FindWorldByNameResponse, r);
        return;
    }
    for (std::size_t i = 0; i < rows.size(); ++i) {
        auto r = response(req, msize::FindWorldByNameResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, rows[i]->app_id);
        put_i32(r, 0x44, static_cast<std::int32_t>(rows[i]->id));
        put_str(r, 0x48, 64, rows[i]->name);
        put_i32(r, 0x88, 1);
        r[0x8c] = i + 1 == rows.size() ? 1 : 0;
        send(c.id, mid::FindWorldByNameResponse, r);
    }
}

// MediusJoinChannel (37, 0x4c): MessageID "1", SessionKey +0x15, the world id +0x28, LobbyPassword +0x2c [0x20].
// The answer 38 (handler 0x0046cca8, 0xb8) lands at lobby +0x9b0: status +0x18 (+0x9c8; SFOLobby_JoinChannel
// 0x00452050 fails unless 0) and a ConnectInfo (+0x1c, 0x9c bytes, §3.3). The client then drops this connection
// (MediusDisconnect), connects to that ConnectInfo, sends UpdateUserState 1 (73) and asks ChannelInfo (53): the same
// move as the login's MLS move, resumed by the SessionKey (resume_original).
void OmegaServer::on_join_channel(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::JoinChannelResponse);
    const std::uint32_t id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const auto it = channels_.find(id);
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (it == channels_.end()) code = status::GameNotFound;
    else if ((games::is_psp_syphon_game(c.game_id) || games::is_psp_syphon(it->second.app_id)) &&
             game_id_for_app(it->second.app_id) != c.game_id)
        code = status::GameNotFound;
    else if (!it->second.password.empty() && get_str(req, 0x2c, 0x20) != it->second.password) code = status::InvalidPassword;
    else if (it->second.max_players > 0 && channel_of(c) != id &&
             channel_members(id) >= static_cast<std::size_t>(it->second.max_players))
        code = status::RequestDenied;
    put_i32(r, kStatusOffset, code);
    if (code == status::Success) {
        account_channel_[c.account_id] = id;
        if (const std::int32_t reg = parse_region_from_channel_name(it->second.name)) {
            c.location_id = reg;
            account_location_[c.account_id] = reg;
        } else if (c.game_id == "rcuya" && it->second.generic_field_1 == 1 && it->second.generic_field_2 != 0) {
            for (int bit = 0; bit < 32; ++bit) {
                if ((it->second.generic_field_2 >> bit) & 1u) {
                    c.location_id = 40 + bit;
                    account_location_[c.account_id] = 40 + bit;
                    break;
                }
            }
        }
        std::uint16_t ch_port = lobby_port(config_, c.kind);
        if (c.kind == ClientKind::Original && games::is_psp_syphon_game(c.game_id)) {
            if (const std::uint16_t sp = sfco_listen_port(config_)) ch_port = sp;
        }
        if (c.retail_flow() && c.game_id == "sfos") {
            const std::int32_t loc = c.location_id ? c.location_id : kLocationUsa;
            if (const std::uint16_t worker_port = sfos_region_worker_port(loc, c.kind); worker_port != 0) {
                ch_port = worker_port;
                consumed_handoffs_.erase(c.session_key);
                save_handoff_login(c);
            }
        }
        put_connect_info(r, 0x1c, config_.public_ip, ch_port, id,
                         c.session_key, c.game_id == "rcuya" ? c.session_key : to_hex(random_bytes(8)));
        if (games::is_psp_syphon_game(c.game_id)) {
            std::copy(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), r.begin() + 0x54);
        }
        if (c.game_id == "rcuya") {
            const std::uint16_t nat_port = nat_service_port(config_);
            if (nat_port) {
                put_i32(r, 0x38, kNetAddressTypeNatService);
                put_str(r, 0x3c, 16, config_.public_ip);
                put_i32(r, 0x4c, nat_port);
            }
            std::copy(config_.uya_rsa_public_key.begin(), config_.uya_rsa_public_key.end(), r.begin() + 0x54);
        }
        apply_sfos_region_fixes(c);
        log("channel: " + c.name + " joins " + std::to_string(id) + " '" + it->second.name + "'");
    }
    send(c.id, mid::JoinChannelResponse, r);
}

// MediusGetChannelInfo (53, 0x2c: SessionKey +0x15, the world id +0x28). The answer 54 (handler 0x0046ce08, 0x64)
// lands at lobby +0x1bcc: +0x18 status, +0x1c LobbyName[64] (+0x1be8), +0x5c ActivePlayerCount (+0x1c28),
// +0x60 MaxPlayers (+0x1c2c); SFOLobby_HandleOverflowJoinChannel 0x00451be0 joins while MaxPlayers - Active > 0.
void OmegaServer::on_channel_info(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::ChannelInfoResponse);
    const auto it = channels_.find(static_cast<std::uint32_t>(get_i32(req, 0x28)));
    if (!c.account_id || it == channels_.end()) {
        put_i32(r, kStatusOffset, c.account_id ? status::GameNotFound : status::WMError);
    } else {
        put_i32(r, kStatusOffset, status::Success);
        put_str(r, 0x1c, 64, it->second.name);
        put_i32(r, 0x5c, static_cast<std::int32_t>(channel_members(it->first)));
        put_i32(r, 0x60, it->second.max_players);
    }
    send(c.id, mid::ChannelInfoResponse, r);
    if (c.banned_login) {
        c.banned_login = false;
        ban_kick_conn(c, c.ban_until, c.ban_reason, clock_ ? clock_() : 0);
    } else if (c.kind == ClientKind::Original && !c.hw_probed && c.hello.os.empty()) {
        send_ps2_hardware_probe(c);
    }
}

// SFOLobby_FilterGameListByMyMission 0x0044e1a0 sends two SetGameListFilter (78, 0x34: +0x28 field, +0x2c the
// comparison, +0x30 the value: field 4 == the mission, field 7 == 1) and waits for neither. omega_server answers 79
// (0x1c, status +0x18 0) and keeps sending every game: the client filters the list by the GameName fields (§3.4).
void OmegaServer::on_set_game_list_filter(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::SetGameListFilterResponse);
    put_i32(r, kStatusOffset, c.account_id ? status::Success : status::WMError);
    send(c.id, mid::SetGameListFilterResponse, r);
}

// ---- 134on4 batch 3 (ONLINE.md §8.7): MGCL, the original game host --------------------------------------------
// SFOLobby_CreateGame 0x0044e960 -> SFOMGCL_Startup 0x004441d0: SFOMGCL_Connect_MAS 0x004449c0 opens an RT connection
// to the MAS, sends ServerSessionBegin (entry 3) and ServerAuthentication (entry 1), and disconnects; Inner_4441d0
// connects to the ConnectInfo the authentication returned, sends a ServerReport (entry 0, the MGCL SessionKey +0), and
// SFOMGCL_CreateGameOnSelf 0x00444460 sends CreateGameOnMe (entry 15). The host's game then reports every 15 s
// (ServerReport; WorldReport 0 and PlayerReport 1 on its lobby connection).
void OmegaServer::on_mgcl(Conn& c, const Frame& frame) {
    const std::span<const std::uint8_t> b(frame.body);
    const std::uint16_t entry = static_cast<std::uint16_t>(frame.type - mid::kMgclBase);
    auto sized = [&](std::size_t need) {
        if (b.size() >= need) return true;
        log("conn " + std::to_string(c.id) + ": MGCL entry " + std::to_string(entry) + " too short (" +
            std::to_string(b.size()) + " < " + std::to_string(need) + ")");
        return false;
    };
    const std::uint16_t port = lobby_port(config_, c.kind);
    MgclSession* session = nullptr;
    if (!c.mgcl_key.empty() && !mgcl_.contains(c.mgcl_key))
        load_handoff_sessions(clock_ ? clock_() : 0);
    if (const auto it = mgcl_.find(c.mgcl_key); !c.mgcl_key.empty() && it != mgcl_.end()) session = &it->second;
    switch (frame.type) {
    case mid::MgclSessionBeginRequest: {
        // 0x38: MessageID "1", the LocationID +0x18 (lobby +0x1f38), ApplicationID +0x1c, ServerType 2 +0x20. The
        // answer (entry 4, 0xb4): Confirmation +0x15 (0 = success), a ConnectInfo +0x18 whose SessionKey (+0x90)
        // Callback_MGCLServerSessionBegin 0x00445260 keeps as the MGCL session key (D_00584220, the ServerReport's).
        // 134on7: GlobalMediusTypeServerSessionBeginCallback 0x002cef90 keeps its first NetAddress (+0x1c) as the NAT
        // service (MGCLSetNATServiceAddress); for ServerType 1 / 2 MGCLAuthenticationSend 0x002cf078 resolves the
        // host's address there before it sends entry 1, and NetIResolveAddr 0x002e0f90 refuses unless its type is 3
        // (online_rt.hpp nat_service_answer). So that address is omega_server's NAT service (UDP nat_port), type 3.
        if (!sized(msize::MgclSessionBeginRequest)) return;
        const std::string key = to_hex(random_bytes(8));
        MgclSession s;
        s.location = get_i32(b, 0x18);
        s.app_id = get_i32(b, 0x1c);
        s.conn = c.id;
        mgcl_[key] = s;
        c.mgcl_key = key;
        auto r = response(b, msize::MgclSessionBeginResponse);
        r[0x15] = 0;
        const std::uint16_t nat_port = nat_service_port(config_);
        put_connect_info(r, 0x18, config_.public_ip, port, 0, key, to_hex(random_bytes(8)));
        if (nat_port) {
            put_i32(r, 0x1c, kNetAddressTypeNatService);
            put_str(r, 0x20, 16, config_.public_ip);
            put_i32(r, 0x30, nat_port);
        }
        send(c.id, mid::MgclSessionBeginResponse, r);
        log("mgcl: conn " + std::to_string(c.id) + " session begin (location " + std::to_string(s.location) +
            ", application " + std::to_string(s.app_id) + ", server type " + std::to_string(get_i32(b, 0x20)) + "); " +
            (nat_port ? "NAT service " + config_.public_ip + ":" + std::to_string(nat_port) + " (UDP)"
                      : "no NAT service (nat_port 0): the host's ServerAuthentication will not come"));
        return;
    }
    case mid::MgclAuthenticationRequest: {
        // 0x4c: MessageID, TrustLevel 1 +0x18, the host's NetAddress +0x1c (type 1, its IP text +0x20, the MGCL
        // server port +0x30). The answer (entry 2, 0xb4): Confirmation +0x15, a ConnectInfo +0x18 that
        // Callback_MGCLServerAuthentication 0x00444e10 copies (0x9c bytes) to D_005842dc for the reconnect.
        if (!sized(msize::MgclAuthenticationRequest)) return;
        auto r = response(b, msize::MgclAuthenticationResponse);
        if (!session) {
            r[0x15] = static_cast<std::uint8_t>(-1);
            send(c.id, mid::MgclAuthenticationResponse, r);
            return;
        }
        session->host_addr = get_str(b, 0x20, 16);
        session->host_port = static_cast<std::uint16_t>(get_i32(b, 0x30));
        r[0x15] = 0;
        std::uint16_t mgcl_port = port;
        if (const std::uint16_t worker_port = sfos_region_worker_port(session->location, c.kind); worker_port != 0) {
            mgcl_port = worker_port;
            save_handoff_mgcl(c.mgcl_key, *session);
        }
        put_connect_info(r, 0x18, config_.public_ip, mgcl_port, 0, c.mgcl_key, to_hex(random_bytes(8)));
        send(c.id, mid::MgclAuthenticationResponse, r);
        log("mgcl: conn " + std::to_string(c.id) + " authenticated (host address " + session->host_addr + ":" +
            std::to_string(session->host_port) + (mgcl_port != port ? ", handoff port " + std::to_string(mgcl_port) : "") + ")");
        return;
    }
    case mid::MgclServerReport: {
        // 0x20: the MGCL SessionKey +0, MaxWorlds +0x12, MaxPlayersPerWorld +0x14, ActiveWorldCount +0x16,
        // TotalActivePlayers +0x18, AlertLevel +0x1c. No answer. The first one on the reconnected socket binds it.
        if (!sized(msize::MgclServerReport)) return;
        const std::string key = get_str(b, 0, 17);
        if (!mgcl_.contains(key)) load_handoff_sessions(clock_ ? clock_() : 0);
        const auto it = mgcl_.find(key);
        if (it == mgcl_.end()) return;
        if (it->second.conn != c.id || c.mgcl_key != key) {
            const std::uint32_t old = it->second.conn;
            it->second.conn = c.id;
            c.mgcl_key = key;
            for (auto& [world, g] : games_)
                if (g.mgcl_conn == old) g.mgcl_conn = c.id;
            log("mgcl: conn " + std::to_string(c.id) + " reports for its session (" + std::to_string(b[0x16] | b[0x17] << 8) +
                " world(s), " + std::to_string(b[0x18] | b[0x19] << 8) + " player(s))");
        }
        return;
    }
    case mid::MgclCreateGameOnMeRequest: {
        // 0x1d4: MessageID, GameName[64] +0x15 (SFOLobby_CreateGame's "%s\t%d\t%d\t%d\t%d": the host's account
        // name, players, mission, rules, account id), GameStats[256] +0x55, GamePassword[32] +0x155, ApplicationID
        // +0x178, MaxClients +0x17c, MinClients +0x180, GameLevel +0x184, ... GameHostType +0x19c, an address list
        // +0x1a0, WorldID +0x1d0. The answer (entry 16, 0x1c): Confirmation +0x15, the MediusWorldID +0x18
        // (Callback_MGCLCreateGameOnMeRequest 0x004446a0 keeps it in D_004976d8).
        if (!sized(msize::MgclCreateGameOnMeRequest)) return;
        auto r = response(b, msize::MgclCreateGameOnMeResponse);
        const std::string name = get_str(b, 0x15, 64);
        if (!session || name.empty()) {
            r[0x15] = static_cast<std::uint8_t>(-1);
            send(c.id, mid::MgclCreateGameOnMeResponse, r);
            return;
        }
        // The host's lobby session: the account id the name carries (its 5th field), else an original login from
        // the same address (PORT-ONLY link: MGCL carries no account).
        Conn* host = nullptr;
        const auto fields = parse_game_name(name);
        if (fields) host = conn_of_account(static_cast<std::uint32_t>(fields->d));
        if (c.kind == ClientKind::Port) {
            // A port's game belongs to the account that its name carries, in a session of the original flow.
            if (host && (host->kind != ClientKind::Port || !host->retail_flow())) host = nullptr;
            if (!host) {
                r[0x15] = static_cast<std::uint8_t>(-1);
                send(c.id, mid::MgclCreateGameOnMeResponse, r);
                return;
            }
        } else if (!host || host->kind != ClientKind::Original)
            for (auto& [id, other] : conns_)
                if (other.kind == ClientKind::Original && other.account_id && other.peer_ip == c.peer_ip && id != c.id) {
                    host = &other;
                    break;
                }
        ServerGame g;
        g.world_id = allocate_world_id();
        g.game_name = name;
        g.game_stats.assign(b.begin() + 0x55, b.begin() + 0x155);
        g.mgcl_conn = c.id;
        g.host_conn = host ? host->id : c.id;
        g.host_account = host ? host->account_id : 0;
        g.app_id = get_i32(b, 0x178);
        if (g.app_id == 0 && session) g.app_id = session->app_id;
        const std::string gid = game_id_for_app(g.app_id);
        if (games::is_psp_syphon(g.app_id) || (host && games::is_psp_syphon_game(host->game_id))) {
            r[0x15] = static_cast<std::uint8_t>(-1);
            send(c.id, mid::MgclCreateGameOnMeResponse, r);
            return;
        }
        if (const auto* gm = find_game_module(gid); gm && gm->status != "online" && (!host || (!host->admin && !host->moderator))) {
            r[0x15] = static_cast<std::uint8_t>(-1);
            send(c.id, mid::MgclCreateGameOnMeResponse, r);
            if (host) server_message(*host, notice::Info, gm->name + " is currently under maintenance.");
            return;
        }
        g.location_id = host ? location_of(*host) : location_of(c);
        if (const auto loc = account_location_.find(g.host_account);
            g.host_account && loc != account_location_.end() && loc->second != 0)
            g.location_id = loc->second;
        g.host_ip = c.peer_ip;  // PORT-ONLY: the address the server sees (the host may sit behind NAT)
        const std::string req_ext_ip = get_str(b, 0x1a4, 16);
        const std::int32_t ext_port = get_i32(b, 0x1b4);
        const std::string int_ip = get_str(b, 0x1bc, 16);
        const std::int32_t int_port = get_i32(b, 0x1cc);
        g.host_port = session->host_port ? session->host_port
                                         : (ext_port > 0 ? static_cast<std::uint16_t>(ext_port)
                                                         : (int_port > 0 ? static_cast<std::uint16_t>(int_port)
                                                                         : config_.default_game_port));
        if (!int_ip.empty() && int_ip != "0.0.0.0") {
            g.host_internal_ip = int_ip;
            g.host_internal_port = int_port > 0 ? static_cast<std::uint16_t>(int_port) : g.host_port;
        }
        const std::uint16_t host_ext_port = ext_port > 0 ? static_cast<std::uint16_t>(ext_port) : session->host_port;
        const std::uint16_t host_int_port = int_port > 0 ? static_cast<std::uint16_t>(int_port) : 0;
        const std::string_view host_ext_ip_view = !req_ext_ip.empty() ? std::string_view(req_ext_ip) : std::string_view(session->host_addr);
        g.host_cgnat = detect_cgnat(g.host_ip, g.host_account, host_ext_ip_view, host_ext_port, int_ip, host_int_port);
        if (g.host_cgnat && g.host_account) cgnat_accounts_.insert(g.host_account);
        g.max_players = std::clamp(get_i32(b, 0x17c) > 0 ? get_i32(b, 0x17c) : (fields ? fields->a : 4), 2,
                                   config_.max_players);
        g.created = clock_ ? clock_() : 0;
        if (host) {
            leave_world(*host);
            g.players.push_back(host->account_id);
            g.player_slots[0] = host->account_id;
            host->world_id = g.world_id;
        }
        games_[g.world_id] = g;
        if (host) {
            enter_world_stats(games_[g.world_id], *host);
            apply_sfos_region_fixes(*host, true);
            if (gid == "sfos") push_ps2_chat_overlay(*host, g.app_id, games_[g.world_id].overlay_lines);
        }
        r[0x15] = 0;
        put_i32(r, 0x18, static_cast<std::int32_t>(g.world_id));
        send(c.id, mid::MgclCreateGameOnMeResponse, r);
        log("game " + std::to_string(g.world_id) + " created on its host (MGCL CreateGameOnMe) by " +
            (host ? host->name : std::string("an unknown account")) + ": '" + name + "', host " + ipv4_text(g.host_ip) +
            ":" + std::to_string(g.host_port));
        broadcast_roster();
        notify_discord_game_created(games_[g.world_id]);
        return;
    }
    case mid::MgclJoinGameResponse: {
        if (!sized(msize::MgclJoinGameResponse)) return;
        const auto it = pending_joins_.find(get_str(b, 0, kMessageIdLength));
        if (it == pending_joins_.end()) return;
        const PendingJoin pj = it->second;
        pending_joins_.erase(it);
        const auto joiner = conns_.find(pj.joiner);
        if (joiner == conns_.end()) return;
        if (static_cast<std::int8_t>(b[0x15]) == 0) {
            if (auto git = games_.find(pj.world); git != games_.end() && b.size() >= msize::MgclJoinGameResponse)
                std::copy_n(b.begin() + 0x28, 0x40, git->second.host_rsa_key.begin());
            on_join_game(joiner->second, pj.request, true);
        } else {
            p2p_relay_.remove_player(pj.world, joiner->second.account_id);
            auto r = response(pj.request, msize::JoinGameResponse);
            put_i32(r, kStatusOffset, status::RequestDenied);
            send(pj.joiner, mid::JoinGameResponse, r);
            log("join refused by the host: " + joiner->second.name + " -> world " + std::to_string(pj.world));
        }
        return;
    }
    case mid::MgclEndGameOnMeRequest: {
        // 0x1c: MessageID, the MediusWorldID +0x18. The answer (entry 18, 0x16): Confirmation +0x15.
        if (!sized(msize::MgclEndGameOnMeRequest)) return;
        const std::uint32_t world = static_cast<std::uint32_t>(get_i32(b, 0x18));
        auto r = response(b, msize::MgclEndGameOnMeResponse);
        const auto it = games_.find(world);
        r[0x15] = it != games_.end() && it->second.mgcl_conn == c.id ? 0 : static_cast<std::uint8_t>(-1);
        if (r[0x15] == 0) close_world(world, "the host ended it (MGCL EndGameOnMe)");
        send(c.id, mid::MgclEndGameOnMeResponse, r);
        return;
    }
    case mid::MgclWorldReportOnMe: {
        // 0x1a8: MessageID, GameName +0x15, GameStats +0x55, GamePassword +0x155, then 12 words (+0x178..+0x1a4,
        // their order is not decoded [U]). No answer. Kept: the name and the GameStats.
        if (!sized(msize::MgclWorldReportOnMe)) return;
        for (auto& [world, g] : games_)
            if (g.mgcl_conn == c.id) {
                const std::string name = get_str(b, 0x15, 64);
                if (!name.empty()) g.game_name = name;
                g.game_stats.assign(b.begin() + 0x55, b.begin() + 0x155);
            }
        return;
    }
    case mid::MgclSessionEndRequest: {
        if (!sized(msize::MgclSessionEndRequest)) return;
        auto r = response(b, msize::MgclSessionEndResponse);
        r[0x15] = 0;
        send(c.id, mid::MgclSessionEndResponse, r);
        return;
    }
    default:
        log("conn " + std::to_string(c.id) + ": unhandled MGCL entry " + std::to_string(entry) + " (" +
            std::to_string(b.size()) + " bytes)");
        return;
    }
}

void OmegaServer::on_registration(Conn& c, std::span<const std::uint8_t> req) {
    const std::string name = get_str(req, 0x2c, 32);      // 0x00445b90: AccountName at +0x2c
    const std::string password = get_str(req, 0x4c, 32);  // Password at +0x4c
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (!login_attempt_allowed(c, name, true, now)) {
        auto r = response(req, msize::AccountRegistrationResponse);
        put_i32(r, kStatusOffset, status::WMError);
        send(c.id, mid::AccountRegistrationResponse, r);
        return;
    }
    if (config_.registrations_per_hour > 0) {
        // PORT-ONLY operations (132on2d): new accounts per address per hour.
        auto& times = registrations_[c.peer_ip];
        times.erase(std::remove_if(times.begin(), times.end(), [&](std::uint64_t t) { return t + 3600 <= now; }),
                    times.end());
        if (static_cast<int>(times.size()) >= config_.registrations_per_hour) {
            log("limit: account create refused for " + ipv4_text(c.peer_ip) + ", " + std::to_string(times.size()) +
                " this hour (registrations_per_hour=" + std::to_string(config_.registrations_per_hour) + ")");
            send_notice(c, notice::Info, "Too many new accounts from your address; try again later.");
            auto r = response(req, msize::AccountRegistrationResponse);
            put_i32(r, kStatusOffset, status::WMError);
            send(c.id, mid::AccountRegistrationResponse, r);
            return;
        }
    }
    std::uint32_t id = 0;
    auto r = response(req, msize::AccountRegistrationResponse);
    const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
    const std::string scope = account_game_scope(conn_gid);
    // The quick refusals first (no password work); then the digest, on a worker when the server has a runner.
    CreateResult quick = CreateResult::Created;
    if (!AccountStore::valid_name(name)) quick = CreateResult::BadName;
    else if (!AccountStore::valid_password(password)) quick = CreateResult::BadPassword;
    else if (scope.empty() ? accounts_.find(name) : accounts_.find_exact_game(name, scope))
        quick = CreateResult::NameTaken;
    if (quick != CreateResult::Created || c.hashing) {
        const std::int32_t code = quick == CreateResult::NameTaken ? status::AccountAlreadyExists : status::WMError;
        log("account create refused: '" + name + "' status " + std::to_string(code) +
            (c.hashing ? " (a login / account creation of this connection is still in progress)" : ""));
        put_i32(r, kStatusOffset, code);
        put_i32(r, 0x1c, static_cast<std::int32_t>(id));
        send(c.id, mid::AccountRegistrationResponse, r);
        return;
    }
    const AccountStore::HashParams params = accounts_.new_hash_params();
    run_password_work(
        c, [password, params] { return pbkdf2_sha256(password, params.salt, params.iterations, 32); },
        [this, name, params, r](Conn& conn, std::vector<std::uint8_t> digest) {
            finish_registration(conn, name, params, digest, r);
        });
}

void OmegaServer::finish_registration(Conn& c, const std::string& name, const AccountStore::HashParams& params,
                                      std::span<const std::uint8_t> digest, std::vector<std::uint8_t> r) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::uint32_t id = 0;
    const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
    const std::string eff_gid(Account::effective_game_id(conn_gid));
    const std::string scope = account_game_scope(eff_gid);
    const CreateResult result = accounts_.create_with_digest(name, params, digest, now, &id, scope);
    std::int32_t code = status::Success;
    switch (result) {
    case CreateResult::Created:
        accounts_.set_game_id(id, eff_gid);
        if (eff_gid == "rcuya") {
            StatsStore::UyaWideStats w{};
            w[0] = 40;
            w[12] = -1;
            w[65] = -1;
            stats_.update_uya_wide(id, w);
            mark_stats_dirty();
        }
        registrations_[c.peer_ip].push_back(now);
        accounts_dirty_ = true;  // written by tick() (132on2h)
        log("account created: " + name + " (id " + std::to_string(id) + ", game " + eff_gid + ")");
        break;
    case CreateResult::NameTaken: code = status::AccountAlreadyExists; break;  // 0x00447270: error 0x3d
    default: code = status::WMError; break;
    }
    if (code != status::Success) log("account create refused: '" + name + "' status " + std::to_string(code));
    put_i32(r, kStatusOffset, code);  // 0x00447270 copies the struct to lobby+0x314 and tests +0x18
    put_i32(r, 0x1c, static_cast<std::int32_t>(id));
    send(c.id, mid::AccountRegistrationResponse, r);
}

void OmegaServer::run_password_work(Conn& c, PasswordWork work, std::function<void(Conn&, std::vector<std::uint8_t>)> then) {
    c.hashing = true;
    ++hash_pending_;
    ++hash_jobs_;
    const std::uint32_t conn = c.id;
    PasswordDone done = [this, conn, then = std::move(then)](std::vector<std::uint8_t> result) {
        --hash_pending_;
        auto it = conns_.find(conn);
        if (it == conns_.end() || it->second.closing) return;  // gone meanwhile: nothing to answer
        it->second.hashing = false;
        then(it->second, std::move(result));
    };
    if (hash_runner_) hash_runner_(std::move(work), std::move(done));
    else done(work());
}

void OmegaServer::on_login(Conn& c, std::span<const std::uint8_t> req) {
    if (c.session_key.empty() && req.size() >= kSessionKeyOffset + kSessionKeyLength) {
        const std::string req_sk = get_str(req, kSessionKeyOffset, kSessionKeyLength);
        if (!req_sk.empty()) {
            c.session_key = req_sk;
            c.medius_session = true;
        }
    }
    const std::string name = get_str(req, 0x26, 32);      // 0x00445420: AccountName from lobby+0x243d
    const std::string password = get_str(req, 0x46, 32);  // Password from lobby+0x245d
    auto r = response(req, msize::AccountLoginResponse);
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (c.hashing) {
        log("login refused: '" + name + "' on conn " + std::to_string(c.id) +
            ", a login / account creation of this connection is still in progress");
        put_i32(r, kStatusOffset, status::PlayerNotPrivileged);
        send(c.id, mid::AccountLoginResponse, r);
        return;
    }
    if (!login_attempt_allowed(c, name, false, now)) {
        // PORT-ONLY anti-abuse (132on2h): the attempts themselves are rate limited, before the password is hashed.
        put_i32(r, kStatusOffset, status::PlayerNotPrivileged);
        send(c.id, mid::AccountLoginResponse, r);
        return;
    }
    if (const std::uint64_t locked = login_locked(name, c.peer_ip, now)) {
        // PORT-ONLY operations (132on2d): too many failed logins; refused before the password is even hashed.
        send_notice(c, notice::Info, "Too many failed logins. Try again in " + std::to_string((locked + 59) / 60) +
                                         " minute(s).");
        log("login refused: '" + name + "' from " + ipv4_text(c.peer_ip) + " locked for " + std::to_string(locked) +
            " s (failed logins)");
        put_i32(r, kStatusOffset, status::PlayerNotPrivileged);
        send(c.id, mid::AccountLoginResponse, r);
        return;
    }
    const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
    const AccountStore::HashParams params = accounts_.hash_params(name, account_game_scope(conn_gid));
    run_password_work(
        c, [password, params] { return pbkdf2_sha256(password, params.salt, params.iterations, 32); },
        [this, name, password, r](Conn& conn, std::vector<std::uint8_t> digest) {
            finish_login(conn, name, password, digest, r);
        });
}

void OmegaServer::finish_login(Conn& c, const std::string& name, const std::string& password,
                               std::span<const std::uint8_t> digest, std::vector<std::uint8_t> r) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
    const std::string scope = account_game_scope(conn_gid);
    const Account* account = nullptr;
    CheckResult check = accounts_.check_digest(name, digest, now, &account, scope);
    const Account* ban_source = (check == CheckResult::Banned) ? account : nullptr;
    if (check == CheckResult::Ok && account) {
        if (const Account* ip_ban = accounts_.active_ban_for_ip(c.peer_ip, now)) {
            check = CheckResult::Banned;
            ban_source = ip_ban;
            log("login: '" + name + "' from " + ipv4_text(c.peer_ip) + " matched active IP ban of '" + ip_ban->name + "'");
        }
    }
    const auto* gm = find_game_module(conn_gid);
    if (check == CheckResult::NotFound && conn_gid == "rcuya" && c.kind == ClientKind::Original &&
        config_.player_registration_enabled && AccountStore::valid_name(name) && AccountStore::valid_password(password)) {
        std::uint32_t new_id = 0;
        if (accounts_.create(name, password, now, &new_id, scope.empty() ? std::string_view{} : std::string_view("rcuya")) ==
            CreateResult::Created) {
            accounts_.set_game_id(new_id, "rcuya");
            accounts_.save();
            account = accounts_.find(new_id);
            check = CheckResult::Ok;
            log("account auto-created on UYA PS2 login: " + name + " (id " + std::to_string(new_id) + ", game rcuya)");
        }
    }
    if (c.policy_seen != config_.policy_version && account &&
        account->accepted_policy == config_.policy_version && games::is_psp_syphon_game(conn_gid)) {
        c.policy_seen = config_.policy_version;
    }
    std::int32_t code = status::Success;
    if (check == CheckResult::NotFound) {
        code = status::AccountNotFound;
        login_failed(name, c.peer_ip, now);
    } else if (check == CheckResult::WrongPassword) {
        code = status::InvalidPassword;
        login_failed(name, c.peer_ip, now);
    } else if (account && gm && !account->can_access_game(conn_gid, gm->separate_users)) {
        code = status::AccountNotFound;
        log("login refused: '" + name + "' belongs to game '" + account->game_id + "', not '" + conn_gid + "'");
    } else if (account && gm && gm->status == "disabled" && !account->can_moderate_game(conn_gid)) {
        send_notice(c, notice::Info, gm->name + " is currently offline for maintenance.");
        code = status::PlayerNotPrivileged;
    } else if (check == CheckResult::Banned && (c.kind != ClientKind::Original || games::is_psp_syphon_game(conn_gid))) {
        // PORT-ONLY reason text first, then the refusal through a status the client's own login callback handles.
        const std::string why = format_ban_message(ban_source ? ban_source->ban_until : kBanForever, now,
                                                   ban_source ? ban_source->ban_reason : std::string_view{});
        send_notice(c, notice::Banned, why);
        code = (conn_gid == "sfls" || conn_gid == "sfdm") ? status::AccountBanned : status::PlayerNotPrivileged;
    } else if (conn_gid != "rcuya" && c.policy_seen != config_.policy_version) {
        // PORT-ONLY rule: the original fetches and shows the policy after DNAS and before this login (0x0029d390 ->
        // 0x004456d0 / 0x004456c0, Accept -> 0x0029dfc0 -> ACNTLOGN), so reaching the login means it was accepted;
        // a session that did not fetch the current version (the policy changed meanwhile) must reconnect and accept.
        send_notice(c, notice::Info, "The usage policy changed. Reconnect to read and accept the new version.");
        code = status::PlayerNotPrivileged;
    } else if (Conn* other = conn_of_account(account->id); other && other->id != c.id) {
        // 0x00445a40 answers -997 with a logout and a second login; the stale session is dropped so it succeeds.
        log("login: " + account->name + " already logged in on conn " + std::to_string(other->id) + ", dropping it");
        kick_conn(*other, "logged in from another session");
        code = status::AccountLoggedIn;
    }
    if (code != status::Success) {
        log("login refused: '" + name + "' status " + std::to_string(code));
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::AccountLoginResponse, r);
        return;
    }
    c.account_id = account->id;
    c.name = account->name;
    c.admin = account->admin;
    c.moderator = account->moderator;
    if (c.location_id != 0) account_location_[c.account_id] = c.location_id;
    else if (const auto loc = account_location_.find(c.account_id); loc != account_location_.end())
        c.location_id = loc->second;
    // Only session handoffs should inherit the last SFOS/PSP device. A fresh login may switch consoles.
    if (conn_gid == "sfos" || games::is_psp_syphon_game(conn_gid)) {
        if (c.kind == ClientKind::Original && c.hw_probed && !c.hello.os.empty()) account_hw_os_[c.account_id] = c.hello.os;
        else account_hw_os_.erase(c.account_id);
    } else if (c.kind == ClientKind::Original && !c.hello.os.empty()) account_hw_os_[c.account_id] = c.hello.os;
    else if (const auto hw = account_hw_os_.find(c.account_id); hw != account_hw_os_.end() && c.hello.os.empty()) {
        c.hello.os = hw->second;
        c.hw_probed = true;
    }
    c.banned_login = (check == CheckResult::Banned);
    c.ban_until = ban_source ? ban_source->ban_until : 0;
    c.ban_reason = ban_source ? ban_source->ban_reason : std::string();
    if (!c.banned_login && c.peer_ip != 0 && account->last_ip != c.peer_ip) {
        accounts_.set_last_ip(account->id, c.peer_ip);
        accounts_dirty_ = true;
    }
    // Checkpoint 132on2d: the login puts the session in the lobby (omega_server has one chat channel; 132on1 waited
    // for message 17, which is the statistics upload, ONLINE.md §3.6).
    c.in_channel = true;
    login_failures_.erase(name_key(name, c.peer_ip));
    const std::uint32_t id_logged_in = account->id;
    const std::uint32_t old_iterations = account->iterations;
    if (accounts_.upgrade_hash(id_logged_in, password)) {
        log("accounts: " + c.name + "'s password digest upgraded to " + std::to_string(accounts_.iterations()) +
            " PBKDF2 iterations (was " + std::to_string(old_iterations) + ")");
        accounts_.save();
    }
    account = accounts_.find(id_logged_in);
    if (account->accepted_policy != config_.policy_version) {
        log("policy: " + c.name + " accepted version " + std::to_string(config_.policy_version) + " (was " +
            std::to_string(account->accepted_policy) + ")");
        accounts_.set_accepted_policy(account->id, config_.policy_version);
        accounts_dirty_ = true;
    }
    put_i32(r, kStatusOffset, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(account->id));  // 0x004475e0: account id -> lobby+0x2480
    put_i32(r, 0x20, 1);
    std::uint32_t login_world = 0;
    if (games::is_psp_syphon_game(conn_gid)) {
        account_channel_.erase(c.account_id);
        ensure_psp_stats_loaded();
        if (const auto pit = account_sfco_profile_.find(c.account_id); pit != account_sfco_profile_.end()) {
            c.sfco_profile = pit->second;
        } else {
            c.sfco_profile.clear();
        }
        if (std::any_of(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(),
                        [](std::uint8_t v) { return v != 0; })) {
            account_sfco_rsa_public_key_[c.account_id] = c.sfco_rsa_public_key;
        }
    }
    if (conn_gid == "rcuya") {
        ensure_default_uya_channels();
        for (const auto& [cid, ch] : channels_) {
            if (game_id_for_app(ch.app_id) == "rcuya" && ch.generic_field_1 == 6) {
                login_world = cid;
                break;
            }
        }
        if (login_world != 0) account_channel_[c.account_id] = login_world;
        put_i32(r, 0x24, static_cast<std::int32_t>(login_world));
        if (!stats_.find_uya_wide(c.account_id)) {
            StatsStore::UyaWideStats w{};
            w[0] = 40;
            w[12] = -1;
            w[65] = -1;
            stats_.update_uya_wide(c.account_id, w);
            mark_stats_dirty();
        }
    }
    std::uint16_t mls_port = lobby_port(config_, c.kind);
    if (c.kind == ClientKind::Original && games::is_psp_syphon_game(conn_gid)) {
        if (const std::uint16_t sp = sfco_listen_port(config_)) mls_port = sp;
    }
    if (c.retail_flow() && conn_gid == "sfos") {
        const std::int32_t loc = c.location_id ? c.location_id : kLocationUsa;
        if (const std::uint16_t worker_port = sfos_region_worker_port(loc, c.kind); worker_port != 0) {
            mls_port = worker_port;
            save_handoff_login(c);
        }
    }
    if (c.session_key.empty()) {
        c.session_key = to_hex(random_bytes(8));
        c.medius_session = true;
    }
    consumed_handoffs_.erase(c.session_key);
    put_connect_info(r, 0x28, config_.public_ip, mls_port,
                     login_world, c.session_key, conn_gid == "rcuya" ? c.session_key : to_hex(random_bytes(8)));
    if (conn_gid == "rcuya") {
        std::copy(config_.uya_rsa_public_key.begin(), config_.uya_rsa_public_key.end(), r.begin() + 0x60);
    } else if (games::is_psp_syphon_game(conn_gid)) {
        std::copy(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), r.begin() + 0x60);
    }
    // 134on8: the second NetAddress of the login answer's ConnectInfo (+0x44) is the lobby's NAT service.
    // MediusUniqueCallbackAccountLoginResponseHandler 0x0046c9a0 keeps it (MediusSetNatServiceAddress 0x00467d18, and
    // NetConnect_ClientServerTCP 0x002e0210 again for the MLS move when its type is 3). A PS2 joiner needs it:
    // SFOLobby_JoinGame 0x0044e430 calls MediusJoinGame 0x00469c10 with JoinType 2 (+0x50), which resolves the
    // joiner's address there first (NetResolveAddr; NetIResolveAddr 0x002e0f90 refuses unless the type is 3) and only
    // then sends the queued JoinGame (243) with that address list at +0x94 (MediusCheckRequestQueue 0x00468308). With
    // a type-1 address MediusJoinGame returned -2 before any JoinGame was sent: SFOLobby_SetError(1) ->
    // GuiMenuScreen_JoinGame 0x0033e5b0's default text 0x68, "Could not connect to game (a)" (PCSX2 run, 2026-11-01).
    // So does a port that runs the original flow. The older port client reads this address as the server's own.
    const std::uint16_t login_nat_port = nat_service_port(config_);
    if (c.retail_flow() && login_nat_port) {
        put_i32(r, 0x44, kNetAddressTypeNatService);
        put_str(r, 0x48, 16, config_.public_ip);
        put_i32(r, 0x58, login_nat_port);
    }
    send(c.id, mid::AccountLoginResponse, r);
    const std::string login_label =
        (c.kind == ClientKind::Original && games::is_psp_syphon_game(conn_gid))
            ? std::string(conn_gid == "sfdm" ? "Dark Mirror" : (conn_gid == "sfls" ? "Logan's Shadow" : "Combat Ops"))
            : std::string(platform_name(c.platform()));
    log("login: " + c.name + " (id " + std::to_string(c.account_id) + ", " + login_label +
        ") on conn " + std::to_string(c.id));
    // PORT-ONLY (132on2e): the relay endpoint, for a port session that announced cap::Relay (send_ext gates it; the
    // endpoint is only opened for such a session, so an original session never has one).
    if (relay_ && c.has(cap::Relay)) {
        if (const auto ticket = relay_->open(c.id, relay_port_, c.name))
            send_ext(c, cap::Relay, ext::RelayTicket, encode_relay_ticket(*ticket));
    }
    broadcast_roster();
}

void OmegaServer::on_logout(Conn& c, std::span<const std::uint8_t> req) {
    if (c.session_key.empty() && req.size() >= kSessionKeyOffset + kSessionKeyLength) {
        const std::string req_sk = get_str(req, kSessionKeyOffset, kSessionKeyLength);
        if (!req_sk.empty()) c.session_key = req_sk;
    }
    if (!c.session_key.empty()) c.medius_session = true;
    if (c.account_id) account_channel_.erase(c.account_id);  // 134on4: the account leaves its lobby channel
    log_out(c, "logout");
    auto r = response(req, msize::AccountLogoutResponse);
    put_i32(r, kStatusOffset, status::Success);  // 0x004474c0 tests +0x18
    send(c.id, mid::AccountLogoutResponse, r);
}

void OmegaServer::on_policy(Conn& c, std::span<const std::uint8_t> req) {
    // 0x004456e0: MessageID "USAGE" (a1 = 0, 0x004456d0) or "PRIVACY" (a1 = 1, 0x004456c0), Policy type at +0x28.
    // The callback 0x004473c0 appends +0x1c (text[256]) to the usage list (lobby +0x23f8) when the echoed MessageID
    // is "USAGE", else to the privacy list (+0x23fc); a nonzero status ends the text with nothing appended; the
    // request loop waits for byte +0x11c (EndOfText) of the copy at lobby +0x484.
    const bool privacy = get_i32(req, 0x28) == 1;
    const std::string& text = c.game_id == "rcuya"
        ? (privacy ? std::string{} : (config_.uya_usage_policy.empty() ? config_.usage_policy : config_.uya_usage_policy))
        : (privacy ? config_.privacy_policy : config_.usage_policy);
    if (!privacy) c.policy_seen = config_.policy_version;
    if (text.empty()) {
        auto r = response(req, msize::GetPolicyResponse);
        put_i32(r, kStatusOffset, c.game_id == "rcuya" ? kMediusNoResult : status::NoResult);
        r[0x11c] = 1;
        send(c.id, mid::GetPolicyResponse, r);
        return;
    }
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto r = response(req, msize::GetPolicyResponse);
        const std::string chunk = text.substr(pos, 255);
        pos += chunk.size();
        put_i32(r, kStatusOffset, status::Success);
        put_str(r, 0x1c, 256, chunk);
        r[0x11c] = pos >= text.size() ? 1 : 0;  // EndOfText
        send(c.id, mid::GetPolicyResponse, r);
    }
}

void OmegaServer::on_announcements(Conn& c, std::span<const std::uint8_t> req) {
    // 0x00445570 (MessageID "", +0x28 = 0x00476998(), the MCL's application id). The callback 0x004472c0 appends
    // {+0x1c id, +0x20 text[1000]} to the announcement list (lobby +0x2400) unless the text starts with
    // "{SFOLOBBY_SETTINGS}" (handed to 0x00443bf0 instead); a nonzero status ends the list; the loop waits for byte
    // +0x408 (EndOfList). 0x0029cbb0 shows the rows of the first id as one page, and each OK shows the next id.
    const auto& src = c.game_id == "rcuya" ? config_.uya_announcements : config_.announcements;
    std::vector<std::pair<std::int32_t, std::string>> rows;
    for (std::size_t i = 0; i < src.size(); ++i)
        for (std::size_t pos = 0; pos < src[i].size(); pos += 999)
            rows.emplace_back(static_cast<std::int32_t>(i + 1), src[i].substr(pos, 999));
    if (rows.empty()) {
        auto r = response(req, msize::GetAnnouncementsResponse);
        put_i32(r, kStatusOffset, c.game_id == "rcuya" ? kMediusNoResult : status::NoResult);
        r[0x408] = 1;
        send(c.id, mid::GetAnnouncementsResponse, r);
        return;
    }
    for (std::size_t i = 0; i < rows.size(); ++i) {
        auto r = response(req, msize::GetAnnouncementsResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, rows[i].first);
        put_str(r, 0x20, 1000, rows[i].second);
        r[0x408] = i + 1 == rows.size() ? 1 : 0;  // EndOfList
        send(c.id, mid::GetAnnouncementsResponse, r);
    }
}

// ---- Checkpoint 132on2d: the agent statistics (ONLINE.md §3.6) ----------------------------------------------------

// 004505e0's AccountUpdateStats: MessageID "1", SessionKey +15, Stats[256] +26 (the record 002cbd40 builds). The
// callback 00446cc0 tests the status (+18).
void OmegaServer::on_update_stats(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::AccountUpdateStatsResponse);
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
    } else {
        c.in_channel = true;
        keep_stats(c, req.subspan(0x26, kStatsBlobSize), "AccountUpdateStats");
        put_i32(r, kStatusOffset, status::Success);
    }
    send(c.id, mid::AccountUpdateStatsResponse, r);
}

// 00451200 / 0044df20's GetAccountStats: the account id at +28. The response (0x148) as 00446db0 / 004467d0 read it:
// +18 status, +1c the account's name [32], +48 its Stats[256]. An account without a record answers zero bytes (the
// client's 002cbd40 then starts a new record: it rewrites a record whose byte 0 is not 0xb).
void OmegaServer::on_get_stats(Conn& c, std::span<const std::uint8_t> req) {
    const auto id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, msize::GetAccountStatsResponse);
    const Account* a = c.account_id ? accounts_.find(id) : nullptr;
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
    } else if (!a) {
        put_i32(r, kStatusOffset, status::AccountNotFound);
    } else {
        put_i32(r, kStatusOffset, status::Success);
        put_str(r, 0x1c, 32, a->name);
        if (const AccountStatsRecord* s = stats_.find(id)) std::copy(s->blob.begin(), s->blob.end(), r.begin() + 0x48);
    }
    send(c.id, mid::GetAccountStatsResponse, r);
}

// 004446e0's PlayerReport (every 15 seconds in a network game; no response): SessionKey +0, WorldID +14 (0x4976d8),
// Stats[256] +18 (the record at 0x585e90).
void OmegaServer::on_player_report(Conn& c, std::span<const std::uint8_t> req) {
    if (!c.account_id) return;
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x14));
    if (auto it = games_.find(c.world_id); it != games_.end() && (world == c.world_id || world == 0))
        it->second.reported = true;
    keep_stats(c, req.subspan(0x18, kStatsBlobSize), "PlayerReport");
}

// 00444944's WorldReport (the host, every 15 seconds or when forced; no response): +14 WorldID, +18 PlayerCount,
// +1c GameName [64], +5c GameStats (0x18 bytes from 0x585e70), +15c MinPlayers .. +17c WorldStatus (00444800: 1 while
// 0042b770 says the game takes players, else 3; GenericField1 +170 the same). As Medius did, the status is the game
// list's: a game its host reports closed (3) refuses joins.
void OmegaServer::on_world_report(Conn& c, std::span<const std::uint8_t> req) {
    if (!c.account_id) return;
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x14));
    auto it = games_.find(world);
    if (it == games_.end() || it->second.host_conn != c.id) return;
    ServerGame& g = it->second;
    WorldReportFields w;
    w.world = static_cast<std::int32_t>(world);
    w.player_count = get_i32(req, 0x18);
    w.game_name = get_str(req, 0x1c, 64);
    w.game_stats.assign(req.begin() + 0x5c, req.begin() + 0x5c + kStatsFieldSize);
    w.min_players = get_i32(req, 0x15c);
    w.max_players = get_i32(req, 0x160);
    w.game_level = get_i32(req, 0x164);
    w.skill_level = get_i32(req, 0x168);
    w.rules_set = get_i32(req, 0x16c);
    for (int i = 0; i < 3; ++i) w.generic[i] = get_i32(req, 0x170 + 4 * static_cast<std::size_t>(i));
    w.world_status = get_i32(req, 0x17c);
    const bool first = !g.world_report;
    const bool count_changed = first || g.world_report->player_count != w.player_count;
    const bool fields_changed = !first && (g.world_report->game_name != w.game_name ||
                                           g.world_report->game_level != w.game_level ||
                                           g.world_report->rules_set != w.rules_set ||
                                           !std::equal(std::begin(g.world_report->generic), std::end(g.world_report->generic),
                                                       std::begin(w.generic)));
    const std::int32_t old_world_status = g.world_status;
    const bool was_in_progress = g.in_progress;
    g.world_report = w;
    g.reported = true;
    if (game_id_for_app(g.app_id) == "rcuya") {
        if (req.size() >= 0x1c + 64 && req[0x1c] != 0)
            g.game_name.assign(reinterpret_cast<const char*>(req.data() + 0x1c), 64);
        else if (!w.game_name.empty())
            g.game_name = w.game_name;
        g.game_stats = w.game_stats;
        g.min_players = w.min_players;
        g.max_players = w.max_players;
        g.game_level = w.game_level;
        g.skill_level = w.skill_level;
        g.rules_set = w.rules_set;
        g.generic_fields = {w.generic[0], w.generic[1], w.generic[2]};
    }
    if (w.world_status >= kWorldStaging && w.world_status <= kWorldClosed) g.world_status = w.world_status;
    const bool status_changed = (g.world_status != old_world_status);
    if (w.world_status == kWorldStaging) {
        g.in_progress = false;
    } else if (w.world_status == kWorldActive) {
        g.in_progress = true;
        if (g.mission_started_at == 0) g.mission_started_at = clock_ ? clock_() : 0;
    } else if (w.world_status == kWorldClosed && game_id_for_app(g.app_id) == "rcuya") {
        close_world(world, "host closed game");
        return;
    } else if (w.world_status == kWorldClosed) {
        if (g.mgcl_conn == 0) {
            // Port hosts only send WorldReport from level_frame() (in-mission).
            g.in_progress = true;
            if (g.mission_started_at == 0) g.mission_started_at = clock_ ? clock_() : 0;
        } else if (!g.in_progress && c.kind == ClientKind::Original) {
            // On PS2, SFOLibInit_AllowPlayer 0042b770 returns 0 in the loadout screen whenever the room is full
            // (player_count >= max_players) OR when the host pressed Ready/Accept (D_005723F8). Probe
            // D_005723F8..D_00572400 (9 bytes) via RT CheatQuery (0x1d, type 0) so we only mark in_progress=true
            // once D_00572400 (actual mission launch) is non-zero.
            const std::uint32_t probe_addr = g.app_id == 10414 ? 0x0057D668u
                                           : g.app_id == 10794 ? 0x0058FB28u
                                                               : 0x005723F8u;
            std::vector<std::uint8_t> q(13, 0);
            q[0] = 0;  // type 0: raw read (0x00300528)
            put_i32(q, 1, static_cast<std::int32_t>(g.world_id));
            put_i32(q, 5, static_cast<std::int32_t>(probe_addr));
            put_i32(q, 9, 9);
            send(c.id, rt::CheatQuery, q);
        }
    }
    if (status_changed || count_changed || fields_changed || g.in_progress != was_in_progress) {
        log("game " + std::to_string(world) + " world report: " + std::to_string(w.player_count) + " player(s), status " +
            std::to_string(w.world_status) + (w.world_status == kWorldClosed ? " (closed to joins)" : ""));
        if (status_changed || fields_changed || g.in_progress != was_in_progress) notify_discord_game_updated(g);
    }
}

void OmegaServer::on_cheat_query(Conn& c, std::span<const std::uint8_t> req) {
    // 0x00300528 reply: [u8 type][u32 seq][u32 addr][u32 len][bytes...]
    if (req.size() < 13 || req[0] != 0) return;
    const auto seq = static_cast<std::uint32_t>(get_i32(req, 1));
    const auto len = static_cast<std::uint32_t>(get_i32(req, 9));
    if (req.size() < 13 + len) return;
    if (seq == 0x48575030u && len == 4) {
        return;
    }
    if (seq == 0x48575031u && len == 4) {
        const auto val = static_cast<std::uint32_t>(get_i32(req, 13));
        c.hw_dcache_coherent = ((val & 0xFFFF0000u) == 0x50430000u);
        return;
    }
    if (seq == 0x48575033u && len >= 64) {
        // Parse ROMDIR entries starting at "RESET\0\0\0\0\0" to find the exact byte offset of ROMVER in 0x1FC00000:
        std::uint32_t romver_addr = 0x1FC7FF52u;
        const std::span<const std::uint8_t> dir = req.subspan(13, len);
        for (std::size_t start = 0; start + 64 <= dir.size(); start += 16) {
            if (std::memcmp(dir.data() + start, "RESET\0\0\0\0\0", 10) != 0) continue;
            std::uint32_t file_off = 0;
            for (std::size_t pos = start; pos + 16 <= dir.size(); pos += 16) {
                if (dir[pos] == 0) break;
                const auto file_sz = static_cast<std::uint32_t>(get_i32(dir, pos + 12));
                if (std::memcmp(dir.data() + pos, "ROMVER\0\0\0\0", 10) == 0 && file_off < 0x80000u) {
                    romver_addr = 0x1FC00000u + file_off;
                    break;
                }
                if (file_sz > 0x400000u) break;
                file_off += (file_sz + 15u) & ~15u;
            }
            break;
        }
        std::vector<std::uint8_t> q2(13, 0);
        q2[0] = 0;
        put_i32(q2, 1, static_cast<std::int32_t>(0x48575032u));
        put_i32(q2, 5, static_cast<std::int32_t>(romver_addr));
        put_i32(q2, 9, 14);
        send(c.id, rt::CheatQuery, q2);
        return;
    }
    if (seq == 0x48575032u && len == 14) {
        std::string romver;
        for (std::size_t i = 0; i < 14; ++i) {
            const unsigned char ch = req[13 + i];
            if (ch >= 0x20 && ch < 0x7f) romver.push_back(static_cast<char>(ch));
        }
        if (romver.rfind("0210", 0) == 0) {
            c.hello.os = "ps3";
        } else if (c.hw_dcache_coherent) {
            c.hello.os = "pcsx2";
        } else {
            c.hello.os = "ps2";
        }
        if (c.account_id != 0) {
            account_hw_os_[c.account_id] = c.hello.os;
            if (sfos_region_worker_port(c.location_id ? c.location_id : kLocationUsa) != 0)
                save_handoff_login(c);
        }
        log("hw probe: conn " + std::to_string(c.id) + " (" + (c.name.empty() ? "unauth" : c.name) +
            ") detected as " + c.hello.os + " (ROMVER '" + romver + "', vif0_mark_32bit=" +
            (c.hw_dcache_coherent ? "1" : "0") + ")");
        if (c.world_id != 0) {
            if (const auto git = games_.find(c.world_id); git != games_.end())
                notify_discord_game_updated(git->second);
        }
        return;
    }
    if (seq == 0x50535031u && len >= 12) {
        c.psp_stock_load_addr = (std::memcmp(req.data() + 13 + 4, "SpyWars\0", 8) == 0);
        c.psp_modinfo_checked = true;
        if (c.hello.os == "vita_livearea" && !c.psp_stock_load_addr) {
            c.hello.os = "vita_adrenaline";
            if (c.account_id != 0) account_hw_os_[c.account_id] = c.hello.os;
        }
        return;
    }
    if (seq == 0x50535033u && len >= 16) {
        std::string ascii;
        ascii.reserve(len);
        for (std::size_t i = 0; i < len; ++i) {
            const unsigned char ch = req[13 + i];
            ascii.push_back((ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A'))
                                                     : static_cast<char>(ch ? ch : ' '));
        }
        if (ascii.find("stargate") != std::string::npos || ascii.find("adrenaline") != std::string::npos ||
            ascii.find("systemcontrol") != std::string::npos) {
            c.psp_adrenaline_hint = true;
            if (c.hello.os == "vita_livearea") {
                c.hello.os = "vita_adrenaline";
                if (c.account_id != 0) account_hw_os_[c.account_id] = c.hello.os;
            }
        }
        return;
    }
    if (seq == 0x50535030u && len >= 64) {
        const auto base_addr = static_cast<std::uint32_t>(get_i32(req, 5));
        if (base_addr < 0x08803F00u || base_addr > 0x08803FC0u) return;
        const std::span<const std::uint8_t> buf = req.subspan(13, len);
        std::optional<std::uint32_t> probe_addr;
        for (std::size_t line = 0; line + 64 <= buf.size(); line += 64) {
            if (std::all_of(buf.begin() + static_cast<std::ptrdiff_t>(line),
                            buf.begin() + static_cast<std::ptrdiff_t>(line + 64),
                            [](std::uint8_t v) { return v == 0; })) {
                probe_addr = base_addr + static_cast<std::uint32_t>(line + 32u);
                break;
            }
        }
        if (!probe_addr) {
            log("hw probe: conn " + std::to_string(c.id) + " skipped PSP D-cache poke (no zeroed 64B line at 0x08803F00)");
            return;
        }
        const std::uint32_t cached = *probe_addr;
        const std::uint32_t uncached = cached | 0x40000000u;
        auto poke_word = [&](std::uint32_t addr, std::uint32_t word) {
            std::vector<std::uint8_t> p(12, 0);
            put_i32(p, 0, static_cast<std::int32_t>(addr));
            put_i32(p, 4, 4);
            put_i32(p, 8, static_cast<std::int32_t>(word));
            send(c.id, rt::MemoryPoke, p);
        };
        // Write "PSP1" to cached 0x08803Fxx, then "VITA" to uncached alias 0x48803Fxx, read cached 0x08803Fxx, and
        // immediately restore zero to both aliases:
        //  - Physical PSP Allegrex (write-back 16 KB D-cache): cached read returns dirty line 0x50535031 ("PSP1").
        //  - PS Vita ScePspemu (unified ARM host RAM, addr & 0x0FFFFFFF): cached read returns 0x56495441 ("VITA").
        poke_word(cached, 0x50535031u);
        poke_word(uncached, 0x56495441u);
        std::vector<std::uint8_t> q(13, 0);
        q[0] = 0;
        put_i32(q, 1, static_cast<std::int32_t>(0x50535032u));
        put_i32(q, 5, static_cast<std::int32_t>(cached));
        put_i32(q, 9, 4);
        send(c.id, rt::CheatQuery, q);
        poke_word(cached, 0u);
        poke_word(uncached, 0u);
        return;
    }
    if (seq == 0x50535032u && len == 4) {
        const auto val = static_cast<std::uint32_t>(get_i32(req, 13));
        if (val == 0x50535031u) {
            c.hello.os = "psp";
        } else if (val == 0x56495441u) {
            c.hello.os = (c.psp_adrenaline_hint || (c.psp_modinfo_checked && !c.psp_stock_load_addr))
                             ? "vita_adrenaline"
                             : "vita_livearea";
        } else {
            return;
        }
        if (c.account_id != 0) account_hw_os_[c.account_id] = c.hello.os;
        log("hw probe: conn " + std::to_string(c.id) + " (" + (c.name.empty() ? "unauth" : c.name) +
            ") detected as " + c.hello.os + " (dcache_probe=0x" +
            to_hex(std::span<const std::uint8_t>(req.data() + 13, 4)) + ", stock_base=" +
            (c.psp_stock_load_addr ? "1" : "0") + ", adr_hint=" + (c.psp_adrenaline_hint ? "1" : "0") + ")");
        if (c.world_id != 0) {
            if (const auto git = games_.find(c.world_id); git != games_.end())
                notify_discord_game_updated(git->second);
        }
        return;
    }
    if (seq == 0x48554400u && len == 4) {
        const auto hud_ptr = static_cast<std::uint32_t>(get_i32(req, 13));
        if (hud_ptr >= 0x00100000u && hud_ptr <= 0x01FF0000u && (hud_ptr & 3u) == 0u) {
            for (const auto& msg : c.pending_hud_messages) {
                const std::uint32_t slot_addr = hud_ptr + 0x100u + (c.hud_slot % 8u) * 0xA0u;
                ++c.hud_slot;
                std::vector<std::uint8_t> poke(8 + 0x9C, 0);
                put_i32(poke, 0, static_cast<std::int32_t>(slot_addr));
                put_i32(poke, 4, 0x9C);
                put_str(std::span<std::uint8_t>(poke).subspan(8, 0x80), 0, 0x80, msg);
                for (int i = 0; i < 4; ++i) put_i32(poke, 8 + 0x80 + i * 4, 0x3F800000);  // 1.0f RGBA
                poke[8 + 0x90] = 10;  // priority 10 (above any minPri)
                poke[8 + 0x91] = 1;   // active 1
                send(c.id, rt::MemoryPoke, poke);
            }
        }
        c.pending_hud_messages.clear();
        return;
    }
    if (len != 9) return;
    const auto world = seq;
    auto it = games_.find(world);
    if (it == games_.end() || it->second.host_conn != c.id) return;
    ServerGame& g = it->second;
    const bool mission_launched = (req[13 + 8] != 0);  // D_00572400 (mission launched, not D_005723F8 Ready)
    if (mission_launched && !g.in_progress) {
        g.in_progress = true;
        if (g.mission_started_at == 0) g.mission_started_at = clock_ ? clock_() : 0;
        g.world_status = kWorldClosed;
        log("game " + std::to_string(world) + ": host admission flags indicate mission started (in_progress=1)");
        notify_discord_game_updated(g);
    } else if (!mission_launched && !g.in_progress && static_cast<int>(g.players.size()) < g.max_players) {
        g.world_status = kWorldStaging;
    }
}

void OmegaServer::keep_stats(Conn& c, std::span<const std::uint8_t> blob, const char* source) {
    if (!accounts_.find(c.account_id)) return;
    if (c.game_id == "rcuya") {
        stats_.update_raw(c.account_id, blob, clock_ ? clock_() : 0);
        mark_stats_dirty();
        return;
    }
    if (!valid_stats(blob)) {
        log("stats: " + c.name + " " + source + " ignored (byte 0 is not version 0x0b)");
        return;
    }
    const AccountStatsRecord* before = stats_.find(c.account_id);
    const bool changed = !before || !std::equal(before->blob.begin(), before->blob.end(), blob.begin());
    const std::string change = before && changed ? describe_stats_change(before->blob, blob) : std::string();
    stats_.update(c.account_id, blob, clock_ ? clock_() : 0);
    if (auto it = games_.find(c.world_id); it != games_.end()) {
        GameResultPlayer& p = it->second.results[c.account_id];
        p.account = c.account_id;
        p.name = c.name;
        const bool had_entry = valid_stats(p.entry);
        if (!had_entry ||
            (std::string_view(source) == "AccountUpdateStats" &&
             decode_stats(p.entry).filter == kStatsFilterNone &&
             decode_stats(blob).filter != kStatsFilterNone)) {
            std::copy_n(blob.begin(), kStatsBlobSize, p.entry.begin());
        }
        std::copy_n(blob.begin(), kStatsBlobSize, p.final.begin());
        if (!it->second.in_progress && had_entry && std::string_view(source) == "PlayerReport" &&
            describe_stats_change(p.entry, p.final) != "no change") {
            it->second.in_progress = true;
            if (it->second.mission_started_at == 0) it->second.mission_started_at = clock_ ? clock_() : 0;
            notify_discord_game_updated(it->second);
        }
    }
    if (changed) {
        log("stats: " + c.name + " " + source + (before ? ": " + change : ": first record") + " -> " + describe_stats(blob));
    }
    mark_stats_dirty();
}

// A player enters a game (create / join): its record so far is the result's starting point.
void OmegaServer::enter_world_stats(ServerGame& g, const Conn& c) {
    GameResultPlayer& p = g.results[c.account_id];
    p.account = c.account_id;
    p.name = c.name;
    if (const AccountStatsRecord* s = stats_.find(c.account_id)) p.entry = p.final = s->blob;
}

void OmegaServer::mark_stats_dirty() {
    stats_dirty_ = true;
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (now >= stats_saved_at_ + 30) flush_stats();
}

void OmegaServer::flush_stats() {
    if (!stats_dirty_) return;
    try {
        stats_.save();
        stats_dirty_ = false;
        stats_saved_at_ = clock_ ? clock_() : 0;
    } catch (const std::exception& e) {
        log(std::string("stats: ") + e.what());
    }
}

void OmegaServer::flush_player_data() {
    flush_stores(true);
    flush_stats();
}

std::string OmegaServer::stats_command(const std::vector<std::string>& w) {
    std::ostringstream out;
    auto name_of = [&](std::uint32_t id) {
        const Account* a = accounts_.find(id);
        return a ? a->name : "#" + std::to_string(id);
    };
    if (w[0] == "stats") {
        if (w.size() >= 2) {
            const Account* a = resolve_admin_account(w[1]);
            if (!a) return "stats: no account '" + w[1] + "'";
            const AccountStatsRecord* s = stats_.find(a->id);
            if (!s) return a->name + ": no statistics record yet";
            out << a->name << " (id " << a->id << "): " << describe_stats(s->blob) << "\n  " << s->reports
                << " report(s), " << s->games << " finished game(s), updated " << s->updated;
            return out.str();
        }
        out << "statistics records: " << stats_.records().size();
        for (const auto& [id, s] : stats_.records())
            out << "\n  " << name_of(id) << ": " << describe_stats(s.blob) << " (" << s.games << " game(s))";
        return out.str();
    }
    std::size_t n = 10;
    if (w.size() >= 2) n = std::max<std::size_t>(1, std::strtoul(w[1].c_str(), nullptr, 10));
    const auto& all = stats_.results();
    out << "finished games: " << all.size();
    for (std::size_t i = all.size() > n ? all.size() - n : 0; i < all.size(); ++i) {
        const GameResult& g = all[i];
        out << "\n  world " << g.world << " '" << g.game_name << "' host " << name_of(g.host) << ", " << g.seconds
            << " s, ended " << g.ended << " (" << g.why << ")";
        for (const auto& p : g.players) out << "\n    " << p.name << ": " << describe_stats_change(p.entry, p.final);
    }
    return out.str();
}

std::uint64_t OmegaServer::login_locked(const std::string& name, std::uint32_t ip, std::uint64_t now) {
    if (config_.login_failures <= 0) return 0;
    std::uint64_t left = 0;
    for (const std::string& key : {name_key(name, ip), address_key(ip)}) {
        auto it = login_failures_.find(key);
        if (it == login_failures_.end()) continue;
        if (it->second.locked_until > now) left = std::max(left, it->second.locked_until - now);
        else if (it->second.locked_until || it->second.first + config_.login_window <= now) login_failures_.erase(it);
    }
    return left;
}

void OmegaServer::login_failed(const std::string& name, std::uint32_t ip, std::uint64_t now) {
    if (config_.login_failures <= 0) return;
    const std::pair<std::string, int> keys[] = {{name_key(name, ip), config_.login_failures},
                                                {address_key(ip), config_.login_failures * 4}};
    for (const auto& [key, limit] : keys) {
        Failures& f = login_failures_[key];
        if (f.count == 0 || f.first + config_.login_window <= now) f = Failures{0, now, 0};
        if (++f.count >= limit) {
            f.locked_until = now + config_.login_lockout;
            log("limit: " + std::to_string(f.count) + " failed logins for " + key + ", locked for " +
                std::to_string(config_.login_lockout) + " s");
        }
    }
}

void OmegaServer::on_create_game(Conn& c, std::span<const std::uint8_t> req) {
    if (refused_by_mod_policy(c, req, true)) return;
    auto r = response(req, msize::CreateGameResponse);
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
        send(c.id, mid::CreateGameResponse, r);
        return;
    }
    const std::int32_t req_app = get_i32(req, 0x28);
    const std::string gid = game_id_for_app(req_app != 0 ? req_app : c.app_id);
    if (games::is_psp_syphon(req_app)) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::CreateGameResponse, r);
        return;
    }
    if (const auto* gm = find_game_module(gid); gm && gm->status != "online" && !c.admin && !c.moderator) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::CreateGameResponse, r);
        send_notice(c, notice::Info, gm->name + " is currently under maintenance.");
        return;
    }
    leave_world(c);
    ServerGame g;
    g.world_id = allocate_world_id();
    g.channel_id = channel_of(c);
    g.location_id = location_of(c);
    g.app_id = get_i32(req, 0x28);
    g.game_name = get_str(req, 0x30, 64);  // 0x004524c0: the name argument at +0x30
    g.create_tail.assign(req.begin() + 0x70, req.begin() + 0x94);
    g.host_conn = c.id;
    g.host_account = c.account_id;
    g.host_ip = c.peer_ip;
    g.host_port = config_.default_game_port;
    g.players.push_back(c.account_id);
    g.player_slots[0] = c.account_id;
    g.max_players = config_.max_players;
    g.created = clock_ ? clock_() : 0;
    if (const auto fields = parse_game_name(g.game_name)) g.max_players = std::clamp(fields->a, 2, config_.max_players);
    c.world_id = g.world_id;
    games_[g.world_id] = g;
    enter_world_stats(games_[g.world_id], c);
    apply_sfos_region_fixes(c, true);
    put_i32(r, kStatusOffset, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(g.world_id));
    send(c.id, mid::CreateGameResponse, r);
    log("game " + std::to_string(g.world_id) + " created by " + c.name + ": '" + g.game_name + "'");
    broadcast_roster();
    notify_discord_game_created(games_[g.world_id]);
}

void OmegaServer::on_join_game(Conn& c, std::span<const std::uint8_t> req, bool host_confirmed) {
    if (refused_by_mod_policy(c, req, false)) return;
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x28));  // 0x0044e430: world id at +0x28
    auto r = response(req, msize::JoinGameResponse);
    auto it = games_.find(world);
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (it == games_.end()) code = status::GameNotFound;
    else if ((games::is_psp_syphon_game(c.game_id) || games::is_psp_syphon(it->second.app_id)) &&
             game_id_for_app(it->second.app_id) != c.game_id)
        code = status::GameNotFound;
    else if (it->second.world_status == kWorldClosed ||
             (c.world_id != world && static_cast<int>(it->second.players.size()) >= it->second.max_players))
        code = status::RequestDenied;
    else if (!it->second.password.empty() && get_str(req, 0x30, 32) != it->second.password)
        code = status::InvalidPassword;  // PORT-ONLY (132on2c): the GamePassword +0x30 the original leaves zero
    if (code != status::Success) {
        put_i32(r, kStatusOffset, code);
        send(c.id, mid::JoinGameResponse, r);
        log("join refused: " + c.name + " -> world " + std::to_string(world) + " status " + std::to_string(code) +
            (code == status::InvalidPassword ? " (wrong game password)" : ""));
        return;
    }
    ServerGame& g = it->second;
    if (games::is_psp_syphon_game(c.game_id)) {
        if (c.world_id != world) {
            leave_world(c);
            g.players.push_back(c.account_id);
            c.world_id = world;
            broadcast_roster();
        }
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, g.game_host_type);
        const std::uint16_t psp_dme_port =
            config_.advertised_sfco_dme_port ? config_.advertised_sfco_dme_port : config_.sfco_dme_port;
        if (psp_dme_port != 0) {
            put_connect_info(r, 0x20, config_.public_ip, psp_dme_port, world, c.session_key,
                             to_hex(random_bytes(8)));
            put_i32(r, 0x20, 3);  // NetConnectionTypeClientServerTCPAuxUDP
            put_i32(r, 0x24, kNetAddressTypeExternal);
            const std::uint16_t nat_port = nat_service_port(config_);
            if (nat_port) {
                put_i32(r, 0x3c, kNetAddressTypeNatService);
                put_str(r, 0x40, 16, config_.public_ip);
                put_i32(r, 0x50, nat_port);
            }
            std::copy(c.sfco_rsa_public_key.begin(), c.sfco_rsa_public_key.end(), r.begin() + 0x58);
        } else {
            put_i32(r, 0x54, static_cast<std::int32_t>(world));
        }
        send(c.id, mid::JoinGameResponse, r);
        return;
    }
    if (!host_confirmed && g.mgcl_conn && conns_.count(g.mgcl_conn) && c.world_id != world) {
        // 134on4 batch 3: an MGCL-hosted game asks its host first. MGCL JoinGame (class 3 entry 9, 0xb4: MessageID,
        // the joiner's ConnectInfo +0x18) reaches Callback_ServerJoinGame 0x004451b0, which answers entry 10 (0x68:
        // the MessageID, Confirmation +0x15: 0 when the game has room, func_003a6bb0). The joiner's 36 follows it.
        const std::string token = "j" + std::to_string(next_join_token_++);
        pending_joins_[token] = PendingJoin{c.id, world, std::vector<std::uint8_t>(req.begin(), req.end())};
        std::vector<std::uint8_t> ask(msize::MgclJoinGameRequest, 0);
        put_str(ask, 0, kMessageIdLength, token);
        const std::string req_ext_ip = req.size() >= msize::JoinGame ? get_str(req, 0x98, 16) : std::string{};
        const std::string req_int_ip = req.size() >= msize::JoinGame ? get_str(req, 0xb0, 16) : std::string{};
        const std::int32_t req_ext_port = req.size() >= msize::JoinGame ? get_i32(req, 0xa8) : 0;
        const std::int32_t req_int_port = req.size() >= msize::JoinGame ? get_i32(req, 0xc0) : 0;
        const std::string ext_ip =
            c.peer_ip ? ipv4_text(c.peer_ip) : (!req_ext_ip.empty() ? req_ext_ip : ipv4_text(c.peer_ip));
        const std::uint16_t ext_port =
            req_ext_port > 0 ? static_cast<std::uint16_t>(req_ext_port)
                             : (req_int_port > 0 ? static_cast<std::uint16_t>(req_int_port) : 0);
        const std::string int_ip =
            !req_int_ip.empty() && req_int_ip != "0.0.0.0" ? req_int_ip : ext_ip;
        const std::uint16_t int_port =
            req_int_port > 0 ? static_cast<std::uint16_t>(req_int_port) : ext_port;
        const bool same_lan_sockets = c.peer_ip != 0 && c.peer_ip == g.host_ip && int_ip == "192.0.2.100";
        const bool same_lan_net = c.peer_ip != 0 && c.peer_ip == g.host_ip &&
            (g.host_internal_ip.empty() || req_int_ip.empty() || req_int_ip == g.host_internal_ip || same_lan_sockets);
        const bool joiner_cgnat = detect_cgnat(
            c.peer_ip, c.account_id, req_ext_ip,
            req_ext_port > 0 ? static_cast<std::uint16_t>(req_ext_port) : 0, req_int_ip,
            req_int_port > 0 ? static_cast<std::uint16_t>(req_int_port) : 0);
        if (joiner_cgnat && c.account_id && !same_lan_net) cgnat_accounts_.insert(c.account_id);
        const bool region_allows_relay =
            config_.p2p_relay_mode == "always" || config_.p2p_relay_mode == "auto" ||
            (config_.p2p_relay_mode == "experimental" && g.location_id == kLocationExperimental);
        const bool want_relay = config_.p2p_relay_mode != "off" && region_allows_relay &&
            (config_.p2p_relay_mode == "always" || (!same_lan_net && (g.p2p_relayed || g.host_cgnat || joiner_cgnat)));
        std::string ask_ext_ip = same_lan_sockets ? int_ip : ext_ip;
        std::uint16_t ask_ext_port = same_lan_sockets ? 0 : ext_port;
        std::string ask_int_ip = int_ip;
        std::uint16_t ask_int_port = same_lan_sockets ? 0 : int_port;
        if (want_relay && g.host_account != 0 && c.account_id != 0) {
            const std::uint16_t h_rport = p2p_relay_.ensure_player(world, g.host_account, true, g.host_ip, g.host_port);
            const std::uint16_t j_rport = p2p_relay_.ensure_player(world, c.account_id, false, c.peer_ip, ext_port);
            if (h_rport != 0 && j_rport != 0) {
                g.p2p_relayed = true;
                const std::string relay_ip = config_.public_ip.empty() ? "127.0.0.1" : config_.public_ip;
                ask_ext_ip = relay_ip;
                ask_ext_port = j_rport;
                ask_int_ip = relay_ip;
                ask_int_port = j_rport;
                log("p2p relay: world " + std::to_string(world) + " CGNAT relay active for " + c.name +
                    " (joiner relay " + relay_ip + ":" + std::to_string(j_rport) + ", host relay " +
                    relay_ip + ":" + std::to_string(h_rport) + ")");
            }
        }
        put_connect_info(ask, 0x18, ask_ext_ip, ask_ext_port, world, c.session_key, to_hex(random_bytes(8)));
        put_i32(ask, 0x18, kNetConnectionTypePeerToPeerUdp);
        put_i32(ask, 0x1c, kNetAddressTypeExternal);
        put_i32(ask, 0x1c + 0x18, kNetAddressTypeInternal);
        put_str(ask, 0x1c + 0x1c, 16, ask_int_ip);
        put_i32(ask, 0x1c + 0x2c, ask_int_port);
        if (req.size() >= msize::JoinGame)
            std::copy_n(req.begin() + 0x54, 0x40, ask.begin() + 0x50);
        send(g.mgcl_conn, mid::MgclJoinGameRequest, ask);
        log("join: " + c.name + " -> world " + std::to_string(world) + " asked of its host (MGCL JoinGame " + token +
            ", ext " + ext_ip + ":" + std::to_string(ext_port) + ", int " + int_ip + ":" + std::to_string(int_port) + ")");
        return;
    }
    const bool newly_joined = c.world_id != world;
    if (newly_joined) {
        leave_world(c);
        // 132on2g (PORT-ONLY store): each pair now in the game has played together (the recent players).
        const std::uint64_t now = clock_ ? clock_() : 0;
        for (const std::uint32_t other : g.players) {
            social_.played_with(c.account_id, other, world, now);
            social_.played_with(other, c.account_id, world, now);
        }
        social_dirty_ = true;  // written by tick() (132on2h)
        g.players.push_back(c.account_id);
        bool placed = false;
        for (std::uint32_t& slot_acc : g.player_slots) {
            if (slot_acc == c.account_id) { placed = true; break; }
        }
        if (!placed) {
            for (std::uint32_t& slot_acc : g.player_slots) {
                if (slot_acc == 0) { slot_acc = c.account_id; break; }
            }
        }
        c.world_id = world;
        enter_world_stats(g, c);
        apply_sfos_region_fixes(c, true);
        if (game_id_for_app(g.app_id) == "sfos") push_ps2_chat_overlay(c, g.app_id, g.overlay_lines);
    }
    if (game_id_for_app(g.app_id) == "rcuya") {
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, g.game_host_type ? g.game_host_type : 3);
        const std::uint16_t dme_port =
            config_.advertised_uya_dme_port ? config_.advertised_uya_dme_port
                                            : (config_.uya_dme_port ? config_.uya_dme_port : 10073);
        put_connect_info(r, 0x20, config_.public_ip, dme_port, g.world_id, c.session_key, c.session_key);
        put_i32(r, 0x20, 3);  // NetConnectionTypeClientServerTCPAuxUDP
        put_i32(r, 0x24, kNetAddressTypeExternal);
        const std::uint16_t nat_port = nat_service_port(config_);
        if (nat_port) {
            put_i32(r, 0x3c, kNetAddressTypeNatService);
            put_str(r, 0x40, 16, config_.public_ip);
            put_i32(r, 0x50, nat_port);
        }
        std::copy(config_.uya_rsa_public_key.begin(), config_.uya_rsa_public_key.end(), r.begin() + 0x58);
        send(c.id, mid::JoinGameResponse, r);
        log("join (UYA): " + c.name + " -> world " + std::to_string(world) + " DME " + config_.public_ip + ":" +
            std::to_string(dme_port));
        broadcast_roster();
        if (newly_joined) notify_discord_game_updated(g);
        return;
    }
    // The host-address hand-off: 0x0044e280 copies +0x20.. (0x27 words) to lobby+0x1c50, which 0x0044e430 passes to
    // the game's net connect 0x0042a960.
    const std::uint16_t host_relay_port = g.p2p_relayed ? p2p_relay_.player_port(g.world_id, g.host_account) : 0;
    const std::string connect_host_ip =
        host_relay_port != 0 ? (config_.public_ip.empty() ? "127.0.0.1" : config_.public_ip) : ipv4_text(g.host_ip);
    const std::uint16_t connect_host_port = host_relay_port != 0 ? host_relay_port : g.host_port;
    put_i32(r, kStatusOffset, status::Success);
    put_i32(r, 0x1c, kGameHostPeerToPeer);
    put_connect_info(r, 0x20, connect_host_ip, connect_host_port, g.world_id, c.session_key, to_hex(random_bytes(8)));
    // 134x1 (research/ORIGINAL_P2P_WIRE.md): a game an original client hosts (through MGCL) runs the original in-level
    // wire (rt_udp + rt_p2p), so a port joiner gets the same Type 2 ConnectInfo: the port client reads the Type to
    // pick its transport (OriginalTransport instead of LanTransport).
    // 134x2 (section 7, one wire per game): so does a game whose port host negotiated cap::OriginalWire (it hosts on
    // the original wire). Other port hosts' port joiners keep Type 1 (LanTransport).
    const auto host_it = conns_.find(g.host_conn);
    const bool host_original_wire = host_it != conns_.end() && host_it->second.has(cap::OriginalWire);
    if (c.kind == ClientKind::Original && g.mgcl_conn == 0 && !host_original_wire)
        log("join: " + c.name + " is an original client and world " + std::to_string(world) +
            "'s port host does not speak the original wire (no cap::OriginalWire): its in-level join will fail");
    if (c.kind == ClientKind::Original || g.mgcl_conn != 0 || host_original_wire) {
        // 134on8: the PS2 joiner's net connect goes by the ConnectInfo's Type (+0x20): NetIConnect 0x002e0118 sends
        // 1 / 3 / 4 to NetConnect_ClientServerTCP and 2 to NetConnect_PeerToPeerUDP 0x002e0760, which needs Type 2 and
        // takes the address typed 2 (internal) and the one typed 1 (external), a zero port becoming the DME port 3658.
        // The game is hosted peer to peer (+0x1c 2), so: Type 2, {1 external, 2 internal}, both the host's address as
        // the server saw it with the port its ServerAuthentication named (the NAT-resolved one). The port's own client
        // reads only the second address's text and port (read_connect_info), so it keeps Type 1.
        put_i32(r, 0x20, kNetConnectionTypePeerToPeerUdp);
        put_i32(r, 0x24, kNetAddressTypeExternal);
        put_i32(r, 0x24 + 0x18, kNetAddressTypeInternal);
        if (host_relay_port != 0) {
            put_str(r, 0x40, 16, connect_host_ip);
            put_i32(r, 0x50, connect_host_port);
        } else if (!g.host_internal_ip.empty()) {
            const std::uint16_t h_int_port = g.host_internal_port ? g.host_internal_port : g.host_port;
            put_str(r, 0x40, 16, g.host_internal_ip);
            put_i32(r, 0x50, h_int_port);
        }
        std::copy(g.host_rsa_key.begin(), g.host_rsa_key.end(), r.begin() + 0x58);
    }
    // PORT-ONLY (132on2e): the host's relay address, before the response the joiner's hand-off acts on.
    if (relay_ && c.has(cap::Relay) && relay_->virtual_ip(c.id)) {
        if (const auto host_vip = relay_->virtual_ip(g.host_conn)) {
            send_ext(c, cap::Relay, ext::RelayPeer, encode_relay_peer(RelayPeer{world, *host_vip, relay::kVirtualPort}));
            log("relay: " + c.name + " may reach world " + std::to_string(world) + "'s host at " +
                relay_vip_text(*host_vip) + ":" + std::to_string(relay::kVirtualPort));
        }
    }
    send(c.id, mid::JoinGameResponse, r);
    if (!g.p2p_relayed && c.account_id != 0) last_p2p_join_at_[c.account_id] = clock_ ? clock_() : 0;
    log("join: " + c.name + " -> world " + std::to_string(world) + " host " + connect_host_ip + ":" +
        std::to_string(connect_host_port) + (host_relay_port != 0 ? " (p2p relay)" : ""));
    broadcast_roster();
    if (newly_joined) notify_discord_game_updated(g);
}

void OmegaServer::on_game_list(Conn& c, std::span<const std::uint8_t> req) {
    const bool psp_syphon = games::is_psp_syphon_game(c.game_id);
    const bool has_region = c.location_id != 0 || (c.account_id != 0 && account_location_.count(c.account_id) != 0);
    const std::int32_t req_location = location_of(c);
    auto match_filter = [&](const ServerGame& g, const Conn::SfcoGameFilter& flt) {
        if (!flt.active) return true;
        std::int32_t candidate = 0;
        bool known_field = true;
        if (flt.field >= 1 && flt.field <= 8) {
            candidate = g.generic_fields[static_cast<std::size_t>(flt.field - 1)];
        } else if (flt.field == 9) {
            candidate = g.skill_level;
        } else if (flt.field == 10) {
            const std::uint32_t gch = g.channel_id ? g.channel_id : channel_of(c);
            candidate = static_cast<std::int32_t>(gch);
        } else {
            known_field = false;
        }
        if (!known_field) return true;
        const std::uint32_t m = flt.mask ? flt.mask : 0xFFFFFFFFu;
        const std::uint32_t lhs = static_cast<std::uint32_t>(candidate) & m;
        const std::uint32_t rhs = static_cast<std::uint32_t>(flt.value) & m;
        switch (flt.op) {
        case 2: return lhs == rhs;
        case 3: return lhs != rhs;
        case 4: return candidate < flt.value;
        case 5: return candidate > flt.value;
        case 6: return candidate <= flt.value;
        case 7: return candidate >= flt.value;
        default: return true;
        }
    };
    std::size_t skip = 0;
    std::size_t limit = games_.size() + 1;
    if (psp_syphon && req.size() >= msize::GameList) {
        // MediusGameListRequest (0x30B): +0x28 i32 ApplicationID, +0x2c u16 PageStart, +0x2e u16 PageSize.
        ExtReader page(req.subspan(0x2c));
        const std::uint16_t req_start = page.u16();
        const std::uint16_t req_page = page.u16();
        limit = req_page > 0 ? static_cast<std::size_t>(req_page) : 50u;
        if (req_start > 1) skip = static_cast<std::size_t>(req_start - 1) * limit;
    }
    std::vector<const ServerGame*> open;
    for (const auto& [id, g] : games_) {
        if (open.size() == limit) break;
        if (g.world_status == kWorldClosed || g.players.empty()) continue;
        if (psp_syphon) {
            if (game_id_for_app(g.app_id) != c.game_id) continue;
            bool ok = true;
            if (!c.sfco_game_filters.empty()) {
                for (const auto& [fid, flt] : c.sfco_game_filters) {
                    (void)fid;
                    if (!match_filter(g, flt)) {
                        ok = false;
                        break;
                    }
                }
            } else if (c.sfco_game_filter.active) {
                ok = match_filter(g, c.sfco_game_filter);
            }
            if (!ok) continue;
            if (skip) {
                --skip;
                continue;
            }
            open.push_back(&g);
        } else if (!games::is_psp_syphon(g.app_id) && (!has_region || g.location_id == req_location)) {
            open.push_back(&g);
        }
    }
    if (open.empty()) {
        auto r = response(req, msize::GameListResponse);
        put_i32(r, kStatusOffset, psp_syphon ? kMediusNoResult : status::NoResult);  // 0x00447790 skips the row, then sees EndOfList
        r[0x6c] = 1;
        send(c.id, mid::GameListResponse, r);
        return;
    }
    const bool sfdm_trailing_eol = (c.game_id == "sfdm");
    for (std::size_t i = 0; i < open.size(); ++i) {
        const ServerGame& g = *open[i];
        auto r = response(req, msize::GameListResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(g.world_id));  // 0x00447790 copies +0x1c to the entry
        put_str(r, 0x20, 64, g.game_name);                       // parsed with "%32s\t%d\t%d\t%d\t%d"
        // Checkpoint 132on2b: 00447790 copies +60 (WorldStatus) to the row's +30 and +68 (PlayerCount) to +34.
        put_i32(r, 0x60, g.world_status);
        put_i32(r, 0x64, psp_syphon ? (g.game_host_type ? g.game_host_type : 4) : kGameHostPeerToPeer);
        put_i32(r, 0x68, static_cast<std::int32_t>(g.players.size()));
        r[0x6c] = (!sfdm_trailing_eol && i + 1 == open.size()) ? 1 : 0;  // EndOfList (lb +0x6c)
        send(c.id, mid::GameListResponse, r);
    }
    if (sfdm_trailing_eol) {
        // Dark Mirror swSessionMLS::onGetGameList (0x00492dfc..0x00492fa0) dispatches nLobbyEvent::GetGameList on
        // EndOfList != 0 before inserting the current packet into its map, and skips insertion when PlayerCount <= 0.
        auto r = response(req, msize::GameListResponse);
        put_i32(r, kStatusOffset, status::Success);
        r[0x6c] = 1;
        send(c.id, mid::GameListResponse, r);
    }
}

void OmegaServer::on_game_info(Conn& c, std::span<const std::uint8_t> req, bool ext_game_info) {
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const bool psp_syphon = games::is_psp_syphon_game(c.game_id);
    const bool use_ext = psp_syphon && ext_game_info;
    auto r = response(req, use_ext ? 0x1a0 : msize::GameInfoResponse);
    auto it = games_.find(world);
    if (it == games_.end() ||
        (psp_syphon ? (game_id_for_app(it->second.app_id) != c.game_id) : games::is_psp_syphon(it->second.app_id))) {
        put_i32(r, kStatusOffset, status::GameNotFound);
    } else if (psp_syphon || game_id_for_app(it->second.app_id) == "rcuya") {
        const ServerGame& g = it->second;
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, g.app_id);
        put_i32(r, 0x20, g.min_players);
        put_i32(r, 0x24, g.max_players);
        put_i32(r, 0x28, g.game_level);
        put_i32(r, 0x2c, g.skill_level);
        put_i32(r, 0x30, static_cast<std::int32_t>(g.players.size()));
        for (std::size_t i = 0; i < g.game_stats.size() && i < 0x100; ++i) r[0x34 + i] = g.game_stats[i];
        std::memcpy(r.data() + 0x134, g.game_name.data(), std::min<std::size_t>(64, g.game_name.size()));
        put_i32(r, 0x174, g.rules_set);
        const std::size_t count = use_ext ? 8 : 3;
        for (std::size_t i = 0; i < count; ++i) put_i32(r, 0x178 + i * 4, g.generic_fields[i]);
        put_i32(r, 0x178 + count * 4, g.world_status);
        put_i32(r, 0x17c + count * 4, g.game_host_type ? g.game_host_type : 3);
    } else {
        const ServerGame& g = it->second;
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x20, 1);
        put_i32(r, 0x24, g.max_players);                                  // 0x00446b40 passes +0x24
        put_i32(r, 0x30, static_cast<std::int32_t>(g.players.size()));    // and +0x30
        // 134on4 batch 3: an MGCL host's own GameStats (CreateGameOnMe +0x55, SFOLobby_CreateGame's 00585e70: the
        // creator, the mission, the world, the rules), as the original's server echoed them; the derived words below
        // carry the same values.
        for (std::size_t i = 0; i < g.game_stats.size() && i < 0x100; ++i) r[0x34 + i] = g.game_stats[i];
        // +0x34.. is GameStats (256 bytes). Checkpoint 132on2b: JOINMIS's join 0033e5b0 reads +0x34 (the creator's id,
        // the name's 5th field) and +0x38 (the mission, its 3rd); PORT-ONLY: omega_server derives these GameStats from
        // the game name 0044e960 sent (the original's server echoed the creator's own GameStats).
        if (const auto fields = parse_game_name(g.game_name)) {
            put_i32(r, 0x34, fields->d);
            put_i32(r, 0x38, fields->b);
            put_i32(r, 0x40, fields->c);  // 132on2i: GameStats +c, the filter (0044edc0 caches it; 0044eff0's +44)
        }
        // 132on2i: GameStats +10, the game's seconds (0044eff0's +3c), from the host's last WorldReport's GameStats
        // (00585e70 +10, 004446e0). Its other words stay derived: the port's GameStats +8 is not the world.
        if (g.world_report && g.world_report->game_stats.size() >= 0x14)
            put_i32(r, 0x44, get_i32(g.world_report->game_stats, 0x10));
        put_i32(r, 0x3c, static_cast<std::int32_t>(g.world_id));          // +0x3c: matched against the list's world ids
        put_str(r, 0x134, 64, g.game_name);
        put_i32(r, 0x184, g.world_status);                                // +0x184: the world status
        put_i32(r, 0x188, kGameHostPeerToPeer);
    }
    send(c.id, use_ext ? mid::sfco::GameInfoResponse : mid::GameInfoResponse, r);
}

// 0046cef8 / 00447c70 read ChatFwdMessage as +18 the sender's id, +1c its name [32], +3c the type (1 private) and
// +40 the text [64] (132on2c: the layout was +1c type / +20 name before). Nobody gets their own message back: the
// sender's echo is its TextFilter response (00447bb0).
void OmegaServer::on_chat(Conn& c, std::span<const std::uint8_t> req) {
    if (!c.account_id) return;
    if (!chat_allowed(c, clock_ ? clock_() : 0)) return;  // 132on2h anti-abuse
    const std::int32_t type = get_i32(req, 0x28);  // 0x00451050: 1 when a target is given (whisper), else 0
    const std::int32_t target = get_i32(req, 0x2c);
    const std::string text = get_str(req, 0x30, 64);
    if (type == 2 && c.world_id != 0) {
        log("chat match (usb-kbd) " + c.name + " [world " + std::to_string(c.world_id) + "]: " + text);
        send_match_chat(c.world_id, c.name, text);
        return;
    }
    std::vector<std::uint8_t> fwd(msize::ChatFwdMessage, 0);
    put_str(fwd, 0, kMessageIdLength, get_str(req, 0, kMessageIdLength));
    put_i32(fwd, 0x18, static_cast<std::int32_t>(c.account_id));
    put_str(fwd, 0x1c, 32, c.name);
    put_i32(fwd, 0x3c, type);
    put_str(fwd, 0x40, 64, text);
    // 132on2g: the chat filter, per receiver (its own choice, ext::ChatFilter, else the server's chat_filter).
    std::vector<std::uint8_t> filtered;
    log("chat " + std::string(type ? "whisper" : "lobby") + " " + c.name +
        (type ? " -> " + std::to_string(target) : std::string()) + ": " + text);
    // 134on4 batch 2: an original sender's room chat stays in its lobby channel (the Medius channel it joined,
    // ONLINE.md §8.6); port sessions have no channels and stay in the one lobby, which every channel shares
    // (PORT-ONLY mixing rule).
    const std::uint32_t room = channel_of(c);
    auto in_room = [&](const Conn& other) {
        if (c.retail_flow() && room && other.retail_flow()) return channel_of(other) == room;
        return other.in_channel || other.world_id == c.world_id;
    };
    for (auto& [id, other] : conns_) {
        if (!other.account_id || id == c.id) continue;
        if (type != 0 ? static_cast<std::int32_t>(other.account_id) == target : in_room(other)) {
            if (filter_for(other) && chat_filter_.changes(text)) {
                if (filtered.empty()) {
                    filtered = fwd;
                    put_str(filtered, 0x40, 64, chat_filter_.apply(text));
                }
                send(id, mid::ChatFwdMessage, filtered);
            } else {
                send(id, mid::ChatFwdMessage, fwd);
            }
        }
    }
}

// 00451050's TextFilter: the text comes back (132on2g: through the chat filter when the sender has it on, the
// original's server-side TextFilter) with status +58 0, the MessageID (the target's id as text) echoed: 00447bb0 adds
// it to the sender's own room chat.
void OmegaServer::on_text_filter(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::TextFilterResponse);
    const std::string text = get_str(req, 0x2c, 64);
    put_str(r, 0x15, 64, filter_for(c) ? chat_filter_.apply(text) : text);
    put_i32(r, 0x58, c.account_id ? status::Success : status::WMError);
    send(c.id, mid::TextFilterResponse, r);
}

// 004516e0's PlayerList (the room's world +18; omega_server has no rooms): one response per logged-in player, as
// 00447a30 reads them: +18 status, +1c the account id, +20 its name [32], +40 its Medius player status (2 in the
// chat world, 3 in a game world: 00447a30 lists 2 as kind 2, the kind 002ac470 lets the Chat button pick, and 3 as
// kind 1) and +cc EndOfList on the last. No badge here: the platforms reach port clients only
// through ext::Roster.
void OmegaServer::on_player_list(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<const Conn*> players;
    // 134on4 batch 2: an original client asks for its channel (+0x18 = lobby +0x1eac, set by SFOLobby_JoinChannel):
    // the players in that channel, plus the port sessions (the one lobby, PORT-ONLY mixing rule).
    const std::uint32_t room = c.retail_flow() ? static_cast<std::uint32_t>(get_i32(req, 0x18)) : 0;
    if (c.account_id)
        for (const auto& [id, other] : conns_)
            if (other.account_id && (!room || !other.retail_flow() || channel_of(other) == room))
                players.push_back(&other);
    if (players.empty()) {
        auto r = response(req, msize::PlayerListResponse);
        put_i32(r, kStatusOffset, status::NoResult);
        r[0xcc] = 1;
        send(c.id, mid::PlayerListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < players.size(); ++i) {
        auto r = response(req, msize::PlayerListResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(players[i]->account_id));
        put_str(r, 0x20, 32, players[i]->name);
        put_i32(r, 0x40, players[i]->world_id ? 3 : 2);
        r[0xcc] = i + 1 == players.size() ? 1 : 0;
        send(c.id, mid::PlayerListResponse, r);
    }
}

// ---- Checkpoint 132on2g: the contact list (SFOLobby_Contact.cc, ONLINE.md §3.7) ----------------------------------

void OmegaServer::save_social() {
    social_dirty_ = false;
    try {
        social_.save();
    } catch (const std::exception& e) {
        log(std::string("social: ") + e.what());
    }
}

void OmegaServer::flush_stores(bool now_anyway) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (!now_anyway && now == stores_flushed_at_) return;
    if (accounts_dirty_) {
        accounts_dirty_ = false;
        stores_flushed_at_ = now;
        try {
            accounts_.save();
        } catch (const std::exception& e) {
            log(std::string("accounts: ") + e.what());
        }
    }
    if (social_dirty_) {
        stores_flushed_at_ = now;
        save_social();
    }
}

bool OmegaServer::filter_for(const Conn& c) const {
    if (c.kind == ClientKind::Original || !c.chat_filter) return config_.chat_filter;
    return *c.chat_filter;
}

// 133on1: a session without cap::Notices (an original client) gets the server's line as the original server sent its
// own: an RT system message "<SFO_ServerMessage>text" (0x00445f90: NETMESS type 10 from the system). 0x00445f90 drops
// a text of 0x80 bytes or more, so the line is cut to fit.
void OmegaServer::server_message(const Conn& c, std::uint32_t code, const std::string& text) {
    if (c.has(cap::Notices)) {
        send_notice(c, code, text);
        return;
    }
    if (!c.account_id) return;
    const std::string tag = sysmsg::tag(sysmsg::ServerMessage);
    send_system_message(c, 0, sysmsg::compose(sysmsg::ServerMessage, {text.substr(0, 0x7f - tag.size())}));
}

namespace {

std::array<float, 4> parse_hex_rgba(std::string_view hex, std::array<float, 4> fallback) {
    if (!hex.empty() && hex.front() == '#') hex.remove_prefix(1);
    if (hex.size() != 6) return fallback;
    auto nib = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    int vals[3]{};
    for (int i = 0; i < 3; ++i) {
        const int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return fallback;
        vals[i] = (hi << 4) | lo;
    }
    return {static_cast<float>(vals[0]) / 255.0f,
            static_cast<float>(vals[1]) / 255.0f,
            static_cast<float>(vals[2]) / 255.0f, 1.0f};
}

std::uint32_t float_bits(float v) {
    std::uint32_t u = 0;
    std::memcpy(&u, &v, sizeof(u));
    return u;
}

}  // namespace

void OmegaServer::push_ps2_chat_overlay(Conn& c, std::int32_t app_id,
                                        const std::vector<ServerGame::OverlayLine>& lines) {
    if (c.kind != ClientKind::Original) return;
    if (app_id == 0) app_id = c.app_id;
    const bool is_pal = (app_id == 10414);
    const bool is_kor = (app_id == 10794);
    const std::uint32_t cr_fn = is_pal ? 0x00437690u : (is_kor ? 0x0043C430u : 0x00415BB0u);
    const std::uint32_t fd_fn = is_pal ? 0x0038C100u : (is_kor ? 0x0038EB10u : 0x0036A300u);
    const std::uint32_t jal_cr = 0x0C000000u | ((cr_fn >> 2) & 0x03FFFFFFu);
    const std::uint32_t jal_fd = 0x0C000000u | ((fd_fn >> 2) & 0x03FFFFFFu);
    const std::uint32_t lui_gs = (is_pal || is_kor) ? 0x3C02004Fu : 0x3C020050u;
    const std::uint32_t lbu_gs = is_pal ? 0x90421C14u : (is_kor ? 0x90427A14u : 0x9042FBA0u);
    const std::uint32_t lui_gm = is_pal ? 0x3C020058u : (is_kor ? 0x3C020059u : 0x3C020057u);
    const std::uint32_t lw_gm  = is_pal ? 0x8C42D218u : (is_kor ? 0x8C42F6C8u : 0x8C421FB8u);
    const std::uint32_t lui_dm   = is_kor ? 0x3C020055u : 0x3C020054u;
    const std::uint32_t lw_dm    = is_pal ? 0x8C504400u : (is_kor ? 0x8C500F20u : 0x8C5092D0u);
    const std::uint32_t sw_dm    = is_pal ? 0xAC504400u : (is_kor ? 0xAC500F20u : 0xAC5092D0u);
    const std::uint32_t lui_gv   = is_kor ? 0x3C050055u : 0x3C050054u;
    const std::uint32_t addiu_gv = is_pal ? 0x24A53320u : (is_kor ? 0x24A5FE40u : 0x24A581F0u);
    const std::uint32_t lw_c60   = is_pal ? 0x8C463D90u : (is_kor ? 0x8C4608B0u : 0x8C468C60u);
    const std::uint32_t lw_m64   = is_pal ? 0x8C433D94u : (is_kor ? 0x8C4308B4u : 0x8C438C64u);
    const std::uint32_t sb_m68   = is_pal ? 0xA0483D98u : (is_kor ? 0xA04808B8u : 0xA0488C68u);

    const std::uint32_t code_words[110] = {
        0x27BDFFC0u, 0xFFBF0000u, 0xFFB00008u, 0xFFB10010u, 0xFFB20018u, 0xFFB30020u, 0xFFB40028u,
        jal_cr,      0x00000000u,
        // Check g_GameState: 18 (Loadout -> $s4 = +36 Y offset), 15/19 (In-Game -> $s4 = 0), else close & return:
        lui_gs,      lbu_gs,
        0x24030012u, 0x1043000Bu, 0x24140024u,
        0x2403000Fu, 0x10430008u, 0x24140000u,
        0x24030013u, 0x10430005u, 0x24140000u,
        0x3C02000Du, 0x34421600u, 0x1000004Fu, 0xAC400000u,
        // .Lstate_ok (24):
        lui_gm,      lw_gm,       0x1040004Bu, 0x00000000u,
        0x8C510010u, 0x12200048u, 0x00000000u,
        lui_dm,      lw_dm,       lui_gv,      addiu_gv,    lw_c60,
        0x00062100u, 0x00862021u, 0x00042100u, 0x00A42021u,
        0x3C033F80u, 0x24080001u, 0xAC8002E0u, 0xAC8302E8u, 0xA08802F6u, 0xA08802F4u,
        lw_m64,      0x00032180u, 0x00A42021u, 0x24830A80u,
        0xF8600030u, 0x48240000u, 0x708023A9u, 0x7C640010u, 0x700427A9u, 0x7C640020u, 0x708023A9u, 0x7C640000u,
        sb_m68,
        // 5 slots at 0x000D1300: 0..3 = active chat lines, 4 (0x000D1600) = live USB keyboard "CHAT> ... |" prompt:
        0x3C12000Du, 0x36521300u, 0x24130005u,
        // .Lloop (62):
        0x8E420000u, 0x18400020u, 0x00000000u, 0x2442FFFFu, 0xAE420000u,
        // Smooth fade-out over the last 40 frames (alpha = frames_left * 0.025f):
        0x3C0B3F80u, 0x28480028u, 0x11000008u, 0x00000000u,
        0x44821000u, 0x468010A0u, 0x3C083CCCu, 0x3508CCCDu,
        0x44881800u, 0x46031082u, 0x440B1000u,
        // .Lalpha_done (78):
        0xAE4B001Cu,
        0x8E480020u, 0x8E490024u, 0x8E4A0028u,
        0xAE280030u, 0xAE290034u, 0xAE2A0038u, 0xAE2B003Cu,
        0x0220202Du, 0x26450030u, 0x26460010u, 0x8E470008u,
        0x8E480004u, 0x01144021u,
        0x3C023A83u, 0x3442126Fu, jal_fd,      0x44826000u,
        // .Lnext (96):
        0x265200C0u, 0x2673FFFFu, 0x1660FFDBu, 0x00000000u,
        // Restore g_DrawMode (100):
        lui_dm,      sw_dm,
        // .Lret (102):
        0xDFBF0000u, 0xDFB00008u, 0xDFB10010u, 0xDFB20018u, 0xDFB30020u, 0xDFB40028u, 0x03E00008u, 0x27BD0040u,
    };

    std::vector<std::uint8_t> code_poke(8 + sizeof(code_words), 0);
    put_i32(code_poke, 0, static_cast<std::int32_t>(0x000D1000u));
    put_i32(code_poke, 4, static_cast<std::int32_t>(sizeof(code_words)));
    for (std::size_t i = 0; i < 110; ++i)
        put_i32(code_poke, 8 + i * 4, static_cast<std::int32_t>(code_words[i]));
    send(c.id, rt::MemoryPoke, code_poke);

    const std::uint64_t now = clock_ ? clock_() : 0;
    for (std::size_t i = 0; i < 4; ++i) {
        std::vector<std::uint8_t> slot_poke(8 + 0xC0, 0);
        put_i32(slot_poke, 0, static_cast<std::int32_t>(0x000D1300u + i * 0xC0u));
        put_i32(slot_poke, 4, 0xC0);
        if (i < lines.size()) {
            const auto& ln = lines[i];
            const std::uint64_t age = (now > ln.sent_at && ln.sent_at > 0) ? (now - ln.sent_at) : 0;
            const int frames_left = age < 9 ? static_cast<int>((9 - age) * 40) : 0;
            put_i32(slot_poke, 8 + 0x00, frames_left);
            put_i32(slot_poke, 8 + 0x04, -152 + static_cast<int>(i) * 18);  // bottom-left, scrolling up (+36 in Loadout)
            put_i32(slot_poke, 8 + 0x08, -280);
            for (int k = 0; k < 4; ++k) {
                put_i32(slot_poke, 8 + 0x10 + k * 4, static_cast<std::int32_t>(float_bits(ln.name_col[k])));
                put_i32(slot_poke, 8 + 0x20 + k * 4, static_cast<std::int32_t>(float_bits(ln.text_col[k])));
            }
            put_str(std::span<std::uint8_t>(slot_poke).subspan(8 + 0x30, 0x90), 0, 0x90, ln.text);
        }
        send(c.id, rt::MemoryPoke, slot_poke);
    }

    const std::array<std::uint32_t, 4> vt_slots = is_pal
        ? std::array<std::uint32_t, 4>{0x004E86BCu, 0x004E95CCu, 0x004E963Cu, 0x004E96ACu}
        : (is_kor ? std::array<std::uint32_t, 4>{0x004EE53Cu, 0x004EF40Cu, 0x004EF47Cu, 0x004EF4ECu}
                  : std::array<std::uint32_t, 4>{0x004E092Cu, 0x004E199Cu, 0x004E1A0Cu, 0x004E1A7Cu});
    for (std::uint32_t vt_slot : vt_slots) {
        std::vector<std::uint8_t> vt_poke(12, 0);
        put_i32(vt_poke, 0, static_cast<std::int32_t>(vt_slot));
        put_i32(vt_poke, 4, 4);
        put_i32(vt_poke, 8, static_cast<std::int32_t>(0x000D1000u));
        send(c.id, rt::MemoryPoke, vt_poke);
    }

    // Install USB keyboard in-game chat handler (Y to open "CHAT> |", Enter to send via MediusSendChatMessage,
    // Backspace to edit, Esc to close) once per match so incoming messages never overwrite an open typing buffer:
    if (c.world_id != 0 && c.chat_kbd_init_world != c.world_id) {
        c.chat_kbd_init_world = c.world_id;
        std::vector<std::uint8_t> prompt_poke(8 + 0x170, 0);
        put_i32(prompt_poke, 0, static_cast<std::int32_t>(0x000D1600u));
        put_i32(prompt_poke, 4, 0x170);
        put_i32(prompt_poke, 8 + 0x00, 0);     // frames_left (0 = closed, >0 = open)
        put_i32(prompt_poke, 8 + 0x04, -170);  // y (-170 in-game, -134 in Loadout)
        put_i32(prompt_poke, 8 + 0x08, -280);  // x
        put_i32(prompt_poke, 8 + 0x0C, 0);     // chat_len
        const float prompt_col[4] = {0.50f, 0.90f, 0.50f, 1.0f};
        const float input_col[4]  = {1.00f, 1.00f, 1.00f, 1.0f};
        for (int k = 0; k < 4; ++k) {
            put_i32(prompt_poke, 8 + 0x10 + k * 4, static_cast<std::int32_t>(float_bits(prompt_col[k])));
            put_i32(prompt_poke, 8 + 0x20 + k * 4, static_cast<std::int32_t>(float_bits(input_col[k])));
        }
        put_str(std::span<std::uint8_t>(prompt_poke).subspan(8 + 0x30, 0x90), 0, 0x90, "CHAT> \x12|");
        // MediusSendChatMessage packet template at 0x000D1700 (+0x100):
        put_i32(prompt_poke, 8 + 0x100, 0x31);  // messageId "1"
        put_i32(prompt_poke, 8 + 0x128, 2);     // type = 2 (in-match USB keyboard chat)
        send(c.id, rt::MemoryPoke, prompt_poke);

        const std::uint32_t lui_gs_t0 = (is_pal || is_kor) ? 0x3C08004Fu : 0x3C080050u;
        const std::uint32_t lbu_gs_t0 = is_pal ? 0x91081C14u : (is_kor ? 0x91087A14u : 0x9108FBA0u);
        const std::uint32_t kbd_ret   = is_pal ? 0x00175D58u : (is_kor ? 0x00175E78u : 0x001655F8u);
        const std::uint32_t send_fn   = is_pal ? 0x0035BD38u : (is_kor ? 0x0035DF48u : 0x0046A378u);
        const std::uint32_t j_ret     = 0x08000000u | ((kbd_ret >> 2) & 0x03FFFFFFu);
        const std::uint32_t jal_send  = 0x0C000000u | ((send_fn >> 2) & 0x03FFFFFFu);
        const std::uint32_t kbd_words[82] = {
            lui_gs_t0,   lbu_gs_t0,   0x3C09000Du, 0x35291600u,
            0x240A000Fu, 0x110A0006u, 0x240A0012u, 0x110A0004u, 0x00000000u,
            // .Lclose (9):
            0xAD200000u, j_ret,       0xAD20000Cu,
            // .Lstate_ok (12):
            0x8D2A0000u, 0x1D40000Bu, 0x346B0020u, 0x240C0079u,
            0x156C003Fu, 0x3C0A3FFFu, 0xAD2A0000u, 0xAD20000Cu,
            0x240E007Cu, 0xA12E0037u, 0xA1200038u, j_ret,       0xA1200130u,
            // .Lopen (25):
            0x14600006u, 0x960F009Cu, 0x31EF00FFu, 0x240B001Bu,
            0x11EBFFEBu, 0x240B0029u, 0x11EBFFE9u,
            // .Lhave_ascii (32):
            0x240B001Bu, 0x106BFFE7u, 0x240B000Au, 0x106B0021u,
            0x240B000Du, 0x106B001Fu, 0x240B0008u, 0x106B0013u,
            0x240B007Fu, 0x106B0011u, 0x2C6B0020u, 0x15600024u,
            0x2C6B007Fu, 0x11600022u, 0x8D2C000Cu, 0x2D8B0032u,
            0x1160001Fu, 0x012C6821u, 0xA1A30037u, 0x240E007Cu,
            0xA1AE0038u, 0xA1A00039u, 0xA1A30130u, 0xA1A00131u,
            0x258C0001u, j_ret,       0xAD2C000Cu,
            // .Lbksp (59):
            0x8D2C000Cu, 0x19800013u, 0x258CFFFFu, 0xAD2C000Cu,
            0x012C6821u, 0x240E007Cu, 0xA1AE0037u, 0xA1A00038u,
            j_ret,       0xA1A00130u,
            // .Lsend (69):
            0x8D2C000Cu, 0xAD200000u, 0x19800008u, 0xAD20000Cu,
            0x240B0031u, 0xAD2B0100u, 0x240B0002u, 0xAD2B0128u,
            0xAD20012Cu, jal_send,    0x25240100u,
            // .Ldone (80):
            j_ret,       0x00000000u,
        };
        std::vector<std::uint8_t> kbd_poke(8 + sizeof(kbd_words), 0);
        put_i32(kbd_poke, 0, static_cast<std::int32_t>(0x000D1800u));
        put_i32(kbd_poke, 4, static_cast<std::int32_t>(sizeof(kbd_words)));
        for (std::size_t i = 0; i < 82; ++i)
            put_i32(kbd_poke, 8 + i * 4, static_cast<std::int32_t>(kbd_words[i]));
        send(c.id, rt::MemoryPoke, kbd_poke);

        const std::uint32_t kbd_hook_addr = is_pal ? 0x00175CE4u : (is_kor ? 0x00175E04u : 0x00165584u);
        std::vector<std::uint8_t> hook_poke(16, 0);
        put_i32(hook_poke, 0, static_cast<std::int32_t>(kbd_hook_addr));
        put_i32(hook_poke, 4, 8);
        put_i32(hook_poke, 8, static_cast<std::int32_t>(0x08034600u));   // j 0x000D1800
        put_i32(hook_poke, 12, static_cast<std::int32_t>(0x304300FFu));  // andi $v1, $v0, 0xFF
        send(c.id, rt::MemoryPoke, hook_poke);
    }
}

void OmegaServer::queue_hud_message(std::uint32_t conn_id, std::string_view text,
                                    std::string_view sender, std::string_view body,
                                    std::string_view name_color, std::string_view text_color) {
    auto it = conns_.find(conn_id);
    if (it == conns_.end() || it->second.closing) return;
    Conn& c = it->second;
    std::string clean;
    clean.reserve(std::min<std::size_t>(text.size(), 127));
    for (unsigned char ch : text) {
        if (clean.size() >= 127) break;
        clean.push_back((ch >= 0x20 && ch < 0x7f) ? static_cast<char>(ch) : ' ');
    }
    if (clean.empty()) return;
    if (c.kind == ClientKind::Port) {
        send_notice(c, notice::Info, clean);
        return;
    }
    std::int32_t app_id = 0;
    const auto git = games_.find(c.world_id);
    if (git != games_.end()) app_id = git->second.app_id;

    // Push the bottom-left scrolling colored overlay immediately (works in both Loadout STATE==18 and In-Game STATE==15):
    if (git != games_.end()) {
        ServerGame& g = git->second;
        if (!sender.empty() && g.overlay_lines.empty()) {
            const std::uint64_t now = clock_ ? clock_() : 0;
            const bool is_red = (sender == "Server" || sender == "Admin");
            const auto fixed_nc = is_red ? std::array<float, 4>{1.0f, 0.20f, 0.20f, 1.0f}
                                         : std::array<float, 4>{0.20f, 0.60f, 1.0f, 1.0f};
            ServerGame::OverlayLine ol;
            ol.sent_at = now;
            ol.name_col = fixed_nc;
            ol.text_col = {1.0f, 1.0f, 1.0f, 1.0f};
            ol.text = std::string(sender) + " : \x12" + std::string(body.empty() ? clean : body);
            g.overlay_lines.insert(g.overlay_lines.begin(), std::move(ol));
        }
        if (!g.overlay_lines.empty()) {
            push_ps2_chat_overlay(c, app_id, g.overlay_lines);
        }
    }

    if (c.pending_hud_messages.size() >= 8) c.pending_hud_messages.erase(c.pending_hud_messages.begin());
    const bool need_query = c.pending_hud_messages.empty();
    c.pending_hud_messages.push_back(std::move(clean));
    if (!need_query) return;
    // g_Hud pointer in retail EE RAM (Global_SetScrollDelay 0x0012fa00 US / 0x0012fc70 PAL & KOR):
    const std::uint32_t g_hud_addr = app_id == 10414 ? 0x004F1CA4u
                                   : app_id == 10794 ? 0x004F7AA4u
                                                     : 0x004FFC2Cu;
    std::vector<std::uint8_t> q(13, 0);
    q[0] = 0;  // type 0: raw read (0x00300528)
    put_i32(q, 1, static_cast<std::int32_t>(0x48554400u));
    put_i32(q, 5, static_cast<std::int32_t>(g_hud_addr));
    put_i32(q, 9, 4);
    send(c.id, rt::CheatQuery, q);
}

bool OmegaServer::send_match_chat(std::uint32_t world_id, std::string_view sender, std::string_view text,
                                  std::string* error, std::string_view name_color,
                                  std::string_view text_color) {
    auto it = games_.find(world_id);
    if (it == games_.end()) {
        if (error) *error = "match not found";
        return false;
    }
    std::string clean;
    for (unsigned char ch : text) {
        if (clean.size() >= 100) break;
        if (ch >= 0x20 && ch < 0x7f) clean.push_back(static_cast<char>(ch));
    }
    while (!clean.empty() && clean.front() == ' ') clean.erase(clean.begin());
    while (!clean.empty() && clean.back() == ' ') clean.pop_back();
    if (clean.empty()) {
        if (error) *error = "message text is empty";
        return false;
    }
    if (config_.chat_filter) clean = chat_filter_.apply(clean);
    ServerGame& g = it->second;
    const std::uint64_t now = clock_ ? clock_() : 0;
    const bool is_red = (sender == "Server" || sender == "Admin");
    const std::string fixed_hex = is_red ? "#FF3333" : "#3399FF";
    if (g.chat_log.size() >= 25) g.chat_log.erase(g.chat_log.begin());
    g.chat_log.push_back({now, std::string(sender), clean, fixed_hex, "#FFFFFF"});

    // Update active bottom-left scrolling lines (newest at index 0, older ones scroll up to 1..3, expire after 9s):
    g.overlay_lines.erase(
        std::remove_if(g.overlay_lines.begin(), g.overlay_lines.end(),
                       [&](const ServerGame::OverlayLine& l) { return now > l.sent_at && l.sent_at > 0 && (now - l.sent_at) >= 9; }),
        g.overlay_lines.end());
    const auto fixed_nc = is_red ? std::array<float, 4>{1.0f, 0.20f, 0.20f, 1.0f}
                                 : std::array<float, 4>{0.20f, 0.60f, 1.0f, 1.0f};
    ServerGame::OverlayLine ol;
    ol.sent_at = now;
    ol.name_col = fixed_nc;
    ol.text_col = {1.0f, 1.0f, 1.0f, 1.0f};
    ol.text = std::string(sender) + " : \x12" + clean;
    g.overlay_lines.insert(g.overlay_lines.begin(), std::move(ol));
    if (g.overlay_lines.size() > 4) g.overlay_lines.resize(4);

    const std::string line = std::string(sender) + " : " + clean;
    for (const std::uint32_t pid : g.players) {
        if (const Conn* c = conn_of_account(pid)) {
            queue_hud_message(c->id, line, sender, clean, fixed_hex, "#FFFFFF");
        }
    }
    log("match chat world " + std::to_string(world_id) + " " + std::string(sender) + ": " + clean);
    return true;
}

void OmegaServer::send_system_message(const Conn& c, std::uint8_t severity, const std::string& text) {
    send(c.id, rt::SystemMessage, encode_system_message(severity, c.encoding, c.language, text));
}

void OmegaServer::system_event(std::uint32_t account, std::uint8_t code, const std::vector<std::string>& fields) {
    const Conn* to = conn_of_account(account);
    if (!to) return;  // the event is not kept: the next refresh (GetMyClans, the lists) shows the outcome
    const std::string text = sysmsg::compose(code, fields);
    send_system_message(*to, 0, text);
    std::string shown = text;
    std::replace(shown.begin(), shown.end(), sysmsg::kSeparator, '|');
    log("event to " + to->name + ": " + shown + " (RT system message)");
}

// 133on1: 0044a420's GetAllClanMessages (0x30). omega_server keeps one message per cell (SendClanMessage replaces
// it), so the answer is one 0xf0 row (+18 status 0, +1c the ClanMessageID = the cell's id, +20 the message, +ec
// EndOfList) for a member of a cell with a message, else status 1 (CellGetAllMessage's "none") with EndOfList.
void OmegaServer::on_clan_get_all_messages(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetAllClanMessagesResponse);
    const auto* clan = c.account_id ? social_.clan_for(c.account_id) : nullptr;
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
    } else if (!clan || clan->message.empty()) {
        put_i32(r, kStatusOffset, 1);
    } else {
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(clan->id));
        put_str(r, 0x20, 200, clan->message);
    }
    r[0xec] = 1;
    send(c.id, mid::GetAllClanMessagesResponse, r);
}

// 0044a420's DeleteClanMessage (0x2c: +28 the ClanMessageID): the leader empties the cell's message. 0x1c answer:
// Success, DataDoesNotExist for another id or no message, NotClanLeader for a member, NotClanMember otherwise.
void OmegaServer::on_clan_delete_message(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::DeleteClanMessageResponse);
    const auto id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const auto* clan = c.account_id ? social_.clan_for(c.account_id) : nullptr;
    std::int32_t code = status::WMError;
    if (c.account_id) {
        if (!clan) code = status::NotClanMember;
        else if (clan->leader != c.account_id) code = status::NotClanLeader;
        else if (clan->id != id || clan->message.empty()) code = status::DataDoesNotExist;
        else code = social_.set_clan_message(c.account_id, std::string());
        if (code == status::Success) {
            save_social();
            log("cell: " + c.name + " deleted its agency message");
        }
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::DeleteClanMessageResponse, r);
}

// 0044d3d0's SetLocalizationParams (0x30: +15 SessionKey, +28 CharacterEncoding, +2c Language): kept for the
// session's system messages; the 0x1c answer 164 (00445f40) has status +18 = 0, which the connect requires.
void OmegaServer::on_set_localization(Conn& c, std::span<const std::uint8_t> req) {
    c.encoding = static_cast<std::uint8_t>(get_i32(req, 0x28));
    c.language = static_cast<std::uint8_t>(get_i32(req, 0x2c));
    auto r = response(req, msize::SetLocalizationParamsResponse);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::SetLocalizationParamsResponse, r);
}

// 0044d860's GetBuddyList_ExtraInfo (0x15: MessageID, SessionKey +15; the requester is the session). One 0xd0 response
// per contact, as 00446830 reads it: +18 status, +1c AccountID, +20 AccountName [32], +40 the player status (0 offline,
// 2 in the lobby, 3 in a game: the PlayerList's values), +44 LobbyWorldID, +48 GameWorldID, +4c LobbyName [64],
// +8c GameName [64], +cc EndOfList. No contacts: NoResult with EndOfList.
void OmegaServer::on_buddy_list(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<const Account*> list;
    if (c.account_id)
        for (const std::uint32_t id : social_.contacts(c.account_id))
            if (const Account* a = accounts_.find(id)) list.push_back(a);
    if (list.empty()) {
        auto r = response(req, msize::GetBuddyListExtraInfoResponse);
        put_i32(r, kStatusOffset, c.account_id ? (c.game_id == "rcuya" ? kMediusNoResult : status::NoResult) : status::WMError);
        r[0xcc] = 1;
        send(c.id, mid::GetBuddyListExtraInfoResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, msize::GetBuddyListExtraInfoResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
        put_str(r, 0x20, 32, list[i]->name);
        if (const Conn* o = conn_of_account(list[i]->id)) {
            put_i32(r, 0x40, o->world_id ? 3 : 2);
            const std::uint32_t ch_id = channel_of(*o);
            const auto ch_it = ch_id ? channels_.find(ch_id) : channels_.end();
            put_i32(r, 0x44, static_cast<std::int32_t>(ch_id ? ch_id : 1));
            put_str(r, 0x4c, 64, ch_it != channels_.end() ? ch_it->second.name : config_.server_name);
            if (o->world_id) {
                put_i32(r, 0x48, static_cast<std::int32_t>(o->world_id));
                if (const auto g = games_.find(o->world_id); g != games_.end()) put_str(r, 0x8c, 64, g->second.game_name);
            }
        }
        r[0xcc] = i + 1 == list.size() ? 1 : 0;
        send(c.id, mid::GetBuddyListExtraInfoResponse, r);
    }
}

// 0044d780's GetBuddyInvitations (0x15): one 0x48 response per pending invitation not yet delivered to this login, as
// 00446740 reads it (each becomes a lobby message of type 1 "from" the inviter): +18 status, +1c the inviter's
// AccountID, +20 its AccountName [32], +40 AddType, +44 EndOfList. None: NoResult with EndOfList.
void OmegaServer::on_buddy_invitations(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<std::pair<std::uint32_t, const Account*>> list;
    if (c.account_id)
        for (const auto& inv : social_.invitations(c.account_id)) {
            const auto& done = c.invitations_delivered;
            if (std::find(done.begin(), done.end(), inv.from) != done.end()) continue;
            if (const Account* a = accounts_.find(inv.from)) list.emplace_back(inv.from, a);
        }
    if (list.empty()) {
        auto r = response(req, msize::GetBuddyInvitationsResponse);
        put_i32(r, kStatusOffset, c.account_id ? status::NoResult : status::WMError);
        r[0x44] = 1;
        send(c.id, mid::GetBuddyInvitationsResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, msize::GetBuddyInvitationsResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i].first));
        put_str(r, 0x20, 32, list[i].second->name);
        put_i32(r, 0x40, 1);
        r[0x44] = i + 1 == list.size() ? 1 : 0;
        send(c.id, mid::GetBuddyInvitationsResponse, r);
        c.invitations_delivered.push_back(list[i].first);
    }
    log("contacts: " + c.name + " got " + std::to_string(list.size()) + " pending invitation(s)");
}

void OmegaServer::forward_invitation(Conn& to, std::uint32_t from) {
    const Account* a = accounts_.find(from);
    if (!a) return;
    // 259, unsolicited (0x40, 00446640): +18 the inviter's AccountID, +1c its AccountName [32], +3c AddType.
    std::vector<std::uint8_t> m(msize::AddToBuddyListFwdConfirmation, 0);
    put_i32(m, 0x18, static_cast<std::int32_t>(from));
    put_str(m, 0x1c, 32, a->name);
    put_i32(m, 0x3c, 1);
    send(to.id, mid::AddToBuddyListFwdConfirmation, m);
    to.invitations_delivered.push_back(from);
}

// 0044db60's AddToBuddyListConfirmation (0x30: SessionKey +15, the invitee's AccountID +28, AddType +2c = 1). The
// invitation is kept until the invitee answers (260), and forwarded at once (259) when it is online, else listed by
// its next GetBuddyInvitations. The 0x40 response 68 (00446b60 only notes it) has the status +18: Success, or
// AccountNotFound for an unknown or own account. Already contacts: Success, nothing sent.
void OmegaServer::on_buddy_add(Conn& c, std::span<const std::uint8_t> req) {
    const auto target = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, msize::AddToBuddyListConfirmationResponse);
    const Account* a = c.account_id ? accounts_.find(target) : nullptr;
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (!a || target == c.account_id) code = status::AccountNotFound;
    else if (social_.is_contact(c.account_id, target) && social_.is_contact(target, c.account_id)) code = status::Success;
    else if (!social_.invite(c.account_id, target, clock_ ? clock_() : 0)) {
        if (social_.invitations(target).size() >= SocialStore::kMaxInvitations) code = status::RequestDenied;
    } else {
        save_social();
        log("contacts: " + c.name + " invited " + a->name);
        if (Conn* o = conn_of_account(target)) forward_invitation(*o, c.account_id);
    }
    if (code != status::Success && c.account_id)
        log("contacts: " + c.name + "'s invitation of account " + std::to_string(target) + " refused, status " +
            std::to_string(code));
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::AddToBuddyListConfirmationResponse, r);
}

// 00446560's AddToBuddyListFwdConfirmationResponse (0x38, no reply; NETMESS's answer of a type 1 message): +18 the
// answer (2 accepted, RequestDenied -985 declined), +1c SessionKey, +30 the inviter's AccountID, +34 AddType. An
// acceptance makes both agents contacts of each other.
void OmegaServer::on_buddy_answer(Conn& c, std::span<const std::uint8_t> req) {
    if (!c.account_id) return;
    const std::int32_t answer = get_i32(req, 0x18);
    const auto from = static_cast<std::uint32_t>(get_i32(req, 0x30));
    if (!social_.take_invitation(from, c.account_id)) {
        log("contacts: " + c.name + " answered a missing invitation from account " + std::to_string(from));
        return;
    }
    const Account* a = accounts_.find(from);
    const std::string from_name = a ? a->name : "#" + std::to_string(from);
    const bool accepted = answer >= 0;
    if (accepted && !social_.add_contacts(from, c.account_id)) {
        log("contacts: " + c.name + " accepted " + from_name + ", but a contact list is full");
    } else {
        log("contacts: " + c.name + (accepted ? " accepted " : " declined ") + from_name + "'s invitation");
    }
    save_social();
    // 133on1: the inviter hears the outcome as the original's event "<SFO_BuddyConfirmation>name\tACCEPT|DECLINE"
    // (0x00445f90: NETMESS 7 / 8 from the invitee).
    system_event(from, sysmsg::BuddyConfirmation, {c.name, accepted ? "ACCEPT" : "DECLINE"});
}

// 0044d9c0's RemoveFromBuddyList (0x2c: SessionKey +15, the AccountID +28). The 0x1c response 66 has the status +18
// (004466f0: done, removed when 0): Success, or NoResult when it was not a contact. One-sided.
void OmegaServer::on_buddy_remove(Conn& c, std::span<const std::uint8_t> req) {
    const auto other = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, msize::RemoveFromBuddyListResponse);
    std::int32_t code = status::WMError;
    if (c.account_id) {
        code = social_.remove_contact(c.account_id, other) ? status::Success : status::NoResult;
        if (code == status::Success) {
            save_social();
            log("contacts: " + c.name + " removed account " + std::to_string(other));
            // 133on1: "<SFO_BuddyRemove>name" (0x00445f90: NETMESS 3, s0 the remover).
            system_event(other, sysmsg::BuddyRemove, {c.name});
        }
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::RemoveFromBuddyListResponse, r);
}

// 00451370's AccountGetID (0x46: SessionKey +15, AccountName [32] +26), CONTACTS' invitation by name. The 0x20
// response 24 (00446e00 copies it to lobby +a68): +18 the AccountID, +1c the status (00451370: not 0 -> error 0x1d
// "no such agent", 0033c7c0's popup 0x17). Original wire, for every client kind; it needs a login.
void OmegaServer::on_account_get_id(Conn& c, std::span<const std::uint8_t> req) {
    const std::string name = get_str(req, 0x26, 32);
    auto r = response(req, msize::AccountGetIDResponse);
    std::int32_t code = status::WMError;
    if (c.account_id) {
        const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
        const Account* a = name.empty() ? nullptr : accounts_.find(name, account_game_scope(conn_gid));
        code = a ? status::Success : status::AccountNotFound;
        if (a) put_i32(r, 0x18, static_cast<std::int32_t>(a->id));
    }
    put_i32(r, 0x1c, code);
    send(c.id, mid::AccountGetIDResponse, r);
}

void OmegaServer::on_clan_create(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::CreateClanResponse);
    std::int32_t code = status::WMError;
    std::uint32_t clan = 0;
    if (c.account_id) {
        const auto result = social_.create_clan(c.account_id, get_str(req, 0x2c, 32));
        code = result.first;
        clan = result.second;
        if (code == status::Success) {
            save_social();
            log("cell: " + c.name + " created cell " + std::to_string(clan));
        }
    }
    put_i32(r, kStatusOffset, code);
    put_i32(r, 0x1c, static_cast<std::int32_t>(clan));
    send(c.id, mid::CreateClanResponse, r);
}

void OmegaServer::on_clan_disband(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::DisbandClanResponse);
    const auto clan = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const SocialStore::Clan* found = social_.clan(clan);
    const SocialStore::Clan before = found ? *found : SocialStore::Clan{};
    const auto code = c.account_id ? social_.disband_clan(c.account_id, clan) : status::WMError;
    if (code == status::Success) {
        save_social();
        log("cell: " + c.name + " disbanded cell " + std::to_string(clan));
        // 133on1: each other member gets "<SFO_ClanDisband>cell\tleader" (0x00445f90: NETMESS 6, s1 the cell, s0 the
        // leader; an open AGENTCEL of that cell pops LOBBY_STR 0x7f and leaves, 002af040).
        for (const auto member : before.members)
            if (member != c.account_id) system_event(member, sysmsg::ClanDisband, {before.name, c.name});
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::DisbandClanResponse, r);
}

void OmegaServer::on_clan_get(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetClanByIDResponse);
    const auto* clan = c.account_id ? social_.clan(static_cast<std::uint32_t>(get_i32(req, 0x2c))) : nullptr;
    put_i32(r, kStatusOffset, !c.account_id ? status::WMError : clan ? status::Success : status::ClanNotFound);
    if (clan) {
        put_i32(r, 0x1c, c.app_id ? c.app_id : 10683);
        put_str(r, 0x20, 32, clan->name);
        put_i32(r, 0x40, static_cast<std::int32_t>(clan->leader));
        if (const auto* leader = accounts_.find(clan->leader)) put_str(r, 0x44, 32, leader->name);
        std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x64);
    }
    send(c.id, mid::GetClanByIDResponse, r);
}

void OmegaServer::on_clan_get_by_name(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetClanByNameResponse);
    const auto* clan = c.account_id ? social_.clan_by_name(get_str(req, 0x2c, 32)) : nullptr;
    put_i32(r, kStatusOffset, !c.account_id ? status::WMError : clan ? status::Success : status::ClanNotFound);
    if (clan) {
        put_i32(r, 0x1c, static_cast<std::int32_t>(clan->id));
        put_i32(r, 0x20, static_cast<std::int32_t>(clan->leader));
        if (const auto* leader = accounts_.find(clan->leader)) put_str(r, 0x24, 32, leader->name);
        std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x44);
    }
    send(c.id, mid::GetClanByNameResponse, r);
}

void OmegaServer::on_clan_members(Conn& c, std::span<const std::uint8_t> req) {
    const auto* clan = c.account_id ? social_.clan(static_cast<std::uint32_t>(get_i32(req, 0x18))) : nullptr;
    std::vector<const Account*> members;
    if (clan)
        for (const auto id : clan->members)
            if (const auto* account = accounts_.find(id)) members.push_back(account);
    if (members.empty()) {
        auto r = response(req, msize::GetClanMemberListExtraInfoResponse);
        put_i32(r, kStatusOffset, !c.account_id ? status::WMError : clan ? 1 : status::ClanNotFound);
        r[0x1d8] = 1;
        send(c.id, mid::GetClanMemberListExtraInfoResponse, r);
        return;
    }
    for (std::size_t i = 0; i < members.size(); ++i) {
        auto r = response(req, msize::GetClanMemberListExtraInfoResponse);
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(members[i]->id));
        put_str(r, 0x20, 32, members[i]->name);
        if (const auto* stats = stats_.find(members[i]->id))
            std::copy(stats->blob.begin(), stats->blob.end(), r.begin() + 0x40);
        if (const auto* member = conn_of_account(members[i]->id)) {
            put_i32(r, 0x140, member->world_id ? 3 : 2);
            const std::uint32_t ch_id = channel_of(*member);
            const auto ch_it = ch_id ? channels_.find(ch_id) : channels_.end();
            put_i32(r, 0x144, static_cast<std::int32_t>(ch_id ? ch_id : 1));
            put_i32(r, 0x148, static_cast<std::int32_t>(member->world_id));
            put_str(r, 0x14c, 64, ch_it != channels_.end() ? ch_it->second.name : config_.server_name);
            if (const auto game = games_.find(member->world_id); game != games_.end())
                put_str(r, 0x18c, 64, game->second.game_name);
        }
        r[0x1d8] = i + 1 == members.size() ? 1 : 0;
        send(c.id, mid::GetClanMemberListExtraInfoResponse, r);
    }
}

void OmegaServer::on_clan_invite(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::InvitePlayerToClanResponse);
    const auto account = static_cast<std::uint32_t>(get_i32(req, 0x28));
    std::int32_t code = status::WMError;
    std::uint32_t invitation = 0;
    if (c.account_id) {
        if (accounts_.find(account)) {
            const auto result = social_.invite_to_clan(c.account_id, account, get_str(req, 0x2c, 200));
            code = result.first;
            invitation = result.second;
        } else {
            code = status::AccountNotFound;
        }
        if (code == status::Success) {
            save_social();
            log("cell: " + c.name + " invited account " + std::to_string(account));
            if (auto* target = conn_of_account(account)) {
                // 133on1: no unsolicited 101 (the 132on2i compatibility path). The original has no invitation event:
                // the invitee's lobby asks CheckMyClanInvitations every *004977e8 ms (20 s) in states 4..7.
                log("cell: account " + std::to_string(account) + " (" + target->name + ") is online; invitation " +
                    std::to_string(invitation) + " waits for its CheckMyClanInvitations");
            }
        }
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::InvitePlayerToClanResponse, r);
}

void OmegaServer::on_clan_invitations(Conn& c, std::span<const std::uint8_t> req) {
    const auto invitations = c.account_id ? social_.clan_invitations(c.account_id)
                                          : std::vector<SocialStore::ClanInvitation>{};
    if (invitations.empty()) {
        auto r = response(req, msize::CheckMyClanInvitationsResponse);
        put_i32(r, kStatusOffset, c.account_id ? 1 : status::WMError);
        r[0x114] = 1;
        send(c.id, mid::CheckMyClanInvitationsResponse, r);
        return;
    }
    for (std::size_t i = 0; i < invitations.size(); ++i) {
        auto r = response(req, msize::CheckMyClanInvitationsResponse);
        put_i32(r, kStatusOffset, status::Success);
        // 133on1: ClanInvitationID +1c is the leader's account (+f0). 004482e0 keeps one NETMESS message per
        // invitation by comparing the message's +8 (this field) with the row's +f0, so only equal values stop the
        // 20-second polls from repeating it; a leader leads one cell, so (invitee, leader) names the invitation.
        const auto* inv_clan = social_.clan(invitations[i].clan);
        put_i32(r, 0x1c, static_cast<std::int32_t>(inv_clan ? inv_clan->leader : invitations[i].id));
        put_i32(r, 0x20, static_cast<std::int32_t>(invitations[i].clan));
        put_i32(r, 0x24, 0);
        put_str(r, 0x28, 200, invitations[i].message);
        if (const auto* clan = social_.clan(invitations[i].clan)) {
            put_i32(r, 0xf0, static_cast<std::int32_t>(clan->leader));
            if (const auto* leader = accounts_.find(clan->leader)) put_str(r, 0xf4, 32, leader->name);
        }
        r[0x114] = i + 1 == invitations.size() ? 1 : 0;
        send(c.id, mid::CheckMyClanInvitationsResponse, r);
    }
}

void OmegaServer::on_clan_answer(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::RespondToClanInvitationResponse);
    auto invitation = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const bool accept = get_i32(req, 0x2c) == 1;
    // 133on1: the key is the leader's account (on_clan_invitations); a store invitation id is accepted too.
    std::uint32_t leader = 0;
    std::string cell;
    if (c.account_id) {
        for (const auto& inv : social_.clan_invitations(c.account_id)) {
            const auto* clan = social_.clan(inv.clan);
            if (!clan || (clan->leader != invitation && inv.id != invitation)) continue;
            invitation = inv.id;
            leader = clan->leader;
            cell = clan->name;
            break;
        }
    }
    const auto code =
        c.account_id ? social_.answer_clan_invitation(c.account_id, invitation, accept) : status::WMError;
    if (code == status::Success) {
        save_social();
        log("cell: " + c.name + (accept ? " accepted" : " declined") + " invitation " +
            std::to_string(invitation));
        // "<SFO_ClanConfirmation>cell\tinvitee\tACCEPT|DECLINE" to the leader (0x00445f90: NETMESS 4 / 5).
        if (leader) system_event(leader, sysmsg::ClanConfirmation, {cell, c.name, accept ? "ACCEPT" : "DECLINE"});
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::RespondToClanInvitationResponse, r);
}

void OmegaServer::on_clan_remove(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::RemovePlayerFromClanResponse);
    const auto account = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const auto clan = static_cast<std::uint32_t>(get_i32(req, 0x2c));
    const SocialStore::Clan* found = social_.clan(clan);
    const SocialStore::Clan before = found ? *found : SocialStore::Clan{};
    const auto code = c.account_id ? social_.remove_clan_member(c.account_id, clan, account) : status::WMError;
    if (code == status::Success) {
        save_social();
        log("cell: " + c.name + " removed account " + std::to_string(account) + " from cell " +
            std::to_string(clan));
        // 133on1: a resignation tells the leader "<SFO_ClanResign>cell\tmember" (NETMESS 11); a removal tells the
        // member "<SFO_ClanKick>cell\tleader" (NETMESS 2; an open AGENTCEL of that cell pops 0x2f and leaves).
        if (account == c.account_id) system_event(before.leader, sysmsg::ClanResign, {before.name, c.name});
        else system_event(account, sysmsg::ClanKick, {before.name, c.name});
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::RemovePlayerFromClanResponse, r);
}

void OmegaServer::on_clan_get_mine(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetMyClansResponse);
    const auto* clan = c.account_id ? social_.clan_for(c.account_id) : nullptr;
    put_i32(r, kStatusOffset, !c.account_id ? status::WMError : clan ? status::Success : 1);
    if (clan) {
        put_i32(r, 0x1c, static_cast<std::int32_t>(clan->id));
        put_i32(r, 0x20, c.app_id ? c.app_id : 10683);
        put_str(r, 0x24, 32, clan->name);
        put_i32(r, 0x44, static_cast<std::int32_t>(clan->leader));
        if (const auto* leader = accounts_.find(clan->leader)) put_str(r, 0x48, 32, leader->name);
        std::copy(clan->stats.begin(), clan->stats.end(), r.begin() + 0x68);
    }
    r[0x16c] = 1;
    send(c.id, mid::GetMyClansResponse, r);
}

void OmegaServer::on_clan_get_message(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::GetMyClanMessagesResponse);
    const auto clan_id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const auto* clan = c.account_id ? social_.clan(clan_id) : nullptr;
    const bool member = clan && clan->members.contains(c.account_id);
    put_i32(r, kStatusOffset,
            !c.account_id ? status::WMError : !clan ? status::ClanNotFound : member ? status::Success : status::NotClanMember);
    if (member) {
        put_i32(r, 0x1c, static_cast<std::int32_t>(clan_id));
        put_str(r, 0x20, 200, clan->message);
    }
    r[0xe8] = 1;
    send(c.id, mid::GetMyClanMessagesResponse, r);
}

void OmegaServer::on_clan_set_message(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::SendClanMessageResponse);
    const auto code =
        c.account_id ? social_.set_clan_message(c.account_id, get_str(req, 0x26, 200)) : status::WMError;
    if (code == status::Success) {
        save_social();
        log("cell: " + c.name + " updated its agency message");
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::SendClanMessageResponse, r);
}

// PORT-ONLY (132on2g, cap::Social): ext::RecentPlayersList: u16 count, then per player u32 account, str name,
// u8 platform (its session's, when online; else Unknown), u8 online, u32 seconds since the game.
void OmegaServer::send_recent_players(Conn& c) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::vector<std::pair<const SocialStore::Recent*, const Account*>> list;
    for (const auto& r : social_.recent(c.account_id))
        if (const Account* a = accounts_.find(r.account)) list.emplace_back(&r, a);
    ExtWriter w;
    w.u16(static_cast<std::uint16_t>(list.size()));
    for (const auto& [r, a] : list) {
        const Conn* o = conn_of_account(r->account);
        w.u32(r->account).str(a->name).u8(static_cast<std::uint8_t>(o ? o->platform() : Platform::Unknown));
        w.u8(o ? 1 : 0).u32(static_cast<std::uint32_t>(std::min<std::uint64_t>(now > r->when ? now - r->when : 0, 0xffffffffu)));
    }
    send_ext(c, cap::Social, ext::RecentPlayersList, w.bytes());
}

void OmegaServer::on_ext(Conn& c, const Frame& frame) {
    const std::span<const std::uint8_t> b(frame.body);
    switch (frame.type) {
    case ext::ModReport: {  // PORT-ONLY (132md4): kept per session, replacing an earlier one; a bad body keeps it
        if (!c.has(cap::Mods)) return;
        if (auto r = decode_mod_report(b)) {
            log("conn " + std::to_string(c.id) + " " + describe_mod_report(*r));
            c.mod_report = std::move(*r);
        } else {
            log("conn " + std::to_string(c.id) + ": bad mod report, ignored");
        }
        return;
    }
    case ext::Hello: {
        const auto h = decode_hello(b);
        if (!h || h->protocol != kProtocolVersion) {
            log("conn " + std::to_string(c.id) + ": bad hello, closing");
            if (close_) close_(c.id);
            return;
        }
        c.helloed = true;
        c.hello = *h;
        c.hello.caps &= cap::All;  // the negotiated set: what both sides know
        c.cheats_sent = c.has(cap::CheatPolicy) ? (cheats_allowed_for(c.id) ? 1 : 0) : -1;
        send(c.id, ext::Welcome,
             ExtWriter().u16(kProtocolVersion).u32(c.hello.caps).u8(c.cheats_sent == 1 ? 1 : 0).str(config_.server_name).bytes());
        log("conn " + std::to_string(c.id) + " hello: platform " + std::string(platform_name(h->platform)) +
            (h->os.empty() ? std::string(" (no os: a client before 134web1)") : " os " + h->os) + ", build " +
            std::to_string(h->build) + ", caps " + std::to_string(c.hello.caps));
        return;
    }
    case ext::AdminCommand: {
        if (!c.has(cap::Admin)) return;
        ExtReader r(b);
        std::string line = r.str();
        bool allowed = c.admin;
        const auto w = words(line);
        const bool token_try = !config_.admin_token.empty() && w.size() >= 2 && w[0] == "token";
        const std::uint64_t now = clock_ ? clock_() : 0;
        // 132on2d: admin tokens go through the failed-login throttle (the name "<admin token>", per address).
        const bool token_locked = token_try && login_locked("<admin token>", c.peer_ip, now) > 0;
        if (token_try && !token_locked && equal_digest(sha256(w[1]), sha256(config_.admin_token))) {
            allowed = true;
            line = rest_after(line, 2);
        } else if (token_try && !token_locked) {
            login_failed("<admin token>", c.peer_ip, now);
        }
        const std::string who = c.account_id ? c.name : "conn " + std::to_string(c.id);
        std::string out;
        if (!allowed) {
            out = "denied: not an admin";
            // 132on2d: a refused token is not logged (it may be a near miss of the real one).
            log("admin denied for " + who + ": " +
                (w.size() >= 2 && w[0] == "token" ? "token <hidden> " + rest_after(line, 2) : line));
        } else {
            out = admin_command(line, who);
        }
        send(c.id, ext::AdminReply, ExtWriter().str(out).bytes());
        return;
    }
    case ext::HostEndpoint: {
        if (!c.has(cap::HostEndpoint)) return;
        ExtReader r(b);
        const std::uint32_t world = r.u32();
        const std::uint16_t port = r.u16();
        auto it = games_.find(world);
        if (!r.ok() || it == games_.end() || it->second.host_conn != c.id || port == 0) return;
        // 132on2e: optional trailing [u16 external port][str external ip], the host router's UPnP forward. Joiners get
        // the external port when this server sees the host at a public address (else the host shares this server's
        // network and the game port itself is reachable).
        std::uint16_t external_port = 0;
        std::string external_ip;
        if (b.size() > 6) {
            external_port = r.u16();
            external_ip = r.str();
            if (!r.ok()) external_port = 0;
        }
        const std::uint32_t host_ip = it->second.host_ip;
        const bool use_external = external_port != 0 && !is_private_ipv4(host_ip);
        it->second.host_port = use_external ? external_port : port;
        std::string line = "game " + std::to_string(world) + " host endpoint " + ipv4_text(host_ip) + ":" +
                           std::to_string(it->second.host_port);
        if (external_port != 0) {
            line += use_external ? " (the router's port forward of local port " + std::to_string(port) +
                                       ": UPnP / PCP / NAT-PMP or manual)"
                                 : " (a private address: its local port, not the router's forward " +
                                       std::to_string(external_port) + ")";
            if (!external_ip.empty() && external_ip != ipv4_text(host_ip) && !is_private_ipv4(host_ip))
                line += "; warning: its router reports the external address " + external_ip +
                        " (a second NAT, e.g. carrier-grade: joiners may need the relay)";
        }
        log(line);
        return;
    }
    case ext::LeaveGame:
        if (!c.has(cap::HostEndpoint)) return;
        leave_world(c);
        broadcast_roster();
        return;
    case ext::GamePassword: {  // PORT-ONLY (132on2c): the host's join password for its own world
        if (!c.has(cap::GamePassword)) return;
        ExtReader r(b);
        const std::uint32_t world = r.u32();
        std::string password = r.str();
        auto it = games_.find(world);
        if (r.ok() && it != games_.end() && it->second.host_conn == c.id) {
            if (password.size() > 31) password.resize(31);
            it->second.password = password;
            log("game " + std::to_string(world) + (password.empty() ? " has no password" : " is password-protected"));
        }
        return;
    }
    case ext::RecentPlayers:  // PORT-ONLY (132on2g): the recent players list
        if (!c.has(cap::Social) || !c.account_id) return;
        send_recent_players(c);
        return;
    case ext::ChatFilter: {  // PORT-ONLY (132on2g): this player's chat filter choice
        if (!c.has(cap::Social)) return;
        ExtReader r(b);
        const std::uint8_t on = r.u8();
        if (!r.ok()) return;
        c.chat_filter = on != 0;
        log("conn " + std::to_string(c.id) + (c.account_id ? " (" + c.name + ")" : std::string()) + ": chat filter " +
            (on ? "on" : "off") + " (its own choice)");
        return;
    }
    default:
        log("conn " + std::to_string(c.id) + ": unknown extension 0x" + to_hex(std::vector<std::uint8_t>{
                                                                         static_cast<std::uint8_t>(frame.type >> 8),
                                                                         static_cast<std::uint8_t>(frame.type)}));
        return;
    }
}

void OmegaServer::log_out(Conn& c, const char* why) {
    if (!c.account_id) return;
    leave_world(c);
    if (relay_) relay_->close(c.id);
    log("logout: " + c.name + " (" + why + ")");
    c.account_id = 0;
    c.name.clear();
    c.admin = false;
    c.moderator = false;
    c.in_channel = false;
    c.invitations_delivered.clear();
    broadcast_roster();
}

void OmegaServer::leave_world(Conn& c) {
    if (!c.world_id) return;
    const std::uint32_t world = c.world_id;
    c.world_id = 0;
    auto it = games_.find(world);
    if (it == games_.end()) {
        apply_sfos_region_fixes(c);
        return;
    }
    if (it->second.host_conn == c.id) {
        close_world(world, "host left");
        apply_sfos_region_fixes(c);
        return;
    }
    auto& p = it->second.players;
    p.erase(std::remove(p.begin(), p.end(), c.account_id), p.end());
    for (std::uint32_t& slot_acc : it->second.player_slots) {
        if (slot_acc == c.account_id) slot_acc = 0;
    }
    p2p_relay_.remove_player(world, c.account_id);
    if (!it->second.in_progress && static_cast<int>(p.size()) < it->second.max_players)
        it->second.world_status = kWorldStaging;
    notify_discord_game_updated(it->second);
    apply_sfos_region_fixes(c);
}

void OmegaServer::close_world(std::uint32_t world_id, const char* why) {
    auto it = games_.find(world_id);
    if (it == games_.end()) return;
    p2p_relay_.close_world(world_id);
    for (auto& [id, other] : conns_)
        if (other.world_id == world_id) {
            other.world_id = 0;
            apply_sfos_region_fixes(other);
            send_notice(other, notice::GameClosed, std::string("The game was closed: ") + why);
        }
    log("game " + std::to_string(world_id) + " closed (" + why + ")");
    const ServerGame& g = it->second;
    const std::uint64_t ended_at = clock_ ? clock_() : 0;
    const std::uint64_t duration_seconds =
        (g.mission_started_at > 0 && ended_at >= g.mission_started_at)
            ? (ended_at - g.mission_started_at)
            : (ended_at >= g.created ? ended_at - g.created : 0);
    bool any_stats_change = false;
    for (const auto& [account, p] : g.results) {
        (void)account;
        if (valid_stats(p.entry) && valid_stats(p.final) &&
            describe_stats_change(p.entry, p.final) != "no change") {
            any_stats_change = true;
            break;
        }
    }
    const std::string_view raw_why = why ? std::string_view(why) : std::string_view{};
    std::string friendly_why;
    if (raw_why == "closed by an admin") {
        friendly_why = "Closed by admin";
    } else if (raw_why == "server shutdown") {
        friendly_why = "Server shutdown";
    } else if (raw_why == "end game report") {
        friendly_why = "Mission completed";
    } else if (raw_why == "the host ended it (MGCL EndGameOnMe)") {
        friendly_why = g.in_progress ? "Mission completed" : "Host left (loadout)";
    } else if (raw_why == "host closed game") {
        friendly_why = g.in_progress ? "Mission ended" : "Host left (loadout)";
    } else if (raw_why == "the host's MGCL connection closed" || raw_why == "host left") {
        if (g.in_progress && any_stats_change) {
            friendly_why = "Mission completed";
        } else if (g.in_progress) {
            friendly_why = "Host disconnected (in mission)";
        } else {
            friendly_why = "Host disconnected (loadout)";
        }
    } else {
        friendly_why = std::string(raw_why);
    }
    notify_discord_game_ended(g, duration_seconds, friendly_why);
    if (g.reported && !g.results.empty()) {
        // Checkpoint 132on2d (PORT-ONLY store): the played game's result, each player's record and its change.
        GameResult result;
        result.ended = clock_ ? clock_() : 0;
        result.world = world_id;
        result.seconds = result.ended >= g.created ? result.ended - g.created : 0;
        result.host = accounts_.find(g.host_account) ? g.host_account : 0;
        result.game_name = g.game_name;
        result.why = friendly_why;
        for (const auto& [account, p] : g.results)
            if (accounts_.find(account)) result.players.push_back(p);
        log("result: game " + std::to_string(world_id) + " '" + g.game_name + "', " + std::to_string(result.seconds) +
            " s, " + std::to_string(result.players.size()) + " player(s)");
        for (const auto& p : result.players)
            log("result:   " + p.name + (p.account == g.host_account ? " (host)" : "") + ": " +
                describe_stats_change(p.entry, p.final) + " -> " + describe_stats(p.final));
        if (!result.players.empty()) {
            stats_.add_result(std::move(result));
            stats_dirty_ = true;
            flush_stats();
        }
    }
    games_.erase(it);
}

void OmegaServer::broadcast_roster() {
    // 132on2h (the load test's hot spot): coalesced; tick() sends one roster per loop iteration however many logins,
    // joins and logouts it covers (each was a full roster to every session: n^2 frames of n entries).
    roster_dirty_ = true;
    push_cheat_policy();
}

void OmegaServer::flush_roster() {
    if (!roster_dirty_) return;
    roster_dirty_ = false;
    std::vector<RosterEntry> roster;
    for (const auto& [id, c] : conns_)
        if (c.account_id) roster.push_back({c.account_id, c.platform(), c.world_id, c.name});
    const auto body = encode_roster(roster);
    for (const auto& [id, c] : conns_)
        if (c.account_id) send_ext(c, cap::Roster, ext::Roster, body);
}

OmegaServer::Conn* OmegaServer::conn_of_account(std::uint32_t account_id) {
    for (auto& [id, c] : conns_)
        if (c.account_id == account_id) return &c;
    return nullptr;
}

const OmegaServer::Conn* OmegaServer::conn_of_account(std::uint32_t account_id) const {
    for (const auto& [id, c] : conns_)
        if (c.account_id == account_id) return &c;
    return nullptr;
}

const Account* OmegaServer::resolve_admin_account(std::string_view spec) const {
    if (spec.empty()) return nullptr;
    if (spec.front() == '#' && spec.size() > 1 && spec.size() <= 11 &&
        spec.substr(1).find_first_not_of("0123456789") == std::string_view::npos) {
        const auto v = std::strtoull(std::string(spec.substr(1)).c_str(), nullptr, 10);
        if (v > 0 && v < UINT32_MAX) return accounts_.find(static_cast<std::uint32_t>(v));
    }
    if (const std::size_t at = spec.rfind('@'); at != std::string_view::npos && at > 0 && at + 1 < spec.size()) {
        const std::string_view gpart = spec.substr(at + 1);
        if (gpart == "all" || find_game_module(gpart)) {
            return accounts_.find_exact_game(spec.substr(0, at), gpart);
        }
    }
    return accounts_.find(spec);
}

OmegaServer::Conn* OmegaServer::conn_of_name(std::string_view name, std::string_view game_scope) {
    if (!game_scope.empty()) {
        const Account* a = accounts_.find(name, game_scope);
        return a ? conn_of_account(a->id) : nullptr;
    }
    if (const Account* a = resolve_admin_account(name)) {
        if (Conn* c = conn_of_account(a->id)) return c;
    }
    for (auto& [id, c] : conns_) {
        if (!c.closing && c.account_id && lower_name(c.name) == lower_name(name)) return &c;
    }
    return nullptr;
}

std::string OmegaServer::account_game_scope(std::string_view game_id) const {
    const std::string_view eff = Account::effective_game_id(game_id);
    const auto* gm = find_game_module(eff);
    if (!gm || gm->separate_users) return std::string(eff);
    return {};
}

void OmegaServer::kick_conn(Conn& c, std::string_view reason) {
    send_notice(c, notice::Kicked, std::string("Disconnected by the server: ") + std::string(reason));
    log_out(c, "kicked");
    if (close_) close_(c.id);
}

void OmegaServer::ban_kick_conn(Conn& c, std::uint64_t ban_until, std::string_view ban_reason, std::uint64_t now) {
    const std::string msg = format_ban_message(ban_until, now, ban_reason);
    if (c.kind == ClientKind::Original) {
        std::string text = sysmsg::compose(sysmsg::CheatDetection, {msg});
        if (text.size() >= 0x200) text.resize(0x1ff);
        send_system_message(c, 0, text);
        if (c.account_id) account_channel_.erase(c.account_id);
        log_out(c, "banned");
        c.ban_kick_until = (now ? now : 1) + 5;
    } else {
        kick_conn(c, "banned: " + msg);
    }
}

std::string OmegaServer::game_id_for_app(std::int32_t app_id) const {
    if (app_id != 0) {
        for (const auto& m : config_.game_modules) {
            if (std::find(m.app_ids.begin(), m.app_ids.end(), app_id) != m.app_ids.end())
                return m.id;
        }
    }
    return "sfos";
}

const ServerConfig::GameModuleConfig* OmegaServer::find_game_module(std::string_view game_id) const {
    const std::string_view target = game_id.empty() ? std::string_view("sfos") : game_id;
    for (const auto& m : config_.game_modules) {
        if (m.id == target) return &m;
    }
    return nullptr;
}

ServerConfig::GameModuleConfig* OmegaServer::find_game_module_mutable(std::string_view game_id) {
    const std::string_view target = game_id.empty() ? std::string_view("sfos") : game_id;
    for (auto& m : config_.game_modules) {
        if (m.id == target) return &m;
    }
    return nullptr;
}

std::size_t OmegaServer::close_games_for_module(std::string_view game_id, const char* why) {
    std::vector<std::uint32_t> target_worlds;
    for (const auto& [wid, g] : games_) {
        if (game_id_for_app(g.app_id) == game_id) target_worlds.push_back(wid);
    }
    for (std::uint32_t wid : target_worlds) {
        close_world(wid, why);
    }
    return target_worlds.size();
}

bool OmegaServer::set_outbreak_motd(std::string_view game_id, std::string_view motd) {
    if (game_id == "reobf1") {
        config_.outbreak_f1_motd = std::string(motd);
    } else if (game_id == "reobf2") {
        config_.outbreak_f2_motd = std::string(motd);
    } else {
        return false;
    }
    if (outbreak_motd_hook_) outbreak_motd_hook_(config_.outbreak_f1_motd, config_.outbreak_f2_motd);
    return true;
}

bool OmegaServer::register_or_verify_outbreak_account(std::string_view name, std::string_view password, bool is_register) {
    if (const std::size_t at = name.find('@'); at != std::string_view::npos) {
        name = name.substr(0, at);
    }
    if (!AccountStore::valid_name(name)) return false;
    const std::uint64_t now = clock_ ? clock_() : static_cast<std::uint64_t>(std::time(nullptr));
    const std::string scope = account_game_scope("reobf1");
    if (const Account* existing = accounts_.find(name, scope)) {
        // UmbrellaNet's WorldState enforces Outbreak's own salted SHA-256 / one-way SNAP challenge verifier;
        // OpenMedius enforces account bans without altering another game module's separate credentials.
        return !existing->banned_at(now);
    }
    if (!is_register) return false;
    const std::string pw = password.empty() ? to_hex(random_bytes(12)) : std::string(password);
    if (!AccountStore::valid_password(pw)) return false;
    std::uint32_t created_id = 0;
    if (accounts_.create(name, pw, now, &created_id, scope) != CreateResult::Created) return false;
    accounts_.set_game_id(created_id, "reobf1");
    accounts_.save();
    return true;
}

std::vector<OmegaServer::AdminSessionView> OmegaServer::admin_sessions() const {
    std::vector<AdminSessionView> out;
    for (const auto& [id, c] : conns_) {
        if (c.closing) continue;
        AdminSessionView v;
        v.conn = id;
        v.account_id = c.account_id;
        v.name = c.name;
        v.kind = c.kind;
        v.helloed = c.helloed;
        v.platform = c.platform();
        v.os = c.hello.os;
        v.build = c.kind == ClientKind::Port ? c.hello.build : 0;
        v.platform_label = platform_label(c.kind, c.helloed, v.platform, v.os);
        v.peer_ip = c.peer_ip;
        v.connected_at = c.connected_at;
        v.world_id = c.world_id;
        v.location_id = location_of(c);
        v.region = location_name(v.location_id);
        v.channel_id = channel_of(c);
        if (const auto ch = channels_.find(v.channel_id); ch != channels_.end()) v.channel_name = ch->second.name;
        v.in_lobby = c.in_channel;
        v.admin = c.admin;
        v.moderator = c.moderator;
        v.game_id = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
        v.note = c.note;
        out.push_back(std::move(v));
    }
    for (const auto& ws : worker_sessions_) out.push_back(ws);
    return out;
}

namespace {

void write_ob_slots_bin(ExtWriter& w, const std::vector<OmegaServer::OutbreakInventorySlotView>& items) {
    w.u32(static_cast<std::uint32_t>(items.size()));
    for (const auto& it : items) {
        w.u8(it.slot_index);
        w.u32(static_cast<std::uint32_t>(it.item_id));
        w.str(it.item_name);
        w.str(it.item_category);
        w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(it.count)));
        w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(it.uses_observed)));
        w.u8(it.equipped ? 1 : 0);
        w.u8(it.is_pack_slot ? 1 : 0);
    }
}

std::vector<OmegaServer::OutbreakInventorySlotView> read_ob_slots_bin(ExtReader& r) {
    const std::uint32_t cnt = r.u32();
    std::vector<OmegaServer::OutbreakInventorySlotView> out;
    if (!r.ok() || cnt > 64) return out;
    out.reserve(cnt);
    for (std::uint32_t i = 0; i < cnt && r.ok(); ++i) {
        OmegaServer::OutbreakInventorySlotView it;
        it.slot_index = r.u8();
        it.item_id = static_cast<std::int32_t>(r.u32());
        it.item_name = r.str();
        it.item_category = r.str();
        it.count = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
        it.uses_observed = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
        it.equipped = (r.u8() != 0);
        it.is_pack_slot = (r.u8() != 0);
        if (r.ok()) out.push_back(std::move(it));
    }
    return out;
}

void write_ob_telemetry_bin(ExtWriter& w, const OmegaServer::OutbreakTelemetryView& t) {
    w.u8(t.active ? 1 : 0);
    w.u8(t.slot_index);
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(t.character_id)));
    w.u8(t.costume);
    w.u8(t.npc_model);
    w.str(t.character_name);
    w.u16(t.room_id);
    w.str(t.room_name);
    std::uint32_t fx = 0, fy = 0, fz = 0;
    std::memcpy(&fx, &t.pos_x, 4);
    std::memcpy(&fy, &t.pos_y, 4);
    std::memcpy(&fz, &t.pos_z, 4);
    w.u32(fx).u32(fy).u32(fz);
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(t.hp)));
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(t.max_hp)));
    w.u32(t.status_flags);
    w.str(t.condition);
    w.u8(t.bleeding ? 1 : 0).u8(t.poisoned ? 1 : 0).u8(t.dying ? 1 : 0);
    w.u8(t.down ? 1 : 0).u8(t.dead ? 1 : 0).u8(t.zombified ? 1 : 0);
    w.u8(t.virus_stage).u8(t.virus_min_pct).u8(t.virus_max_pct);
    w.u8(t.action).u8(t.hand_slot);
    w.u32(static_cast<std::uint32_t>(t.equipped_item_id));
    w.str(t.equipped_weapon).str(t.equipped_category);
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(t.equipped_ammo)));
    w.u32(static_cast<std::uint32_t>(t.personal_item_id));
    w.str(t.personal_item_name).str(t.personal_item_icon).str(t.personal_item_note);
    w.u8(t.has_backpack ? 1 : 0);
    write_ob_slots_bin(w, t.items);
    write_ob_slots_bin(w, t.pack_items);
}

OmegaServer::OutbreakTelemetryView read_ob_telemetry_bin(ExtReader& r) {
    OmegaServer::OutbreakTelemetryView t;
    t.active = (r.u8() != 0);
    t.slot_index = r.u8();
    t.character_id = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    t.costume = r.u8();
    t.npc_model = r.u8();
    t.character_name = r.str();
    t.room_id = r.u16();
    t.room_name = r.str();
    const std::uint32_t fx = r.u32(), fy = r.u32(), fz = r.u32();
    std::memcpy(&t.pos_x, &fx, 4);
    std::memcpy(&t.pos_y, &fy, 4);
    std::memcpy(&t.pos_z, &fz, 4);
    t.hp = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    t.max_hp = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    t.status_flags = r.u32();
    t.condition = r.str();
    t.bleeding = (r.u8() != 0);
    t.poisoned = (r.u8() != 0);
    t.dying = (r.u8() != 0);
    t.down = (r.u8() != 0);
    t.dead = (r.u8() != 0);
    t.zombified = (r.u8() != 0);
    t.virus_stage = r.u8();
    t.virus_min_pct = r.u8();
    t.virus_max_pct = r.u8();
    t.action = r.u8();
    t.hand_slot = r.u8();
    t.equipped_item_id = static_cast<std::int32_t>(r.u32());
    t.equipped_weapon = r.str();
    t.equipped_category = r.str();
    t.equipped_ammo = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    t.personal_item_id = static_cast<std::int32_t>(r.u32());
    t.personal_item_name = r.str();
    t.personal_item_icon = r.str();
    t.personal_item_note = r.str();
    t.has_backpack = (r.u8() != 0);
    t.items = read_ob_slots_bin(r);
    t.pack_items = read_ob_slots_bin(r);
    return t;
}

void write_ob_member_bin(ExtWriter& w, const OmegaServer::OutbreakRoomMemberView& m) {
    w.u32(m.user_id).u8(m.slot_index).str(m.username).str(m.nickname).str(m.region).str(m.transport);
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(m.character_id)));
    w.u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(m.character_kind)));
    w.u8(m.is_host ? 1 : 0).u8(m.in_game_connected ? 1 : 0).u8(m.disconnected ? 1 : 0);
    w.str(m.depart_reason);
    w.u32(static_cast<std::uint32_t>(m.departed_elapsed_s));
    w.u32(static_cast<std::uint32_t>(m.died_elapsed_s));
    write_ob_telemetry_bin(w, m.telemetry);
}

OmegaServer::OutbreakRoomMemberView read_ob_member_bin(ExtReader& r) {
    OmegaServer::OutbreakRoomMemberView m;
    m.user_id = r.u32();
    m.slot_index = r.u8();
    m.username = r.str();
    m.nickname = r.str();
    m.region = r.str();
    m.transport = r.str();
    m.character_id = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    m.character_kind = static_cast<std::int16_t>(static_cast<std::int32_t>(r.u32()));
    m.is_host = (r.u8() != 0);
    m.in_game_connected = (r.u8() != 0);
    m.disconnected = (r.u8() != 0);
    m.depart_reason = r.str();
    m.departed_elapsed_s = r.u32();
    m.died_elapsed_s = r.u32();
    m.telemetry = read_ob_telemetry_bin(r);
    return m;
}

}  // namespace

std::vector<std::uint8_t> OmegaServer::export_worker_snapshot(std::string_view module_id,
                                                              const ModuleWorkerInfo& info) const {
    ExtWriter w;
    w.u32(0x4F4D5753u).u32(1u);  // "OMWS" v1
    w.str(module_id);
    w.u8(info.supervised ? 1 : 0);
    w.str(info.state);
    w.u32(info.pid);
    w.u32(static_cast<std::uint32_t>(info.started_at & 0xffffffffull));
    w.u32(static_cast<std::uint32_t>(info.started_at >> 32));
    w.u32(info.restarts);
    w.str(info.binary_path);
    w.str(info.memory.empty() && process_info_ ? process_info_() : info.memory);

    std::vector<AdminSessionView> local_sessions;
    for (const auto& [id, c] : conns_) {
        if (c.closing) continue;
        AdminSessionView v;
        v.conn = id;
        v.account_id = c.account_id;
        v.name = c.name;
        v.kind = c.kind;
        v.helloed = c.helloed;
        v.platform = c.platform();
        v.os = c.hello.os;
        v.build = c.kind == ClientKind::Port ? c.hello.build : 0;
        v.platform_label = platform_label(c.kind, c.helloed, v.platform, v.os);
        v.peer_ip = c.peer_ip;
        v.connected_at = c.connected_at;
        v.world_id = c.world_id;
        v.location_id = location_of(c);
        v.region = location_name(v.location_id);
        v.channel_id = channel_of(c);
        if (const auto ch = channels_.find(v.channel_id); ch != channels_.end()) v.channel_name = ch->second.name;
        v.in_lobby = c.in_channel;
        v.admin = c.admin;
        v.moderator = c.moderator;
        v.game_id = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
        v.note = c.note;
        local_sessions.push_back(std::move(v));
    }
    w.u32(static_cast<std::uint32_t>(local_sessions.size()));
    for (const auto& s : local_sessions) {
        w.u32(s.conn).u32(s.account_id).str(s.name).u8(static_cast<std::uint8_t>(s.kind));
        w.u8(s.helloed ? 1 : 0).u8(static_cast<std::uint8_t>(s.platform)).str(s.os).u32(s.build);
        w.str(s.platform_label).u32(s.peer_ip);
        w.u32(static_cast<std::uint32_t>(s.connected_at & 0xffffffffull));
        w.u32(static_cast<std::uint32_t>(s.connected_at >> 32));
        w.u32(s.world_id).u32(static_cast<std::uint32_t>(s.location_id)).str(s.region);
        w.u32(s.channel_id).str(s.channel_name).u8(s.in_lobby ? 1 : 0);
        w.u8(s.admin ? 1 : 0).u8(s.moderator ? 1 : 0).str(s.game_id).str(s.note);
    }

    std::vector<const ServerGame*> local_games;
    for (const auto& [wid, g] : games_) {
        (void)wid;
        if (!g.from_worker) local_games.push_back(&g);
    }
    w.u32(static_cast<std::uint32_t>(local_games.size()));
    for (const ServerGame* gp : local_games) {
        const ServerGame& g = *gp;
        w.u32(g.world_id).u32(g.channel_id).u32(static_cast<std::uint32_t>(g.location_id));
        w.u32(static_cast<std::uint32_t>(g.app_id)).str(g.game_name);
        w.u32(static_cast<std::uint32_t>(g.create_tail.size()));
        for (std::uint8_t b : g.create_tail) w.u8(b);
        w.u32(g.host_conn).u32(g.host_account).u32(g.host_ip).u16(g.host_port);
        w.u32(static_cast<std::uint32_t>(g.players.size()));
        for (std::uint32_t pid : g.players) w.u32(pid);
        for (std::uint32_t slot : g.player_slots) w.u32(slot);
        w.u32(static_cast<std::uint32_t>(g.min_players)).u32(static_cast<std::uint32_t>(g.max_players));
        w.u32(static_cast<std::uint32_t>(g.game_level)).u32(static_cast<std::uint32_t>(g.skill_level));
        w.u32(static_cast<std::uint32_t>(g.rules_set));
        for (std::int32_t gf : g.generic_fields) w.u32(static_cast<std::uint32_t>(gf));
        w.u32(static_cast<std::uint32_t>(g.game_host_type)).u32(static_cast<std::uint32_t>(g.attributes));
        w.str(g.spectator_password).u32(static_cast<std::uint32_t>(g.world_status));
        w.u8(g.in_progress ? 1 : 0).str(g.password);
        w.u32(static_cast<std::uint32_t>(g.created & 0xffffffffull));
        w.u32(static_cast<std::uint32_t>(g.created >> 32));
        w.u32(static_cast<std::uint32_t>(g.mission_started_at & 0xffffffffull));
        w.u32(static_cast<std::uint32_t>(g.mission_started_at >> 32));
        w.u32(static_cast<std::uint32_t>(g.game_stats.size()));
        for (std::uint8_t b : g.game_stats) w.u8(b);
        w.u32(static_cast<std::uint32_t>(g.chat_log.size()));
        for (const auto& cl : g.chat_log) {
            w.u32(static_cast<std::uint32_t>(cl.when & 0xffffffffull));
            w.u32(static_cast<std::uint32_t>(cl.when >> 32));
            w.str(cl.sender).str(cl.text).str(cl.name_color).str(cl.text_color);
        }
    }

    std::vector<const ServerChannel*> local_channels;
    for (const auto& [cid, ch] : channels_) {
        (void)cid;
        if (!ch.from_worker) local_channels.push_back(&ch);
    }
    w.u32(static_cast<std::uint32_t>(local_channels.size()));
    for (const ServerChannel* cp : local_channels) {
        const ServerChannel& ch = *cp;
        w.u32(ch.id).str(ch.name).str(ch.password);
        w.u32(static_cast<std::uint32_t>(ch.app_id)).u32(static_cast<std::uint32_t>(ch.max_players));
        w.u32(ch.generic_field_1).u32(ch.generic_field_2).u32(ch.generic_field_3).u32(ch.generic_field_4);
        w.u32(static_cast<std::uint32_t>(ch.generic_field_level));
        w.u32(static_cast<std::uint32_t>(channel_member_count(ch.id)));
    }

    const bool has_ob = (module_id == "reobf1" || module_id == "reobf2") && outbreak_snapshot_.running;
    w.u8(has_ob ? 1 : 0);
    if (has_ob) {
        const OutbreakModuleView& ov = (module_id == "reobf1") ? outbreak_snapshot_.reobf1 : outbreak_snapshot_.reobf2;
        w.str(ov.module_id).u8(ov.enabled ? 1 : 0);
        w.u32(static_cast<std::uint32_t>(outbreak_snapshot_.registered_accounts));
        w.u32(static_cast<std::uint32_t>(ov.online_players));
        w.u32(static_cast<std::uint32_t>(ov.open_rooms));
        w.u32(static_cast<std::uint32_t>(ov.active_matches));
        w.u32(static_cast<std::uint32_t>(ov.players.size()));
        for (const auto& p : ov.players) {
            w.u32(p.user_id).str(p.username).str(p.nickname).str(p.jp_handle_id).str(p.region).str(p.transport);
            w.u32(p.channel_oid).u32(p.room_oid).str(p.channel_name).str(p.room_name).str(p.scenario_name);
            w.u32(p.peer_ip).u32(static_cast<std::uint32_t>(p.connected_s)).u8(p.in_game ? 1 : 0);
            write_ob_telemetry_bin(w, p.telemetry);
        }
        w.u32(static_cast<std::uint32_t>(ov.rooms.size()));
        for (const auto& rm : ov.rooms) {
            w.u32(rm.room_oid).str(rm.game_id).u16(rm.plaza_id).u16(rm.area_id).u16(rm.slot_id);
            w.str(rm.name).str(rm.town_name).str(rm.area_name).str(rm.scenario_name);
            w.str(rm.host_region).str(rm.host_name);
            w.u32(rm.cur_players).u32(rm.launched_players).u32(rm.max_players);
            w.u16(rm.scenario_id).u8(rm.difficulty);
            w.u8(rm.has_password ? 1 : 0).u8(rm.friendly_fire ? 1 : 0);
            w.u8(rm.nightmare ? 1 : 0).u8(rm.infinity ? 1 : 0).u8(rm.in_game ? 1 : 0);
            w.u32(static_cast<std::uint32_t>(rm.age_s)).u32(static_cast<std::uint32_t>(rm.wait_limit_s));
            w.u32(static_cast<std::uint32_t>(rm.match_elapsed_s));
            w.u32(static_cast<std::uint32_t>(rm.members.size()));
            for (const auto& m : rm.members) write_ob_member_bin(w, m);
            w.u32(static_cast<std::uint32_t>(rm.departed_members.size()));
            for (const auto& dm : rm.departed_members) write_ob_member_bin(w, dm);
        }
    }
    return w.bytes();
}

std::optional<OmegaServer::WorkerSnapshotData> OmegaServer::import_worker_snapshot(std::span<const std::uint8_t> bytes) {
    ExtReader r(bytes);
    if (r.u32() != 0x4F4D5753u || r.u32() != 1u) return std::nullopt;
    WorkerSnapshotData out;
    out.module_id = r.str();
    out.info.supervised = (r.u8() != 0);
    out.info.state = r.str();
    out.info.pid = r.u32();
    const std::uint64_t st_lo = r.u32(), st_hi = r.u32();
    out.info.started_at = st_lo | (st_hi << 32);
    out.info.restarts = r.u32();
    out.info.binary_path = r.str();
    out.info.memory = r.str();
    if (!r.ok()) return std::nullopt;

    const std::uint32_t scount = r.u32();
    if (!r.ok() || scount > 4096) return std::nullopt;
    for (std::uint32_t i = 0; i < scount && r.ok(); ++i) {
        AdminSessionView s;
        s.conn = r.u32();
        s.account_id = r.u32();
        s.name = r.str();
        s.kind = static_cast<ClientKind>(r.u8());
        s.helloed = (r.u8() != 0);
        s.platform = static_cast<Platform>(r.u8());
        s.os = r.str();
        s.build = r.u32();
        s.platform_label = r.str();
        s.peer_ip = r.u32();
        const std::uint64_t c_lo = r.u32(), c_hi = r.u32();
        s.connected_at = c_lo | (c_hi << 32);
        s.world_id = r.u32();
        s.location_id = static_cast<std::int32_t>(r.u32());
        s.region = r.str();
        s.channel_id = r.u32();
        s.channel_name = r.str();
        s.in_lobby = (r.u8() != 0);
        s.admin = (r.u8() != 0);
        s.moderator = (r.u8() != 0);
        s.game_id = r.str();
        s.note = r.str();
        if (r.ok()) out.sessions.push_back(std::move(s));
    }

    const std::uint32_t gcount = r.u32();
    if (!r.ok() || gcount > 2048) return std::nullopt;
    for (std::uint32_t i = 0; i < gcount && r.ok(); ++i) {
        ServerGame g;
        g.from_worker = true;
        g.world_id = r.u32();
        g.channel_id = r.u32();
        g.location_id = static_cast<std::int32_t>(r.u32());
        g.app_id = static_cast<std::int32_t>(r.u32());
        g.game_name = r.str();
        const std::uint32_t tail_len = r.u32();
        if (!r.ok() || tail_len > 256) return std::nullopt;
        g.create_tail.resize(tail_len);
        for (std::uint32_t b = 0; b < tail_len && r.ok(); ++b) g.create_tail[b] = r.u8();
        g.host_conn = r.u32();
        g.host_account = r.u32();
        g.host_ip = r.u32();
        g.host_port = r.u16();
        const std::uint32_t pcnt = r.u32();
        if (!r.ok() || pcnt > 64) return std::nullopt;
        for (std::uint32_t k = 0; k < pcnt && r.ok(); ++k) g.players.push_back(r.u32());
        for (std::uint32_t& slot : g.player_slots) slot = r.u32();
        g.min_players = static_cast<int>(r.u32());
        g.max_players = static_cast<int>(r.u32());
        g.game_level = static_cast<std::int32_t>(r.u32());
        g.skill_level = static_cast<std::int32_t>(r.u32());
        g.rules_set = static_cast<std::int32_t>(r.u32());
        for (std::int32_t& gf : g.generic_fields) gf = static_cast<std::int32_t>(r.u32());
        g.game_host_type = static_cast<std::int32_t>(r.u32());
        g.attributes = static_cast<std::int32_t>(r.u32());
        g.spectator_password = r.str();
        g.world_status = static_cast<std::int32_t>(r.u32());
        g.in_progress = (r.u8() != 0);
        g.password = r.str();
        const std::uint64_t cr_lo = r.u32(), cr_hi = r.u32();
        g.created = cr_lo | (cr_hi << 32);
        const std::uint64_t ms_lo = r.u32(), ms_hi = r.u32();
        g.mission_started_at = ms_lo | (ms_hi << 32);
        const std::uint32_t gs_len = r.u32();
        if (!r.ok() || gs_len > 1024) return std::nullopt;
        g.game_stats.resize(gs_len);
        for (std::uint32_t b = 0; b < gs_len && r.ok(); ++b) g.game_stats[b] = r.u8();
        const std::uint32_t cl_len = r.u32();
        if (!r.ok() || cl_len > 64) return std::nullopt;
        for (std::uint32_t k = 0; k < cl_len && r.ok(); ++k) {
            ServerGame::ChatLine cl;
            const std::uint64_t w_lo = r.u32(), w_hi = r.u32();
            cl.when = w_lo | (w_hi << 32);
            cl.sender = r.str();
            cl.text = r.str();
            cl.name_color = r.str();
            cl.text_color = r.str();
            if (r.ok()) g.chat_log.push_back(std::move(cl));
        }
        if (r.ok()) out.games.push_back(std::move(g));
    }

    const std::uint32_t ccount = r.u32();
    if (!r.ok() || ccount > 512) return std::nullopt;
    for (std::uint32_t i = 0; i < ccount && r.ok(); ++i) {
        ServerChannel ch;
        ch.from_worker = true;
        ch.id = r.u32();
        ch.name = r.str();
        ch.password = r.str();
        ch.app_id = static_cast<std::int32_t>(r.u32());
        ch.max_players = static_cast<std::int32_t>(r.u32());
        ch.generic_field_1 = r.u32();
        ch.generic_field_2 = r.u32();
        ch.generic_field_3 = r.u32();
        ch.generic_field_4 = r.u32();
        ch.generic_field_level = static_cast<std::int32_t>(r.u32());
        const std::size_t members = r.u32();
        if (r.ok()) out.channels.emplace_back(std::move(ch), members);
    }

    const bool has_ob = (r.u8() != 0);
    if (has_ob) {
        OutbreakModuleView ov;
        ov.module_id = r.str();
        ov.enabled = (r.u8() != 0);
        (void)r.u32();  // registered_accounts
        ov.online_players = r.u32();
        ov.open_rooms = r.u32();
        ov.active_matches = r.u32();
        const std::uint32_t pcnt = r.u32();
        if (!r.ok() || pcnt > 512) return std::nullopt;
        for (std::uint32_t i = 0; i < pcnt && r.ok(); ++i) {
            OutbreakPlayerView p;
            p.user_id = r.u32();
            p.username = r.str();
            p.nickname = r.str();
            p.jp_handle_id = r.str();
            p.region = r.str();
            p.transport = r.str();
            p.channel_oid = r.u32();
            p.room_oid = r.u32();
            p.channel_name = r.str();
            p.room_name = r.str();
            p.scenario_name = r.str();
            p.peer_ip = r.u32();
            p.connected_s = r.u32();
            p.in_game = (r.u8() != 0);
            p.telemetry = read_ob_telemetry_bin(r);
            if (r.ok()) ov.players.push_back(std::move(p));
        }
        const std::uint32_t rcnt = r.u32();
        if (!r.ok() || rcnt > 256) return std::nullopt;
        for (std::uint32_t i = 0; i < rcnt && r.ok(); ++i) {
            OutbreakRoomView rm;
            rm.room_oid = r.u32();
            rm.game_id = r.str();
            rm.plaza_id = r.u16();
            rm.area_id = r.u16();
            rm.slot_id = r.u16();
            rm.name = r.str();
            rm.town_name = r.str();
            rm.area_name = r.str();
            rm.scenario_name = r.str();
            rm.host_region = r.str();
            rm.host_name = r.str();
            rm.cur_players = r.u32();
            rm.launched_players = r.u32();
            rm.max_players = r.u32();
            rm.scenario_id = r.u16();
            rm.difficulty = r.u8();
            rm.has_password = (r.u8() != 0);
            rm.friendly_fire = (r.u8() != 0);
            rm.nightmare = (r.u8() != 0);
            rm.infinity = (r.u8() != 0);
            rm.in_game = (r.u8() != 0);
            rm.age_s = r.u32();
            rm.wait_limit_s = r.u32();
            rm.match_elapsed_s = r.u32();
            const std::uint32_t mcnt = r.u32();
            if (!r.ok() || mcnt > 16) return std::nullopt;
            for (std::uint32_t k = 0; k < mcnt && r.ok(); ++k) rm.members.push_back(read_ob_member_bin(r));
            const std::uint32_t dcnt = r.u32();
            if (!r.ok() || dcnt > 32) return std::nullopt;
            for (std::uint32_t k = 0; k < dcnt && r.ok(); ++k) rm.departed_members.push_back(read_ob_member_bin(r));
            if (r.ok()) ov.rooms.push_back(std::move(rm));
        }
        if (r.ok()) out.outbreak = std::move(ov);
    }
    if (!r.ok()) return std::nullopt;
    return out;
}

void OmegaServer::set_worker_snapshots(const std::map<std::string, WorkerSnapshotData>& snapshots,
                                       const std::map<std::string, ModuleWorkerInfo>& all_infos) {
    worker_infos_ = all_infos;
    worker_sessions_.clear();
    worker_channel_counts_.clear();
    std::erase_if(games_, [](const auto& kv) { return kv.second.from_worker; });
    std::erase_if(channels_, [](const auto& kv) { return kv.second.from_worker; });

    bool any_ob_running = false;
    OutbreakModuleView f1{"reobf1", false, 0, 0, 0, {}, {}};
    OutbreakModuleView f2{"reobf2", false, 0, 0, 0, {}, {}};
    std::uint32_t synthetic_conn = 0x70000001u;
    for (const auto& [mid, snap] : snapshots) {
        worker_infos_[mid] = snap.info;
        for (auto s : snap.sessions) {
            s.conn = synthetic_conn++;
            worker_sessions_.push_back(std::move(s));
        }
        for (auto g : snap.games) {
            g.from_worker = true;
            games_[g.world_id] = std::move(g);
        }
        for (auto [ch, cnt] : snap.channels) {
            ch.from_worker = true;
            worker_channel_counts_[ch.id] = cnt;
            channels_[ch.id] = std::move(ch);
        }
        if (snap.outbreak) {
            if (mid == "reobf1") {
                f1 = *snap.outbreak;
                any_ob_running = any_ob_running || snap.info.state == "running";
            } else if (mid == "reobf2") {
                f2 = *snap.outbreak;
                any_ob_running = any_ob_running || snap.info.state == "running";
            }
        }
    }
    if (all_infos.contains("reobf1") || all_infos.contains("reobf2")) {
        outbreak_snapshot_.running = any_ob_running;
        outbreak_snapshot_.reobf1 = std::move(f1);
        outbreak_snapshot_.reobf2 = std::move(f2);
    }
}

void OmegaServer::set_conn_sfco_rsa_public_key(std::uint32_t conn, const std::array<std::uint8_t, 64>& modulus) {
    if (const auto it = conns_.find(conn); it != conns_.end()) {
        it->second.sfco_rsa_public_key = modulus;
        if (it->second.account_id != 0 &&
            std::any_of(modulus.begin(), modulus.end(), [](std::uint8_t v) { return v != 0; })) {
            account_sfco_rsa_public_key_[it->second.account_id] = modulus;
        }
    }
}

void OmegaServer::on_psp_dme_disconnect(std::uint32_t world_id, std::string_view session_key, bool any_left) {
    if (world_id == 0) return;
    const auto git = games_.find(world_id);
    if (git == games_.end() || !games::is_psp_syphon(git->second.app_id)) return;

    Conn* member = nullptr;
    if (!session_key.empty()) {
        for (auto& [cid, c] : conns_) {
            (void)cid;
            if (!c.closing && c.world_id == world_id && c.session_key == session_key) {
                member = &c;
                break;
            }
        }
    }

    if (!any_left || (member && member->id == git->second.host_conn)) {
        close_world(world_id, "dme disconnected");
        broadcast_roster();
        return;
    }
    if (member) {
        leave_world(*member);
        broadcast_roster();
    }
}

std::int32_t OmegaServer::authenticate_sfco_ticket(std::span<const std::uint8_t> ticket,
                                                   std::optional<std::array<std::uint8_t, 16>> open_psid,
                                                   std::uint32_t peer_ip, std::uint32_t* account_id_out,
                                                   std::string* name_out) {
    const auto online_id = parse_sfco_np_ticket_online_id(ticket);
    if (!online_id) return status::AccountNotFound;
    const std::uint64_t now = clock_ ? clock_() : 0;
    const auto* gm = find_game_module("sfco");
    if (!gm) return status::RequestDenied;
    if (peer_ip != 0 && accounts_.active_ban_for_ip(peer_ip, now)) return -953;

    std::string psid_hash;
    if (open_psid && std::any_of(open_psid->begin(), open_psid->end(), [](std::uint8_t v) { return v != 0; })) {
        psid_hash = to_hex(sha256(*open_psid));
    }

    const std::string scope = account_game_scope("sfco");
    const Account* account = accounts_.find(*online_id, scope);
    if (!account) {
        if (gm->status == "disabled") return -953;
        std::uint32_t created_id = 0;
        const AccountStore::HashParams params{random_bytes(16), 1000};
        const auto digest = pbkdf2_sha256(to_hex(random_bytes(15)), params.salt, params.iterations, 32);
        if (accounts_.create_with_digest(*online_id, params, digest, now, &created_id, scope) != CreateResult::Created) {
            return status::AccountNotFound;
        }
        accounts_.set_game_id(created_id, "sfco");
        accounts_.set_accepted_policy(created_id, config_.policy_version);
        if (!psid_hash.empty()) accounts_.set_sfco_psid_hash(created_id, psid_hash);
        if (peer_ip != 0) accounts_.set_last_ip(created_id, peer_ip);
        accounts_dirty_ = true;
        accounts_.save();
        account = accounts_.find(created_id);
        if (!account) return status::AccountNotFound;
        log("accounts: auto-created Combat Ops account '" + account->name + "' (id " + std::to_string(account->id) + ")");
    } else {
        if (account->banned_at(now)) return -953;
        if (!account->can_access_game("sfco", gm->separate_users)) return status::AccountNotFound;
        if (gm->status == "disabled" && !account->can_moderate_game("sfco")) return -953;
        if (!account->sfco_psid_hash.empty()) {
            if (psid_hash.empty() || psid_hash != account->sfco_psid_hash) {
                log("login refused: '" + account->name + "' OpenPSID mismatch");
                return status::InvalidPassword;
            }
        } else if (!psid_hash.empty()) {
            accounts_.set_sfco_psid_hash(account->id, psid_hash);
            accounts_dirty_ = true;
            accounts_.save();
        }
        if (account->accepted_policy != config_.policy_version) {
            accounts_.set_accepted_policy(account->id, config_.policy_version);
            accounts_dirty_ = true;
        }
        if (peer_ip != 0 && account->last_ip != peer_ip) {
            accounts_.set_last_ip(account->id, peer_ip);
            accounts_dirty_ = true;
        }
    }
    if (account_id_out) *account_id_out = account->id;
    if (name_out) *name_out = account->name;
    return status::Success;
}

std::int32_t OmegaServer::authenticate_psp_credentials(std::string_view game_id, std::string_view username,
                                                       std::string_view password, std::uint32_t peer_ip,
                                                       std::uint32_t* account_id_out, std::string* name_out) {
    if (!games::is_psp_syphon_game(game_id)) return status::RequestDenied;
    if (username.empty() || password.empty() || username.size() > 31 || password.size() > 31) {
        return status::AccountNotFound;
    }
    const std::uint64_t now = clock_ ? clock_() : 0;
    const auto* gm = find_game_module(game_id);
    if (!gm) return status::RequestDenied;
    if (peer_ip != 0 && accounts_.active_ban_for_ip(peer_ip, now)) return status::AccountBanned;
    const std::string uname(username);
    if (login_locked(uname, peer_ip, now)) return status::PlayerNotPrivileged;

    const Account* account = nullptr;
    const CheckResult check = accounts_.check(username, password, now, &account, account_game_scope(game_id));
    if (check == CheckResult::NotFound) {
        login_failed(uname, peer_ip, now);
        return status::AccountNotFound;
    }
    if (check == CheckResult::WrongPassword) {
        login_failed(uname, peer_ip, now);
        return status::InvalidPassword;
    }
    if (!account) return status::AccountNotFound;
    if (check == CheckResult::Banned) return status::AccountBanned;
    if (!account->can_access_game(game_id, gm->separate_users)) return status::AccountNotFound;
    if (gm->status == "disabled" && !account->can_moderate_game(game_id)) return status::PlayerNotPrivileged;
    login_failures_.erase(name_key(uname, peer_ip));
    if (account_id_out) *account_id_out = account->id;
    if (name_out) *name_out = account->name;
    return status::Success;
}

std::int32_t OmegaServer::authenticate_sfls_credentials(std::string_view username, std::string_view password,
                                                        std::uint32_t peer_ip, std::uint32_t* account_id_out,
                                                        std::string* name_out) {
    return authenticate_psp_credentials("sfls", username, password, peer_ip, account_id_out, name_out);
}

bool OmegaServer::accept_original_client(std::uint32_t conn, std::int32_t app_id, std::string note,
                                         std::string_view connect_session_key) {
    const auto it = conns_.find(conn);
    if (it == conns_.end() || it->second.kind != ClientKind::Original || it->second.closing) return false;
    Conn& c = it->second;
    c.note = std::move(note);
    c.app_id = app_id;
    c.game_id = app_id == games::kRcuyaNtscAppId || app_id == games::kRcuyaPalAppId ? "rcuya" : game_id_for_app(app_id);
    if (games::is_psp_syphon(app_id) || games::is_psp_syphon_game(c.game_id)) {
        const auto* module = find_game_module(c.game_id);
        if (games::is_psp_syphon(app_id) && games::is_psp_syphon_game(c.game_id) && module && module->status != "disabled") {
            if (connect_session_key.empty()) return true;
            if (connect_session_key.size() == kSessionKeyLength - 1) {
                std::vector<std::uint8_t> key(kSessionKeyLength);
                put_str(key, 0, key.size(), connect_session_key);
                if (resume_original(c, key, 0)) return true;
            }
        }
        log(std::string(c.game_id == "sfdm" ? "Dark Mirror" : (c.game_id == "sfls" ? "Logan's Shadow" : "Combat Ops")) +
            ": refused application or session on conn " + std::to_string(conn));
        c.closing = true;
        return false;
    }
    if (c.game_id == "sfos" || c.game_id == "rcuya") {
        if (c.game_id == "sfos" && !connect_session_key.empty() && c.mgcl_key.empty()) {
            const std::string key(connect_session_key);
            if (!mgcl_.contains(key)) load_handoff_sessions(clock_ ? clock_() : 0);
            if (const auto mit = mgcl_.find(key); mit != mgcl_.end()) {
                mit->second.conn = c.id;
                c.mgcl_key = key;
            }
        }
        if (c.game_id == "rcuya") {
            ensure_default_uya_channels();
            if (!connect_session_key.empty() && !c.account_id) {
                std::vector<std::uint8_t> synth(kSessionKeyOffset + kSessionKeyLength, 0);
                put_str(synth, kSessionKeyOffset, kSessionKeyLength, connect_session_key);
                resume_original(c, synth, kSessionKeyOffset);
            }
        }
        return true;
    }
    if (c.game_id != "socom2" && c.game_id != "killzone" && c.game_id != "tmho") {
        if (const auto* custom_mod = find_game_module(c.game_id); custom_mod && custom_mod->status != "disabled") {
            if (!connect_session_key.empty() && connect_session_key.size() == kSessionKeyLength - 1) {
                std::vector<std::uint8_t> key(kSessionKeyLength);
                put_str(key, 0, key.size(), connect_session_key);
                (void)resume_original(c, key, 0);
            }
            return true;
        }
    }
    log("conn " + std::to_string(conn) + ": no original-client protocol handler for " + c.game_id +
        " (application ID " + std::to_string(app_id) + ")");
    c.closing = true;
    return false;
}

void OmegaServer::player_sign_in(std::uint32_t ip, const std::string& name, const std::string& password,
                                 PlayerSignInDone done, const std::string& totp_code,
                                 std::string_view game_id) {
    const std::string req_game(game_id);
    const auto now = clock_ ? clock_() : 0;
    if (!take_token(login_by_ip_[ip], config_.login_attempts_per_ip, config_.login_attempts_per_ip, now) ||
        !take_token(login_by_name_[lower_name(name)], config_.login_attempts_per_account,
                    config_.login_attempts_per_account, now)) {
        ++abuse_.login_refused;
        log("abuse: player web sign-in from " + ipv4_text(ip) + " refused by login attempt limit");
        PlayerSignIn r; r.error = "too many sign-in attempts; wait a minute"; r.throttled = true;
        done(std::move(r));
        return;
    }
    if (login_locked(name, ip, now)) {
        PlayerSignIn r; r.error = "too many failed sign-ins; try again later"; r.throttled = true;
        done(std::move(r));
        return;
    }
    if (!AccountStore::valid_name(name) || !AccountStore::valid_password(password)) {
        PlayerSignIn r; r.error = "denied";
        done(std::move(r));
        return;
    }
    const std::string scope = req_game.empty() ? std::string{} : account_game_scope(req_game);
    // hash_params supplies the equal-cost dummy salt for an unknown name.
    const auto params = accounts_.hash_params(name, scope);
    ++hash_pending_;
    ++hash_jobs_;
    PasswordDone finish = [this, ip, name, totp_code, req_game, scope, done=std::move(done)](std::vector<std::uint8_t> digest) mutable {
        --hash_pending_;
        const auto at = clock_ ? clock_() : 0;
        const Account* account = nullptr;
        const auto check = accounts_.check_digest(name, digest, at, &account, scope);
        PlayerSignIn r;
        const auto* gm = req_game.empty() ? nullptr : find_game_module(req_game);
        if (check == CheckResult::NotFound || check == CheckResult::WrongPassword) {
            login_failed(name, ip, at);
            r.error = "denied";
            log("player web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": wrong name or password");
        } else if (check == CheckResult::Banned || !account) {
            r.error = "denied";
            log("player web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": banned");
        } else if (gm && !account->can_access_game(req_game, gm->separate_users)) {
            r.error = "this account is registered for a different game module";
            log("player web sign-in refused for '" + name + "': game mismatch (" + account->game_id + " vs " + req_game + ")");
        } else if (!account->totp_secret.empty() && totp_code.empty()) {
            r.mfa_required = true;
            r.error = "Enter your 6-digit authenticator app code.";
        } else if (!account->totp_secret.empty() && !accounts_.verify_and_consume_totp(account->id, totp_code, at)) {
            login_failed(name, ip, at);
            r.mfa_required = true;
            r.error = "invalid authenticator code";
            log("player web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": bad MFA code");
        } else {
            if (!account->totp_secret.empty()) {
                try { accounts_.save(); }
                catch (const std::exception& e) {
                    log(std::string("player web MFA save failed: ") + e.what());
                    r.error = "sign-in temporarily unavailable";
                    done(std::move(r));
                    return;
                }
            }
            login_failures_.erase(name_key(name, ip));
            r.ok = true; r.account_id = account->id; r.name = account->name;
            r.game_id = std::string(account->effective_game());
            log("player web sign-in: " + account->name + " from " + ipv4_text(ip));
        }
        done(std::move(r));
    };
    PasswordWork work = [password, params] { return pbkdf2_sha256(password, params.salt, params.iterations, 32); };
    if (hash_runner_) hash_runner_(std::move(work), std::move(finish));
    else finish(work());
}

void OmegaServer::player_register(std::uint32_t ip, const std::string& name, const std::string& password,
                                  std::uint32_t accepted_policy, PlayerSignInDone done,
                                  std::string_view game_id) {
    const std::string req_game = game_id.empty() ? std::string("sfos") : std::string(game_id);
    const std::string scope = account_game_scope(req_game);
    const auto now = clock_ ? clock_() : 0;
    auto refuse = [&](std::string error, bool throttled=false) {
        PlayerSignIn r; r.error = std::move(error); r.throttled = throttled;
        done(std::move(r));
    };
    if (!config_.player_registration_enabled) return refuse("registration is disabled");
    if (accepted_policy != config_.policy_version) return refuse("the policy changed; read and accept the current version");
    if (!take_token(login_by_ip_[ip], config_.login_attempts_per_ip, config_.login_attempts_per_ip, now)) {
        ++abuse_.login_refused;
        return refuse("too many registration attempts; wait a minute", true);
    }
    auto& times = registrations_[ip];
    times.erase(std::remove_if(times.begin(), times.end(), [&](std::uint64_t t) { return t + 3600 <= now; }), times.end());
    if (config_.registrations_per_hour > 0 && static_cast<int>(times.size()) >= config_.registrations_per_hour)
        return refuse("too many registrations from this address; try again later", true);
    if (!AccountStore::valid_name(name)) return refuse("invalid account name");
    if (!AccountStore::valid_password(password)) return refuse("invalid password");
    if (scope.empty() ? accounts_.find(name) : accounts_.find_exact_game(name, scope))
        return refuse("account name is taken");
    const auto params = accounts_.new_hash_params();
    ++hash_pending_;
    ++hash_jobs_;
    PasswordDone finish = [this, ip, name, accepted_policy, params, req_game, scope,
                           done=std::move(done)](std::vector<std::uint8_t> digest) mutable {
        --hash_pending_;
        PlayerSignIn r;
        const auto at = clock_ ? clock_() : 0;
        auto& completed = registrations_[ip];
        completed.erase(std::remove_if(completed.begin(), completed.end(),
            [&](std::uint64_t t) { return t + 3600 <= at; }), completed.end());
        if (!config_.player_registration_enabled) r.error = "registration is disabled";
        else if (accepted_policy != config_.policy_version) r.error = "the policy changed; read and accept the current version";
        else if (config_.registrations_per_hour > 0 &&
                 static_cast<int>(completed.size()) >= config_.registrations_per_hour) {
            r.error = "too many registrations from this address; try again later";
            r.throttled = true;
        }
        else if (scope.empty() ? accounts_.find(name) : accounts_.find_exact_game(name, scope))
            r.error = "account name is taken";
        else {
            const auto before = accounts_;
            std::uint32_t id = 0;
            const auto result = accounts_.create_with_digest(name, params, digest, at, &id, scope);
            if (result == CreateResult::Created && accounts_.set_accepted_policy(id, accepted_policy)) {
                accounts_.set_game_id(id, req_game);
                bool persisted = false;
                try {
                    // The portal must not report success until the same account
                    // file read by the game has been atomically persisted.
                    accounts_.save();
                    persisted = true;
                } catch (const std::exception& e) {
                    accounts_ = before;
                    r.error = "registration temporarily unavailable";
                    log(std::string("player web account save failed: ") + e.what());
                }
                if (persisted) {
                    completed.push_back(at);
                    r.ok = true; r.account_id = id; r.name = accounts_.find(id)->name; r.game_id = req_game;
                    log("player web account created: " + r.name + " (id " + std::to_string(id) + ", game " + req_game + ")");
                }
            } else {
                accounts_ = before;
                r.error = result == CreateResult::NameTaken ? "account name is taken" : "registration failed";
            }
        }
        done(std::move(r));
    };
    PasswordWork work = [password, params] { return pbkdf2_sha256(password, params.salt, params.iterations, 32); };
    if (hash_runner_) hash_runner_(std::move(work), std::move(finish));
    else finish(work());
}

void OmegaServer::player_reset_password_mfa(std::uint32_t ip, const std::string& name, const std::string& totp_code,
                                            const std::string& new_password, PlayerSignInDone done,
                                            std::string_view game_id) {
    const auto now = clock_ ? clock_() : 0;
    auto refuse = [&](std::string error, bool throttled = false) {
        PlayerSignIn r;
        r.error = std::move(error);
        r.throttled = throttled;
        done(std::move(r));
    };
    if (!take_token(login_by_ip_[ip], config_.login_attempts_per_ip, config_.login_attempts_per_ip, now) ||
        !take_token(login_by_name_[lower_name(name)], config_.login_attempts_per_account,
                    config_.login_attempts_per_account, now)) {
        ++abuse_.login_refused;
        log("abuse: player MFA password reset from " + ipv4_text(ip) + " refused by login attempt limit");
        return refuse("too many attempts; wait a minute", true);
    }
    if (login_locked(name, ip, now)) return refuse("too many failed attempts; try again later", true);
    if (!AccountStore::valid_name(name) || !AccountStore::valid_password(new_password))
        return refuse("invalid account name or password");
    const std::string scope = game_id.empty() ? std::string{} : account_game_scope(game_id);
    const Account* account = accounts_.find(name, scope);
    if (!account || account->banned_at(now) ||
        !verify_totp(account->totp_secret, totp_code, now, account->totp_last_step, nullptr)) {
        login_failed(name, ip, now);
        log("player web MFA password reset refused for '" + name + "' from " + ipv4_text(ip));
        return refuse("invalid account name or authenticator code (MFA must be enabled on the account)");
    }
    const auto params = accounts_.new_hash_params();
    ++hash_pending_;
    ++hash_jobs_;
    PasswordDone finish = [this, ip, totp_code, original = *account, params,
                           done = std::move(done)](std::vector<std::uint8_t> digest) mutable {
        --hash_pending_;
        PlayerSignIn r;
        const auto now = clock_ ? clock_() : 0;
        const auto* current = accounts_.find(original.id);
        if (!current || current->banned_at(now) || current->name != original.name ||
            current->salt_hex != original.salt_hex || current->digest_hex != original.digest_hex ||
            current->iterations != original.iterations || current->totp_secret != original.totp_secret) {
            r.error = "account changed; retry password reset";
            done(std::move(r));
            return;
        }
        const auto before = accounts_;
        if (!accounts_.verify_and_consume_totp(original.id, totp_code, now)) {
            login_failed(original.name, ip, now);
            r.error = "invalid account name or authenticator code (MFA must be enabled on the account)";
            done(std::move(r));
            return;
        }
        if (!accounts_.set_password_with_digest(original.id, params, digest)) {
            accounts_ = before;
            log("player web MFA password reset could not set password for '" + original.name + "'");
            r.error = "password reset failed";
            done(std::move(r));
            return;
        }
        try {
            accounts_.save();
        } catch (const std::exception& e) {
            accounts_ = before;
            r.error = "password save failed";
            log(std::string("player web MFA password save failed: ") + e.what());
            done(std::move(r));
            return;
        }
        login_failures_.erase(name_key(original.name, ip));
        r.ok = true;
        r.account_id = original.id;
        r.name = original.name;
        log("player web password reset via MFA: " + original.name + " from " + ipv4_text(ip));
        done(std::move(r));
    };
    PasswordWork work = [new_password, params] {
        return pbkdf2_sha256(new_password, params.salt, params.iterations, 32);
    };
    if (hash_runner_) hash_runner_(std::move(work), std::move(finish));
    else finish(work());
}

bool OmegaServer::account_enable_mfa(std::uint32_t account_id, std::string_view base32_secret,
                                     std::string_view totp_code, std::string* error) {
    const Account* a = accounts_.find(account_id);
    if (!a) {
        if (error) *error = "account not found";
        return false;
    }
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::uint64_t matched = 0;
    if (!verify_totp(base32_secret, totp_code, now, 0, &matched)) {
        if (error) *error = "invalid 6-digit authenticator code";
        return false;
    }
    if (!accounts_.set_totp(a->id, base32_secret)) {
        if (error) *error = "invalid MFA secret";
        return false;
    }
    (void)accounts_.verify_and_consume_totp(a->id, totp_code, now);
    accounts_.save();
    log("mfa enabled for account " + a->name);
    return true;
}

bool OmegaServer::account_disable_mfa(std::uint32_t account_id, std::string_view totp_code, std::string* error) {
    const Account* a = accounts_.find(account_id);
    if (!a) {
        if (error) *error = "account not found";
        return false;
    }
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (!a->totp_secret.empty() && !accounts_.verify_and_consume_totp(a->id, totp_code, now)) {
        if (error) *error = "invalid 6-digit authenticator code";
        return false;
    }
    accounts_.set_totp(a->id, "");
    accounts_.save();
    log("mfa disabled for account " + a->name);
    return true;
}

void OmegaServer::admin_sign_in(std::uint32_t ip, const std::string& name, const std::string& password,
                                std::function<void(AdminSignIn)> done, const std::string& totp_code) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    auto refuse = [&](const std::string& error, const std::string& why) {
        log("admin web sign-in refused for '" + (name.empty() ? std::string("<admin token>") : name) + "' from " +
            ipv4_text(ip) + ": " + why);
        AdminSignIn r;
        r.error = error;
        done(std::move(r));
    };
    if (name.empty()) {  // the admin token, through the same throttle as ext::AdminCommand's `token`
        if (config_.admin_token.empty()) return refuse("no admin_token is set; sign in with an admin account", "no admin_token");
        if (const std::uint64_t locked = login_locked("<admin token>", ip, now))
            return refuse("too many failed sign-ins; try again in " + std::to_string(locked) + " s",
                          "locked for " + std::to_string(locked) + " s (failed logins)");
        if (!equal_digest(sha256(password), sha256(config_.admin_token))) {
            login_failed("<admin token>", ip, now);
            return refuse("denied", "wrong token");  // the attempt is not logged (it may be a near miss)
        }
        log("admin web sign-in: token from " + ipv4_text(ip));
        AdminSignIn r;
        r.ok = true;
        r.who = "token";
        r.role = "admin";
        done(std::move(r));
        return;
    }
    // The account login's limits (on_login): the attempt rate buckets, then the failed-login throttle.
    std::string why;
    if (!take_token(login_by_ip_[ip], config_.login_attempts_per_ip, config_.login_attempts_per_ip, now))
        why = "login_attempts_per_ip=" + std::to_string(config_.login_attempts_per_ip);
    else if (!take_token(login_by_name_[lower_name(name)], config_.login_attempts_per_account,
                         config_.login_attempts_per_account, now))
        why = "login_attempts_per_account=" + std::to_string(config_.login_attempts_per_account);
    if (!why.empty()) {
        ++abuse_.login_refused;
        return refuse("too many sign-in attempts; wait a minute", "abuse: over " + why + "/min");
    }
    if (const std::uint64_t locked = login_locked(name, ip, now))
        return refuse("too many failed sign-ins; try again in " + std::to_string(locked) + " s",
                      "locked for " + std::to_string(locked) + " s (failed logins)");
    const Account* staff_candidate = resolve_admin_account(name);
    if (!staff_candidate || (!staff_candidate->admin && !staff_candidate->moderator && staff_candidate->mod_games.empty())) {
        for (const auto& a : accounts_.accounts()) {
            if ((a.admin || a.moderator || !a.mod_games.empty()) && lower_name(a.name) == lower_name(name)) {
                staff_candidate = &a;
                break;
            }
        }
    }
    const AccountStore::HashParams params = staff_candidate
                                                ? AccountStore::HashParams{from_hex(staff_candidate->salt_hex),
                                                                           staff_candidate->iterations}
                                                : accounts_.hash_params(name);
    const std::uint32_t candidate_id = staff_candidate ? staff_candidate->id : 0;
    ++hash_pending_;
    ++hash_jobs_;
    PasswordDone finish = [this, ip, name, candidate_id, totp_code, done](std::vector<std::uint8_t> digest) {
        --hash_pending_;
        const std::uint64_t at = clock_ ? clock_() : 0;
        const Account* account = candidate_id ? accounts_.find(candidate_id) : nullptr;
        CheckResult check = CheckResult::NotFound;
        if (account) {
            if (!equal_digest(digest, from_hex(account->digest_hex))) check = CheckResult::WrongPassword;
            else if (account->banned_at(at)) check = CheckResult::Banned;
            else check = CheckResult::Ok;
        } else {
            check = accounts_.check_digest(name, digest, at, &account);
        }
        AdminSignIn r;
        if (check == CheckResult::NotFound || check == CheckResult::WrongPassword) {
            login_failed(name, ip, at);
            r.error = "denied";
            log("admin web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": wrong name or password");
        } else if (check == CheckResult::Banned || !account ||
                   (!account->admin && !account->moderator && account->mod_games.empty())) {
            r.error = "denied";
            log("admin web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": " +
                (check == CheckResult::Banned ? "banned" : "not an admin or moderator"));
        } else if (!account->totp_secret.empty() && totp_code.empty()) {
            r.mfa_required = true;
            r.error = "Enter your 6-digit authenticator app code.";
        } else if (!account->totp_secret.empty() && !accounts_.verify_and_consume_totp(account->id, totp_code, at)) {
            login_failed(name, ip, at);
            r.mfa_required = true;
            r.error = "invalid authenticator code";
            log("admin web sign-in refused for '" + name + "' from " + ipv4_text(ip) + ": bad MFA code");
        } else {
            if (!account->totp_secret.empty()) {
                try { accounts_.save(); }
                catch (const std::exception& e) {
                    log(std::string("admin web MFA save failed: ") + e.what());
                    r.error = "sign-in temporarily unavailable";
                    done(std::move(r));
                    return;
                }
            }
            login_failures_.erase(name_key(name, ip));
            r.ok = true;
            r.who = account->name;
            r.role = account->admin ? "admin" : (account->moderator ? "moderator" : "game_moderator");
            r.mod_games = account->mod_games;
            log("admin web sign-in: " + account->name + " (" + r.role + ") from " + ipv4_text(ip));
        }
        done(std::move(r));
    };
    PasswordWork work = [password, params] { return pbkdf2_sha256(password, params.salt, params.iterations, 32); };
    if (hash_runner_) hash_runner_(std::move(work), std::move(finish));
    else finish(work());
}

std::vector<ServerPlayer> OmegaServer::players() const {
    std::vector<ServerPlayer> out;
    for (const auto& [id, c] : conns_)
        if (c.account_id)
            out.push_back({id, c.account_id, c.name, c.platform(), c.world_id, c.admin, c.moderator, c.kind,
                           c.hello.os, c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id});
    for (const auto& ws : worker_sessions_)
        if (ws.account_id)
            out.push_back({ws.conn, ws.account_id, ws.name, ws.platform, ws.world_id, ws.admin, ws.moderator,
                           ws.kind, ws.os, ws.game_id});
    return out;
}

// ---- Checkpoint 132on2g: the graceful shutdown / restart (ONLINE_DEPLOY.md "Stopping and restarting") ------------

void OmegaServer::request_stop(Lifecycle kind, std::uint64_t seconds, std::string reason) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (kind == Lifecycle::None) {
        if (stop_.kind == Lifecycle::None) return;
        const std::string cancel_msg = "The server " + std::string(stop_.kind == Lifecycle::Restart ? "restart" : "shutdown") + " was cancelled.";
        log("lifecycle: the " + std::string(stop_.kind == Lifecycle::Restart ? "restart" : "shutdown") + " was cancelled");
        for (const auto& [id, c] : conns_)
            if (c.account_id) server_message(c, notice::Shutdown, cancel_msg);
        for (const auto& [wid, _] : games_)
            send_match_chat(wid, "Server", cancel_msg);
        stop_ = Stop{};
        return;
    }
    stop_.kind = kind;
    stop_.due = now + seconds;
    stop_.reason = std::move(reason);
    stop_.last_warned = ~0ull;
    log("lifecycle: " + std::string(kind == Lifecycle::Restart ? "restart" : "shutdown") + " in " +
        std::to_string(seconds) + " s" + (stop_.reason.empty() ? std::string() : " (" + stop_.reason + ")"));
    tick();
}

void OmegaServer::recover_deleted_accounts() {
    const auto now = clock_ ? clock_() : 0;
    if (now < deletion_retry_at_) return;
    deletion_retry_at_ = now + 5;
    for (const auto id : accounts_.deleted_ids()) {
        if (cleaned_deletions_.contains(id)) continue;
        stats_.forget(id);
        social_.forget(id);
        try { stats_.save(); social_.save(); cleaned_deletions_.insert(id); }
        catch (const std::exception& e) { log(std::string("account deletion cleanup pending: ") + e.what()); }
    }
}

std::string OmegaServer::delete_account(std::uint32_t id, std::string_view name, std::string_view who) {
    const auto* found = accounts_.find(id);
    if (!found || found->name != name) return "delete_account: account changed; refresh the list";
    if (who == found->name) return "delete_account: cannot delete your own admin account";
    // Persist the deletion intent before touching any secondary store. Startup
    // replays it, so a crash or failed secondary save cannot resurrect the account.
    const auto before = accounts_;
    accounts_.erase(id);
    try { accounts_.save(); }
    catch (const std::exception&) { accounts_ = before; return "delete_account: could not save deletion"; }
    std::vector<std::uint32_t> connections;
    for (const auto& [key,c] : conns_) if (c.account_id == id) connections.push_back(key);
    for (auto key : connections) if (auto it = conns_.find(key); it != conns_.end()) kick_conn(it->second, "account deleted");
    std::erase_if(resumable_, [id](const auto& kv) { return kv.second.account == id; });
    account_channel_.erase(id);
    std::erase_if(pending_joins_, [&](const auto& kv) { return std::find(connections.begin(), connections.end(), kv.second.joiner) != connections.end(); });
    for (auto& [world,g] : games_) { g.results.erase(id); }
    deletion_retry_at_ = 0;
    recover_deleted_accounts();
    log("admin account deletion: " + std::string(name) + " by " + std::string(who));
    return cleaned_deletions_.contains(id) ? "deleted account and statistics" : "delete_account: account disabled; statistics cleanup pending retry";
}

void OmegaServer::reconcile_shared_accounts() {
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::erase_if(resumable_, [&](const auto& kv) {
        const auto* account = accounts_.find(kv.second.account);
        return !account || (account->banned_at(now) && !kv.second.banned_login);
    });
    for (auto& [id, c] : conns_) {
        if (!c.account_id || c.closing) continue;
        const auto* account = accounts_.find(c.account_id);
        const auto* game = find_game_module(c.game_id);
        if (!account || (game && !account->can_access_game(game->id, game->separate_users))) {
            kick_conn(c, "account access revoked");
            continue;
        }
        c.admin = account->admin;
        c.moderator = account->moderator;
        if (account->banned_at(now) && !c.banned_login && !c.ban_kick_until)
            ban_kick_conn(c, account->ban_until, account->ban_reason, now);
    }
}

void OmegaServer::tick(bool maintain_player_data) {
    const std::uint64_t now = clock_ ? clock_() : 0;
    for (auto& [id, c] : conns_) {
        if (c.ban_kick_until && now >= c.ban_kick_until && !c.closing) {
            c.ban_kick_until = 0;
            c.closing = true;
            if (close_) close_(id);
        }
    }
    if (maintain_player_data) recover_deleted_accounts();
    p2p_relay_.poll();
    sync_worker_region_state(now);
    maintain(now);
    flush_roster();
    poll_uya_discord_games(now);
    poll_outbreak_discord_games(now);
    poll_sfos_discord_runtime(now);
    if (maintain_player_data) flush_stores(false);
    if (stop_.kind == Lifecycle::None) return;
    const std::uint64_t left = stop_.due > now ? stop_.due - now : 0;
    if (left == 0) return;
    // The first warning at once, then at each mark passed (60, 30, 10, 5 seconds left).
    std::uint64_t mark = left > 60 ? 1000000 : left;
    for (const std::uint64_t m : {60ull, 30ull, 10ull, 5ull})
        if (left <= m) mark = m;
    if (stop_.last_warned != ~0ull && mark >= stop_.last_warned) return;
    stop_.last_warned = mark;
    const std::string what = stop_.kind == Lifecycle::Restart ? "restarts" : "shuts down";
    const std::string text = "The server " + what + " in " + std::to_string(left) + " s" +
                             (stop_.reason.empty() ? std::string(".") : ": " + stop_.reason);
    for (const auto& [id, c] : conns_)
        if (c.account_id) server_message(c, notice::Shutdown, text);
    for (const auto& [wid, _] : games_)
        send_match_chat(wid, "Server", text);
    log("lifecycle: warned " + std::to_string(players().size()) + " player(s): " + text);
}

OmegaServer::Lifecycle OmegaServer::lifecycle_due() const {
    if (stop_.kind == Lifecycle::None) return Lifecycle::None;
    const std::uint64_t now = clock_ ? clock_() : 0;
    return now >= stop_.due ? stop_.kind : Lifecycle::None;
}

void OmegaServer::shutdown_sessions(const std::string& reason) {
    std::vector<std::uint32_t> worlds;
    for (const auto& [id, g] : games_) worlds.push_back(id);
    for (const std::uint32_t w : worlds) close_world(w, "server shutdown");  // each played game's result is kept
    for (auto& [id, c] : conns_) {
        if (c.account_id) server_message(c, notice::Shutdown, reason);
        log_out(c, "server shutdown");
        c.closing = true;
        if (close_) close_(id);
    }
    flush_stats();
    save_social();
    sfco_missions_.flush();
    sfls_missions_.flush();
    flush_stores(true);
    log("lifecycle: " + std::to_string(conns_.size()) + " connection(s) closed (" + reason + ")");
    stop_ = Stop{};
}

std::string OmegaServer::stop_command(const std::vector<std::string>& w, std::string_view line, bool restart) {
    const Lifecycle kind = restart ? Lifecycle::Restart : Lifecycle::Shutdown;
    if (w.size() >= 2 && w[1] == "cancel") {
        if (stop_.kind == Lifecycle::None) return "nothing to cancel";
        request_stop(Lifecycle::None, 0, {});
        return "cancelled";
    }
    std::uint64_t seconds = 60;
    std::size_t reason_from = 1;
    if (w.size() >= 2) {
        if (w[1] == "now") {
            seconds = 0, reason_from = 2;
        } else if (const auto d = parse_ban_duration(w[1]); d && *d != kBanForever) {
            seconds = *d, reason_from = 2;
        } else if (w[1] == "0") {
            seconds = 0, reason_from = 2;
        }
    }
    request_stop(kind, seconds, rest_after(line, reason_from));
    return std::string(restart ? "restart" : "shutdown") + " in " + std::to_string(seconds) + " s" +
           (restart ? " (in-process: the stores, the config file's keys and the policy are read again; bind / port / "
                      "relay_port changes need a process restart)"
                    : "");
}

// The console's `contacts <name>` / `recent <name>` / `filter [on|off|test <text>]`.
std::string OmegaServer::social_command(const std::vector<std::string>& w) {
    std::ostringstream out;
    if (w[0] == "filter") {
        if (w.size() >= 2 && w[1] == "test") {
            std::string text;
            for (std::size_t i = 2; i < w.size(); ++i) text += (i > 2 ? " " : "") + w[i];
            return chat_filter_.apply(text);
        }
        if (w.size() >= 2) {
            bool on = false;
            if (!flag_word(w[1], on)) return "filter: on | off | test <text>";
            config_.chat_filter = on;
            log("admin: chat_filter=" + std::string(on ? "1" : "0"));
        }
        std::size_t own = 0;
        for (const auto& [id, c] : conns_)
            if (c.chat_filter) ++own;
        out << "chat_filter=" << (config_.chat_filter ? 1 : 0) << " (" << chat_filter_.size() << " words; " << own
            << " session(s) chose their own)";
        return out.str();
    }
    if (w.size() < 2) return w[0] + " <name>";
    const Account* a = resolve_admin_account(w[1]);
    if (!a) return w[0] + ": no account '" + w[1] + "'";
    auto name_of = [&](std::uint32_t id) {
        const Account* o = accounts_.find(id);
        return o ? o->name : "#" + std::to_string(id);
    };
    if (w[0] == "contacts") {
        out << a->name << ": " << social_.contacts(a->id).size() << " contact(s)";
        for (const auto id : social_.contacts(a->id)) out << "\n  " << name_of(id) << (conn_of_account(id) ? " (online)" : "");
        out << "\n  pending invitations to " << a->name << ": " << social_.invitations(a->id).size();
        for (const auto& i : social_.invitations(a->id)) out << "\n    from " << name_of(i.from) << " at " << i.when;
    } else {
        out << a->name << ": " << social_.recent(a->id).size() << " recent player(s)";
        for (const auto& r : social_.recent(a->id))
            out << "\n  " << name_of(r.account) << " (world " << r.world << ", at " << r.when << ")";
    }
    return out.str();
}

// PORT-ONLY (132on2f): the console's `status` (ONLINE_DEPLOY.md §6): one health summary for operators and monitors.
std::string OmegaServer::limits_text(std::uint64_t now) const {
    std::ostringstream out;
    out << "max_conns_per_ip=" << config_.max_conns_per_ip << " message_rate=" << config_.message_rate
        << " message_burst=" << config_.message_burst << " login_failures=" << config_.login_failures
        << " login_window=" << config_.login_window << " login_lockout=" << config_.login_lockout
        << " registrations_per_hour=" << config_.registrations_per_hour
        << " login_attempts_per_ip=" << config_.login_attempts_per_ip
        << " login_attempts_per_account=" << config_.login_attempts_per_account
        << " chat_per_minute=" << config_.chat_per_minute << " chat_burst=" << config_.chat_burst
        << " chat_per_minute_ip=" << config_.chat_per_minute_ip << " chat_flood_kick=" << config_.chat_flood_kick
        << " flood_block_after=" << config_.flood_block_after << " flood_window=" << config_.flood_window
        << " flood_block=" << config_.flood_block;
    for (const auto& [key, f] : login_failures_)
        if (f.locked_until > now)
            out << "\n  locked: " << key << " for " << (f.locked_until - now) << " s (" << f.count << " failures)";
        else
            out << "\n  failures: " << key << " " << f.count;
    for (const auto& [ip, f] : floods_) {
        out << "\n  " << (f.blocked_until > now ? "blocked: " : "floods: ") << ipv4_text(ip);
        if (f.blocked_until > now) out << " for " << (f.blocked_until - now) << " s";
        out << " (" << f.times.size() << " flood disconnect(s))";
    }
    const AbuseCounters& a = abuse_;
    out << "\n  since the start: " << a.login_refused << " login attempt(s) refused, " << a.chat_dropped
        << " chat message(s) dropped, " << a.chat_kicks << " chat flood kick(s), " << a.flood_disconnects
        << " flood disconnect(s), " << a.blocks << " address block(s), " << a.blocked_connects
        << " connection(s) from blocked addresses";
    return out.str();
}

void OmegaServer::note_tick(std::uint64_t busy_us, std::size_t frames) {
    if (tick_busy_.size() < kTickSamples) tick_busy_.resize(kTickSamples, 0);
    tick_busy_[tick_next_] = static_cast<std::uint32_t>(std::min<std::uint64_t>(busy_us, 0xFFFFFFFFu));
    tick_next_ = (tick_next_ + 1) % kTickSamples;
    ++ticks_;
    tick_frames_ += frames;
}

OmegaServer::TickSummary OmegaServer::tick_summary() const {
    TickSummary s;
    s.ticks = ticks_;
    s.frames = tick_frames_;
    s.samples = static_cast<std::size_t>(std::min<std::uint64_t>(ticks_, kTickSamples));
    if (!s.samples) return s;
    std::vector<std::uint32_t> v(tick_busy_.begin(), tick_busy_.begin() + static_cast<std::ptrdiff_t>(s.samples));
    std::sort(v.begin(), v.end());
    auto at = [&](double q) { return v[std::min(v.size() - 1, static_cast<std::size_t>(q * static_cast<double>(v.size())))] / 1000.0; };
    s.p50_ms = at(0.50);
    s.p99_ms = at(0.99);
    s.max_ms = v.back() / 1000.0;
    return s;
}

std::string OmegaServer::status_text(std::uint64_t now) const {
    std::ostringstream out;
    const std::uint64_t up = now > started_at_ ? now - started_at_ : 0;
    char clock_text[32];
    std::snprintf(clock_text, sizeof clock_text, "%llud %02llu:%02llu:%02llu", static_cast<unsigned long long>(up / 86400),
                  static_cast<unsigned long long>(up / 3600 % 24), static_cast<unsigned long long>(up / 60 % 60),
                  static_cast<unsigned long long>(up % 60));
    std::size_t port_conns = 0, original_conns = 0, logged_in = 0, in_game = 0, admins = 0;
    for (const auto& [id, c] : conns_) {
        (c.kind == ClientKind::Original ? original_conns : port_conns)++;
        if (c.account_id) {
            ++logged_in;
            if (c.world_id) ++in_game;
            if (c.admin) ++admins;
        }
    }
    std::size_t game_players = 0;
    for (const auto& [id, g] : games_) game_players += g.players.size();
    std::size_t banned = 0;
    for (const auto& a : accounts_.accounts())
        if (a.banned_at(now)) ++banned;
    std::size_t locks = 0;
    for (const auto& [key, f] : login_failures_)
        if (f.locked_until > now) ++locks;
    out << "status ok: " << config_.server_name << ", up " << clock_text << " (" << up << " s, since unix " << started_at_
        << ")\n  connections " << conns_.size() << " (port " << port_conns << ", original " << original_conns
        << "), players logged in " << logged_in << " (in a game " << in_game << ", admins " << admins << ")\n  games "
        << games_.size() << " (" << game_players << " players in them, max_players " << config_.max_players
        << ")\n  accounts " << accounts_.accounts().size() << " (banned " << banned << "), failed-login locks " << locks
        << "\n  statistics: " << stats_.records().size() << " records, " << stats_.results().size() << " results"
        << (stats_dirty_ ? " (unsaved changes)" : "") << "\n  ";
    if (relay_) {
        const auto& s = relay_->stats();
        out << "relay: UDP port " << relay_port_ << ", endpoints " << relay_->endpoint_count() << "/"
            << relay_->limits().max_endpoints << ", datagrams received " << s.received << ", forwarded " << s.forwarded
            << " (" << s.forwarded_bytes << " bytes), dropped "
            << (s.dropped_bad + s.dropped_token + s.dropped_world + s.dropped_unregistered + s.dropped_rate);
    } else {
        out << "relay: off (relay_port=0)";
    }
    std::size_t contacts = 0, invitations = 0;
    for (const auto& a : accounts_.accounts()) {
        contacts += social_.contacts(a.id).size();
        invitations += social_.invitations(a.id).size();
    }
    out << "\n  social: " << contacts << " contact entries, " << invitations << " pending invitation(s); chat_filter="
        << (config_.chat_filter ? 1 : 0);
    std::size_t blocked = 0;
    for (const auto& [ip, f] : floods_)
        if (f.blocked_until > now) ++blocked;
    out << "\n  abuse: " << blocked << " blocked address(es); since the start " << abuse_.login_refused
        << " login attempt(s) refused, " << abuse_.chat_dropped << " chat message(s) dropped, "
        << abuse_.flood_disconnects << " flood disconnect(s)";
    if (const TickSummary t = tick_summary(); t.ticks) {
        char text[256];
        std::snprintf(text, sizeof text, "\n  tick: %llu loop iterations, %llu frames; work per iteration (last %zu) p50 %.3f ms, p99 %.3f ms, max %.3f ms",
                      static_cast<unsigned long long>(t.ticks), static_cast<unsigned long long>(t.frames), t.samples,
                      t.p50_ms, t.p99_ms, t.max_ms);
        out << text;
    }
    if (process_info_) out << "\n  process: " << process_info_();
    out << "\n  password work (PBKDF2): " << hash_jobs_ << " job(s) since the start, " << hash_pending_ << " pending"
        << (hash_runner_ ? " (worker threads)" : " (inline)");
    if (stop_.kind != Lifecycle::None)
        out << "\n  " << (stop_.kind == Lifecycle::Restart ? "restart" : "shutdown") << " pending in "
            << (stop_.due > now ? stop_.due - now : 0) << " s" << (stop_.reason.empty() ? "" : ": " + stop_.reason);
    return out.str();
}

namespace {

std::string discord_json_str(std::string_view s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char hex[8];
            std::snprintf(hex, sizeof hex, "\\u%04x", c);
            out += hex;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
    return out;
}

std::string format_iso8601_utc(std::uint64_t unix_sec) {
    const std::int64_t z = static_cast<std::int64_t>(unix_sec / 86400) + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t y = static_cast<std::int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) ++y;
    const unsigned tod = static_cast<unsigned>(unix_sec % 86400);
    char buf[64]{};
    std::snprintf(buf, sizeof buf, "%04lld-%02u-%02uT%02u:%02u:%02uZ", static_cast<long long>(y), m, d,
                  tod / 3600, (tod % 3600) / 60, tod % 60);
    return buf;
}

std::string format_duration_hms(std::uint64_t sec) {
    const auto h = sec / 3600;
    const auto m = (sec % 3600) / 60;
    const auto s = sec % 60;
    if (h > 0) return std::to_string(h) + "h " + std::to_string(m) + "m " + std::to_string(s) + "s";
    if (m > 0) return std::to_string(m) + "m " + std::to_string(s) + "s";
    return std::to_string(s) + "s";
}

}  // namespace

std::string discord_dns_content(std::string_view public_ip, bool is_uya) {
    const std::string ip(public_ip.empty() ? "127.0.0.1" : public_ip);
    return is_uya ? "**DNS:** `" + ip + "`" : "**DNS:**\n```\n" + ip + "\n```";
}

std::string discord_sfos_image_payload(std::string_view dns_content, std::string_view bot_name, bool edit) {
    // Components V2: one container holds a copyable Text Display and a single-image Media Gallery.
    std::string json = "{";
    if (!edit) json += R"("username":)" + discord_json_str(bot_name.empty() ? "Omega Server" : bot_name) + ",";
    json += R"("flags":32768,"allowed_mentions":{"parse":[]},"components":[{"type":17,"components":[)"
            R"({"type":10,"content":)" + discord_json_str(dns_content) +
            R"(},{"type":12,"items":[{"media":{"url":"attachment://card.png"}}]}]}],)"
            R"("attachments":[{"id":0,"filename":"card.png"}]})";
    return json;
}

std::string OmegaServer::build_discord_game_payload(const ServerGame& g, bool ended, std::uint64_t duration_seconds,
                                                    std::string_view end_reason, bool is_test) const {
    const auto& card = config_.discord_card;
    const auto fields = parse_game_name(g.game_name);
    std::string host_name = fields ? fields->name : std::string();
    if (host_name.empty()) {
        if (const Account* a = accounts_.find(g.host_account)) host_name = a->name;
        else host_name = g.game_name.empty() ? "Agent" : g.game_name;
    }
    int mission_idx = fields ? fields->b : -1;
    int filter_idx = fields ? fields->c : -1;
    if (mission_idx < 0 || filter_idx < 0) {
        if (const AccountStatsRecord* s = stats_.find(g.host_account); s && valid_stats(s->blob)) {
            const StatsFields sf = decode_stats(s->blob);
            if (mission_idx < 0 && sf.filter != kStatsFilterNone) mission_idx = sf.mission;
            if (filter_idx < 0 && sf.filter != kStatsFilterNone) filter_idx = sf.filter;
        }
    }
    const std::string mission = mission_idx >= 0 ? std::string(online_mission_name(mission_idx)) : "Custom Mission";
    const std::string mission_loc = mission_idx >= 0 ? std::string(online_mission_location(mission_idx)) : mission;
    const int mission_num = online_mission_number(mission_idx);
    const std::string par_time = mission_idx >= 0 ? std::string(online_mission_par_time(mission_idx)) : "N/A";
    const std::string access = filter_idx >= 0 ? std::string(online_filter_name(filter_idx)) : "None";
    const bool original_host = g.mgcl_conn != 0;
    const std::string platform = original_host ? "PS2 / PCSX2 / PS3" : "PC Port";
    const std::string discord_server_name = !card.bot_username.empty()
        ? card.bot_username
        : ((config_.server_name.empty() || config_.server_name == "omega_server") ? "Omega Server" : config_.server_name);
    const bool is_pal_build = g.app_id == 10414;
    const bool is_kor_build = g.app_id == 10794;
    const std::string game_region = is_pal_build   ? "PAL (SCES-52033)"
                                    : is_kor_build ? "NTSC-J (SCKA-20032)"
                                                   : "NTSC-U/C (SCUS-97264)";
    const std::string_view raw_cover = is_pal_build   ? std::string_view(card.image_pal)
                                       : is_kor_build ? std::string_view(card.image_jp)
                                                      : std::string_view(card.image_us);
    std::string thumb_url = raw_cover.rfind("data:image/", 0) == 0 ? std::string("attachment://cover.png")
                                                                   : std::string(raw_cover);

    const auto find_stats = [&](std::uint32_t account_id) -> std::optional<StatsFields> {
        if (!account_id) return std::nullopt;
        if (const AccountStatsRecord* s = stats_.find(account_id); s && valid_stats(s->blob))
            return decode_stats(s->blob);
        if (const auto it = g.results.find(account_id); it != g.results.end()) {
            if (valid_stats(it->second.final)) return decode_stats(it->second.final);
            if (valid_stats(it->second.entry)) return decode_stats(it->second.entry);
        }
        return std::nullopt;
    };

    auto normalize_platform_icon = [&](std::string_view raw, std::string_view img, std::string_view slug,
                                       std::string_view def_bracket) -> std::string {
        (void)img;
        (void)def_bracket;
        while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) raw.remove_prefix(1);
        while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.remove_suffix(1);
        if (raw.empty()) return {};
        // Convert Discord emoji CDN link (https://cdn.discordapp.com/emojis/123456789012345678.webp...) to <:slug:id>
        if (const auto pos = raw.find("/emojis/"); pos != std::string_view::npos) {
            const std::size_t id_start = pos + 8;
            std::size_t id_end = id_start;
            while (id_end < raw.size() && raw[id_end] >= '0' && raw[id_end] <= '9') ++id_end;
            const std::size_t len = id_end - id_start;
            if (len >= 15 && len <= 22) {
                const bool anim = raw.find(".gif", id_end) != std::string_view::npos;
                return (anim ? "<a:" : "<:") + std::string(slug) + ":" + std::string(raw.substr(id_start, len)) + ">";
            }
        }
        // Convert bare numeric snowflake ID (15..22 digits) to <:slug:id>
        if (raw.size() >= 15 && raw.size() <= 22 &&
            std::all_of(raw.begin(), raw.end(), [](char c) { return c >= '0' && c <= '9'; })) {
            return "<:" + std::string(slug) + ":" + std::string(raw) + ">";
        }
        return std::string(raw);
    };

    auto platform_icon_for = [&](Platform p, std::string_view os_slug) -> std::string {
        if (!os_slug.empty()) {
            for (const auto& ep : card.extra_platforms) {
                if (ep.id == os_slug) return normalize_platform_icon(ep.icon, ep.icon_img, ep.id, "[" + ep.id + "]");
            }
            if (os_slug == "pcsx2") return normalize_platform_icon(card.icon_pcsx2, card.icon_img_pcsx2, "pcsx2", "[PCSX2]");
            if (os_slug == "ps3") return normalize_platform_icon(card.icon_ps3, card.icon_img_ps3, "ps3", "[PS3]");
            if (os_slug == "vita_livearea" || os_slug == "vita")
                return normalize_platform_icon(card.icon_vita, card.icon_img_vita, "vita", "[VITA]");
            if (os_slug == "vita_adrenaline")
                return normalize_platform_icon(card.icon_vita, card.icon_img_vita, "vita", "[VITA-ADR]");
            if (os_slug == "psp") return normalize_platform_icon("", "", "psp", "[PSP]");
            if (os_slug == "ppsspp") return normalize_platform_icon("", "", "ppsspp", "[PPSSPP]");
            if (os_slug == "pspc") return normalize_platform_icon("", "", "pspc", "[PSPC]");
            if (os_slug == "linux") return normalize_platform_icon(card.icon_linux, card.icon_img_linux, "linux", "[LINUX]");
            if (os_slug == "macos" || os_slug == "mac") return normalize_platform_icon(card.icon_macos, card.icon_img_macos, "macos", "[MAC]");
            if (os_slug == "switch2" || os_slug == "nsw2") return normalize_platform_icon(card.icon_switch2, card.icon_img_switch2, "switch2", "[NSW2]");
        }
        switch (p) {
        case Platform::Ps2: return normalize_platform_icon(card.icon_ps2, card.icon_img_ps2, "ps2", "[PS2]");
        case Platform::Pc: return normalize_platform_icon(card.icon_pc, card.icon_img_pc, "pc", "[PC]");
        case Platform::Xbox: return normalize_platform_icon(card.icon_xbox, card.icon_img_xbox, "xbox", "[XBOX]");
        case Platform::Ps5: return normalize_platform_icon(card.icon_ps5, card.icon_img_ps5, "ps5", "[PS5]");
        case Platform::Ps4: return normalize_platform_icon(card.icon_ps4, card.icon_img_ps4, "ps4", "[PS4]");
        case Platform::Vita: return normalize_platform_icon(card.icon_vita, card.icon_img_vita, "vita", "[VITA]");
        case Platform::Switch: return normalize_platform_icon(card.icon_switch, card.icon_img_switch, "switch", "[NSW]");
        default: return normalize_platform_icon(card.icon_ps2, card.icon_img_ps2, "ps2", "[PS2]");
        }
    };

    auto format_agent_label = [&](std::uint32_t account_id, std::string_view fallback_name) {
        std::string name(fallback_name);
        if (name.empty()) {
            if (const Account* a = accounts_.find(account_id)) name = a->name;
            else if (const auto rit = g.results.find(account_id); rit != g.results.end() && !rit->second.name.empty())
                name = rit->second.name;
            else name = "#" + std::to_string(account_id);
        }
        std::string platform_icon;
        if (card.player_show_platform) {
            Platform p = original_host ? Platform::Ps2 : Platform::Pc;
            std::string os_slug;
            if (account_id) {
                for (const auto& [cid, conn] : conns_) {
                    if (conn.account_id == account_id) {
                        p = conn.platform();
                        os_slug = conn.hello.os;
                        break;
                    }
                }
                if (os_slug.empty()) {
                    if (const auto hw = account_hw_os_.find(account_id); hw != account_hw_os_.end())
                        os_slug = hw->second;
                }
            }
            platform_icon = platform_icon_for(p, os_slug);
        }
        std::string out = name;
        if (card.player_show_cell && account_id) {
            if (const SocialStore::Clan* clan = social_.clan_for(account_id)) out += " [" + clan->name + "]";
        }
        const auto sf = find_stats(account_id);
        const int rank_val = sf ? static_cast<int>(sf->rank) : 0;
        if (card.player_show_rank || card.player_show_full_rank) {
            std::string rank_part;
            if (card.player_show_rank) rank_part = std::string(online_rank_name(rank_val));
            if (card.player_show_full_rank) {
                if (!rank_part.empty()) rank_part += card.rank_separator;
                rank_part += std::string(online_rank_title(rank_val));
            }
            out += card.rank_separator + rank_part;
        }
        if (card.player_show_kd && sf) {
            out += " \xC2\xB7 " + std::to_string(sf->kills) + "K/" + std::to_string(sf->deaths) + "D";
        }
        if (card.player_show_accuracy && sf) {
            out += " \xC2\xB7 " + std::to_string(sf->accuracy) + "%";
        }
        if (ended && card.player_show_deltas && account_id) {
            if (const auto it = g.results.find(account_id); it != g.results.end() && valid_stats(it->second.entry) && valid_stats(it->second.final)) {
                const std::string delta = describe_stats_change(it->second.entry, it->second.final);
                if (delta != "no change") out += " (" + delta + ")";
            }
        }
        if (!platform_icon.empty()) out += " " + platform_icon;
        return out;
    };

    const int cur_players = std::max(1, static_cast<int>(g.players.size()));
    const int max_players = std::max(cur_players, g.max_players);
    const bool match_in_progress = !ended && (g.in_progress || (g.mgcl_conn == 0 && g.world_status == kWorldClosed));
    const bool full_in_loadout = !ended && !match_in_progress && cur_players >= max_players;

    std::string base_title = is_pal_build ? card.title_pal : (is_kor_build ? card.title_jp : card.title_us);
    if (!card.show_title_region) {
        if (const auto paren = base_title.rfind(" ("); paren != std::string::npos && base_title.back() == ')')
            base_title.erase(paren);
    }
    if (is_test) base_title += " (Test)";

    std::string status_badge;
    std::string status_prefix;
    if (ended) {
        status_badge = card.status_ended;
        status_prefix = "\xF0\x9F\x94\xB4 ";
    } else if (match_in_progress) {
        status_badge = card.status_in_progress;
        status_prefix = "\xF0\x9F\x9F\xA1 ";
    } else if (full_in_loadout) {
        status_badge = card.status_full;
        status_prefix = "\xF0\x9F\x94\xB5 ";
    } else {
        status_badge = card.status_open;
        status_prefix = "\xF0\x9F\x9F\xA2 ";
    }
    int color = 0x78B159;
    if (!card.always_green_border) {
        if (ended) color = 0xDD2E44;
        else if (match_in_progress) color = 0xFDCB58;
        else if (full_in_loadout) color = 0x55ACEE;
    }
    const std::string title = (card.show_title_status_prefix ? status_prefix : std::string()) + base_title;

    std::string mission_line;
    if (card.show_mission_subtitle) {
        std::string pfx = card.mission_subtitle_prefix;
        if (const auto pos = pfx.find("{num}"); pos != std::string::npos) {
            if (mission_num > 0) pfx.replace(pos, 5, std::to_string(mission_num));
            else {
                pfx.erase(pos, 5);
                while (pfx.find("  ") != std::string::npos) pfx.replace(pfx.find("  "), 2, " ");
            }
        }
        if (pfx.find("**") == std::string::npos) {
            const std::size_t trim = pfx.find_last_not_of(' ');
            if (trim != std::string::npos) {
                pfx = "**" + pfx.substr(0, trim + 1) + "**" + pfx.substr(trim + 1);
            }
        }
        mission_line = pfx + mission;
    }

    // Build the 4-slot table (0=Cobra, 1=Python, 2=Viper, 3=Dragon):
    std::array<std::uint32_t, 4> slots = g.player_slots;
    auto place_in_slots = [&](std::uint32_t pid) {
        if (!pid) return;
        for (std::uint32_t s : slots) if (s == pid) return;
        if (pid == g.host_account && slots[0] == 0) { slots[0] = pid; return; }
        for (std::uint32_t& s : slots) if (s == 0) { s = pid; return; }
    };
    place_in_slots(g.host_account);
    for (std::uint32_t pid : g.players) place_in_slots(pid);
    if (ended) {
        for (const auto& [pid, p] : g.results) place_in_slots(pid);
    }

    auto slot_prefix_for = [&](int slot_idx) -> std::string {
        if (card.player_show_codename && card.player_show_host_prefix && slot_idx == 0) {
            std::string hp = card.host_prefix;
            while (!hp.empty() && (hp.back() == ' ' || hp.back() == ':')) hp.pop_back();
            return "**" + std::string(online_slot_codename(slot_idx)) + " (" + (hp.empty() ? "Host" : hp) + "):** ";
        }
        if (card.player_show_codename) return "**" + std::string(online_slot_codename(slot_idx)) + ":** ";
        if (card.player_show_host_prefix && slot_idx == 0) {
            std::string hp = card.host_prefix;
            const std::size_t trim = hp.find_last_not_of(' ');
            if (trim != std::string::npos) return "**" + hp.substr(0, trim + 1) + "**" + hp.substr(trim + 1);
            return hp;
        }
        return {};
    };

    const std::string host_display = format_agent_label(g.host_account, host_name);
    std::string extra_players;
    std::string roster_grouped;
    for (int s = 0; s < 4; ++s) {
        const std::uint32_t pid = slots[static_cast<std::size_t>(s)];
        if (pid == 0 && s > 0) continue;
        const std::string label = (s == 0 && pid == g.host_account) ? host_display : format_agent_label(pid, {});
        const std::string line = slot_prefix_for(s) + label;
        if (!roster_grouped.empty()) roster_grouped += "\n";
        roster_grouped += line;
        if (s > 0) {
            if (!extra_players.empty()) extra_players += "\n";
            extra_players += line;
        }
    }
    if (extra_players.empty()) extra_players = "None";

    const std::uint64_t now = clock_ ? clock_() : 0;
    const std::uint64_t elapsed_sec = ended
        ? duration_seconds
        : ((match_in_progress && g.mission_started_at > 0 && now >= g.mission_started_at) ? (now - g.mission_started_at) : 0);
    const auto host_sf = find_stats(g.host_account);
    const bool cheats_on = (g.location_id >= kLocationUsaCheats && g.location_id <= kLocationExperimental) || config_.allow_cheats;
    std::string match_deltas_text;
    for (const auto& [pid, p] : g.results) {
        if (!valid_stats(p.entry) || !valid_stats(p.final)) continue;
        const std::string ch = describe_stats_change(p.entry, p.final);
        if (!match_deltas_text.empty()) match_deltas_text += "\n";
        match_deltas_text += "**" + (p.name.empty() ? ("#" + std::to_string(pid)) : p.name) + "**: " + ch;
    }
    if (match_deltas_text.empty()) match_deltas_text = "No stats changes recorded yet";

    struct BuiltField {
        std::string id;
        std::string name;
        std::string value;
        bool is_inline;
    };
    std::vector<BuiltField> out_fields;
    for (const auto& f : card.fields) {
        const bool show_field = f.enabled || (f.id == "runtime" && ended && card.show_runtime_on_end);
        if (!show_field) continue;
        const std::string fname = f.label.empty() ? std::string(default_discord_field_label(f.id)) : f.label;
        if (f.id == "status") {
            out_fields.push_back({f.id, fname, status_badge, f.is_inline});
        } else if (f.id == "server_region") {
            out_fields.push_back({f.id, fname, location_name(g.location_id), f.is_inline});
        } else if (f.id == "filter") {
            out_fields.push_back({f.id, fname, access, f.is_inline});
        } else if (f.id == "par_time") {
            out_fields.push_back({f.id, fname, par_time, f.is_inline});
        } else if (f.id == "max_agents") {
            out_fields.push_back({f.id, fname, std::to_string(max_players), f.is_inline});
        } else if (f.id == "platform") {
            out_fields.push_back({f.id, fname, platform, f.is_inline});
        } else if (f.id == "agency_cell") {
            if (filter_idx == 2) {
                const auto* cell = g.host_account ? social_.clan_for(g.host_account) : nullptr;
                out_fields.push_back({f.id, fname, cell && !cell->name.empty() ? cell->name : "\xE2\x88\x85 No cell", f.is_inline});
            }
        } else if (f.id == "roster") {
            out_fields.push_back({f.id, fname + " (" + std::to_string(cur_players) + "/" + std::to_string(max_players) + ")",
                                  roster_grouped, f.is_inline});
        } else if (f.id == "mission") {
            out_fields.push_back({f.id, fname, mission, f.is_inline});
        } else if (f.id == "mission_location") {
            out_fields.push_back({f.id, fname, mission_loc, f.is_inline});
        } else if (f.id == "game_region") {
            out_fields.push_back({f.id, fname, game_region, f.is_inline});
        } else if (f.id == "agents_count") {
            out_fields.push_back({f.id, fname, std::to_string(cur_players) + " / " + std::to_string(max_players), f.is_inline});
        } else if (f.id == "runtime") {
            out_fields.push_back({f.id, fname, format_duration_hms(elapsed_sec), f.is_inline});
        } else if (f.id == "host") {
            out_fields.push_back({f.id, fname, host_display, f.is_inline});
        } else if (f.id == "players_only") {
            out_fields.push_back({f.id, fname + " (" + std::to_string(cur_players) + "/" + std::to_string(max_players) + ")",
                                  extra_players, f.is_inline});
        } else if (f.id == "room_name") {
            out_fields.push_back({f.id, fname, host_name, f.is_inline});
        } else if (f.id == "world_id") {
            out_fields.push_back({f.id, fname, "#" + std::to_string(g.world_id), f.is_inline});
        } else if (f.id == "password") {
            out_fields.push_back({f.id, fname, g.password.empty() ? "None (Open)" : "Required", f.is_inline});
        } else if (f.id == "cheats") {
            out_fields.push_back({f.id, fname, cheats_on ? "Allowed" : "Disabled", f.is_inline});
        } else if (f.id == "mod_policy") {
            const char* mp = config_.mod_policy == ModPolicy::Any        ? "Any"
                             : config_.mod_policy == ModPolicy::Cosmetic ? "Cosmetic"
                             : config_.mod_policy == ModPolicy::None     ? "None"
                                                                         : "Gameplay";
            out_fields.push_back({f.id, fname, mp, f.is_inline});
        } else if (f.id == "end_reason") {
            out_fields.push_back({f.id, fname, ended ? (end_reason.empty() ? "Completed" : std::string(end_reason)) : "Active", f.is_inline});
        } else if (f.id == "host_kd") {
            const std::string v = host_sf ? (std::to_string(host_sf->kills) + " K / " + std::to_string(host_sf->deaths) + " D")
                                          : "No record";
            out_fields.push_back({f.id, fname, v, f.is_inline});
        } else if (f.id == "host_accuracy") {
            const std::string v = host_sf ? ("Efficiency " + std::to_string(host_sf->accuracy) + "% | Marksmanship " +
                                             std::to_string(host_sf->aim_accuracy) + "%")
                                          : "No record";
            out_fields.push_back({f.id, fname, v, f.is_inline});
        } else if (f.id == "host_combat") {
            const std::string v = host_sf ? ("Headshots: " + std::to_string(host_sf->stat2) + " | Knife: " +
                                             std::to_string(host_sf->stat1) + " | Grenades: " + std::to_string(host_sf->stat4) +
                                             " | Non-Lethal: " + std::to_string(host_sf->stat6) + " | Collateral: " +
                                             std::to_string(host_sf->stat7))
                                          : "No record";
            out_fields.push_back({f.id, fname, v, f.is_inline});
        } else if (f.id == "host_missions") {
            const std::string v = host_sf ? (std::to_string(host_sf->stat13) + " completed") : "No record";
            out_fields.push_back({f.id, fname, v, f.is_inline});
        } else if (f.id == "match_deltas") {
            out_fields.push_back({f.id, fname, match_deltas_text, f.is_inline});
        }
    }

    // Honor section_order ("title,subtitle,fields" etc.) in the Discord embed structure:
    const std::size_t pos_title = card.section_order.find("title");
    const std::size_t pos_sub = card.section_order.find("subtitle");
    const std::size_t pos_fields = card.section_order.find("fields");
    std::string embed_author;
    std::string embed_title = title;
    std::string embed_desc = mission_line;
    if (!mission_line.empty() && pos_sub < pos_title) {
        embed_author = mission_line;
        embed_desc.clear();
    }
    if (pos_fields < pos_title) {
        out_fields.push_back({"title_field", "Game", embed_title, false});
        embed_title.clear();
    }
    if (!embed_desc.empty() && pos_fields < pos_sub) {
        out_fields.push_back({"sub_field", "Mission", embed_desc, false});
        embed_desc.clear();
    }

    // Always emit a single unified Discord embed card (never split into 2 boxes):
    std::string bottom_cover_url = thumb_url;
    if (card.thumbnail_mode == "logo_top_cover_bottom" && bottom_cover_url.find("width=724&height=1024") != std::string::npos) {
        const auto pos = bottom_cover_url.find("width=724&height=1024");
        bottom_cover_url.replace(pos, 21, "width=110&height=156");
    }

    std::ostringstream json;
    json << "{\"username\":" << discord_json_str(discord_server_name)
         << ",\"content\":" << discord_json_str(discord_dns_content(config_.public_ip, false))
         << ",\"embeds\":[{\"color\":" << color;
    if (!embed_author.empty())
        json << ",\"author\":{\"name\":" << discord_json_str(embed_author) << "}";
    if (!embed_title.empty())
        json << ",\"title\":" << discord_json_str(embed_title);
    if (!embed_desc.empty())
        json << ",\"description\":" << discord_json_str(embed_desc);
    if (card.thumbnail_mode == "right_bottom" || card.thumbnail_mode == "right_both") {
        const bool custom_cover = raw_cover.rfind("data:image/", 0) == 0;
        if (!custom_cover) {
            const char* right_file = is_pal_build ? "attachment://right_pal.png"
                                   : is_kor_build ? "attachment://right_jp.png"
                                                  : "attachment://right_us.png";
            json << ",\"image\":{\"url\":" << discord_json_str(right_file) << "}";
        } else {
            json << ",\"image\":{\"url\":" << discord_json_str(bottom_cover_url) << "}";
        }
    } else if (card.thumbnail_mode == "right" && !thumb_url.empty()) {
        json << ",\"thumbnail\":{\"url\":" << discord_json_str(thumb_url) << "}";
    }
    if ((card.thumbnail_mode == "bottom" || card.thumbnail_mode == "logo_top_cover_bottom") && !bottom_cover_url.empty()) {
        json << ",\"image\":{\"url\":" << discord_json_str(bottom_cover_url) << "}";
    }
    json << ",\"fields\":[";
    for (std::size_t i = 0; i < out_fields.size(); ++i) {
        if (i > 0) json << ",";
        json << "{\"name\":" << discord_json_str(out_fields[i].name)
             << ",\"value\":" << discord_json_str(out_fields[i].value)
             << ",\"inline\":" << (out_fields[i].is_inline ? "true" : "false") << "}";
    }
    json << "]";
    if (card.show_timestamp && now > 0)
        json << ",\"timestamp\":" << discord_json_str(format_iso8601_utc(now));
    json << "}]}";
    return json.str();
}

const std::string& OmegaServer::sfos_discord_webhook() const {
    const auto* gm = find_game_module("sfos");
    return gm && !gm->discord_webhook_url.empty() ? gm->discord_webhook_url : config_.discord_webhook_url;
}

std::vector<std::string> OmegaServer::discord_webhooks_for_module(std::string_view game_id) const {
    const std::string gid = game_id.empty() ? std::string("sfos") : std::string(game_id);
    const auto* gm = find_game_module(gid);
    if (gm && !gm->discord_webhook_url.empty())
        return parse_discord_webhook_list(gm->discord_webhook_url);
    if (gid == "sfos" && !config_.discord_webhook_url.empty())
        return parse_discord_webhook_list(config_.discord_webhook_url);
    return {};
}

std::string OmegaServer::module_discord_webhook_text(std::string_view game_id) const {
    return join_discord_webhook_list(discord_webhooks_for_module(game_id));
}

const ServerConfig::DiscordCardConfig& OmegaServer::discord_card_for_module(std::string_view game_id) const {
    const std::string gid = game_id.empty() ? std::string("sfos") : std::string(game_id);
    if (gid == "sfos") return config_.discord_card;
    if (gid == "rcuya") return config_.uya_discord_card;
    if (const auto it = config_.module_discord_cards.find(gid); it != config_.module_discord_cards.end())
        return it->second;
    if (gid == "reobf1") {
        static const ServerConfig::DiscordCardConfig kDefaultOb1 =
            ServerConfig::default_module_discord_card_config("reobf1");
        return kDefaultOb1;
    }
    if (gid == "reobf2") {
        static const ServerConfig::DiscordCardConfig kDefaultOb2 =
            ServerConfig::default_module_discord_card_config("reobf2");
        return kDefaultOb2;
    }
    return config_.discord_card;
}

ServerConfig::DiscordCardConfig& OmegaServer::discord_card_for_module_mutable(std::string_view game_id) {
    const std::string gid = game_id.empty() ? std::string("sfos") : std::string(game_id);
    if (gid == "sfos") return config_.discord_card;
    if (gid == "rcuya") return config_.uya_discord_card;
    auto [it, inserted] = config_.module_discord_cards.try_emplace(gid, ServerConfig::default_module_discord_card_config(gid));
    (void)inserted;
    return it->second;
}

std::string OmegaServer::build_uya_discord_game_payload(const UyaMatchState& g, bool ended,
                                                        std::uint64_t duration_seconds,
                                                        std::string_view end_reason, bool is_test) const {
    const auto& card = config_.uya_discord_card;
    const bool is_pal_build = g.region.find("PAL") != std::string::npos;
    const std::string game_region = is_pal_build ? "PAL (SCES-52456)" : "NTSC-U/C (SCUS-97353)";
    const std::string discord_server_name = !card.bot_username.empty()
        ? card.bot_username
        : ((config_.server_name.empty() || config_.server_name == "omega_server") ? "Omega Server" : config_.server_name);
    const std::string_view raw_cover = is_pal_build ? std::string_view(card.image_pal) : std::string_view(card.image_us);
    const std::string thumb_url = raw_cover.rfind("data:image/", 0) == 0 ? std::string("attachment://cover.png")
                                                                         : std::string(raw_cover);
    const std::string logo_url = card.logo_url.rfind("data:image/", 0) == 0 ? std::string("attachment://logo.png")
                                                                            : card.logo_url;

    auto normalize_platform_icon = [&](std::string_view raw, std::string_view slug) -> std::string {
        while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) raw.remove_prefix(1);
        while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.remove_suffix(1);
        if (raw.empty()) return {};
        if (const auto pos = raw.find("/emojis/"); pos != std::string_view::npos) {
            const std::size_t id_start = pos + 8;
            std::size_t id_end = id_start;
            while (id_end < raw.size() && raw[id_end] >= '0' && raw[id_end] <= '9') ++id_end;
            const std::size_t len = id_end - id_start;
            if (len >= 15 && len <= 22) {
                const bool anim = raw.find(".gif", id_end) != std::string_view::npos;
                return (anim ? "<a:" : "<:") + std::string(slug) + ":" + std::string(raw.substr(id_start, len)) + ">";
            }
        }
        if (raw.size() >= 15 && raw.size() <= 22 &&
            std::all_of(raw.begin(), raw.end(), [](char c) { return c >= '0' && c <= '9'; })) {
            return "<:" + std::string(slug) + ":" + std::string(raw) + ">";
        }
        return std::string(raw);
    };

    auto icon_for_uya_plat = [&](std::string_view plat) -> std::string {
        if (plat.find("PCSX2") != std::string_view::npos || plat.find("pcsx2") != std::string_view::npos)
            return normalize_platform_icon(card.icon_pcsx2, "pcsx2");
        if (plat.find("PS3") != std::string_view::npos || plat.find("ps3") != std::string_view::npos)
            return normalize_platform_icon(card.icon_ps3, "ps3");
        if (plat.find("PC") != std::string_view::npos || plat.find("pc") != std::string_view::npos)
            return normalize_platform_icon(card.icon_pc, "pc");
        return normalize_platform_icon(card.icon_ps2, "ps2");
    };

    const int cur_players = std::max(1, static_cast<int>(std::max<std::size_t>(g.player_count, g.players.size())));
    const int max_players = std::max(cur_players, static_cast<int>(g.max_players ? g.max_players : 8));
    const bool match_in_progress = !ended && (g.status == "in_progress" || g.status == "progress");
    const bool full_in_staging = !ended && !match_in_progress && (g.status == "full" || cur_players >= max_players);

    std::string base_title = is_pal_build ? card.title_pal : card.title_us;
    if (!card.show_title_region) {
        if (const auto paren = base_title.rfind(" ("); paren != std::string::npos && base_title.back() == ')')
            base_title.erase(paren);
    }
    if (is_test) base_title += " (Test)";

    std::string status_badge;
    std::string status_prefix;
    int color = 3066993;  // #2ECC71 green
    if (ended) {
        status_badge = card.status_ended;
        status_prefix = "\xF0\x9F\x94\xB4 ";
        color = 15158332;  // #E74C3C red
    } else if (match_in_progress) {
        status_badge = card.status_in_progress;
        status_prefix = "\xF0\x9F\x9F\xA1 ";
        color = 15844367;  // #F1C40F yellow
    } else if (full_in_staging) {
        status_badge = card.status_full;
        status_prefix = "\xF0\x9F\x94\xB5 ";
        color = 3447003;  // #3498DB blue
    } else {
        status_badge = card.status_open;
        status_prefix = "\xF0\x9F\x9F\xA2 ";
        color = 3066993;  // #2ECC71 green
    }
    const std::string title = (card.show_title_status_prefix ? status_prefix : std::string()) + base_title;

    const std::string map_name = g.map.empty() ? "Bakisi Isles" : g.map;
    std::string mission_line;
    if (card.show_mission_subtitle) {
        std::string pfx = card.mission_subtitle_prefix;
        if (const auto pos = pfx.find("{num}"); pos != std::string::npos) pfx.erase(pos, 5);
        mission_line = pfx + map_name;
    }

    std::vector<UyaMatchState::PlayerSlot> roster_slots = g.players;
    if (roster_slots.empty()) {
        roster_slots.push_back({g.host.empty() || g.host == "-" ? "Ratchet" : g.host, "PS2"});
    }

    std::string host_display;
    std::string extra_players;
    std::string roster_grouped;
    std::vector<std::string> plat_summary_list;
    std::set<std::string> seen_plats;
    for (std::size_t i = 0; i < roster_slots.size(); ++i) {
        const auto& slot = roster_slots[i];
        std::string p_short = "PS2";
        if (slot.platform.find("PCSX2") != std::string::npos) p_short = "PCSX2";
        else if (slot.platform.find("PS3") != std::string::npos) p_short = "PS3";
        else if (slot.platform.find("PC") != std::string::npos) p_short = "PC";
        if (seen_plats.insert(p_short).second) plat_summary_list.push_back(p_short);

        std::string pfx;
        if (i == 0 && card.player_show_host_prefix) pfx = card.host_prefix;
        std::string ico;
        if (card.player_show_platform) {
            const std::string raw_ico = icon_for_uya_plat(slot.platform);
            if (!raw_ico.empty()) ico = raw_ico + " ";
        }
        const std::string line = pfx + ico + "**" + (slot.name.empty() ? "Player" : slot.name) + "**";
        if (i == 0) host_display = line;
        else {
            if (!extra_players.empty()) extra_players += "\n";
            extra_players += line;
        }
        if (!roster_grouped.empty()) roster_grouped += "\n";
        roster_grouped += line;
    }
    if (extra_players.empty()) extra_players = "None";
    std::string platform_summary;
    for (std::size_t i = 0; i < plat_summary_list.size(); ++i) {
        if (i > 0) platform_summary += " / ";
        platform_summary += plat_summary_list[i];
    }
    if (platform_summary.empty()) platform_summary = "PS2 / PCSX2 / PS3";

    const std::uint64_t now = clock_ ? clock_() : 0;
    const std::uint64_t elapsed_sec = ended ? (duration_seconds ? duration_seconds : g.age_s) : g.age_s;
    const std::string nodes_text = "Nodes: " + (g.nodes.empty() ? "On" : g.nodes) +
                                   " \xC2\xB7 Base Defenses: " + (g.base_defenses.empty() ? "On" : g.base_defenses);

    struct BuiltField {
        std::string id;
        std::string name;
        std::string value;
        bool is_inline;
    };
    std::vector<BuiltField> out_fields;
    for (const auto& f : card.fields) {
        const bool show_field = f.enabled || (f.id == "runtime" && ended && card.show_runtime_on_end);
        if (!show_field) continue;
        const std::string fname = f.label.empty()
            ? std::string(default_module_discord_field_label("rcuya", f.id))
            : f.label;
        if (f.id == "status") {
            out_fields.push_back({f.id, fname, status_badge, f.is_inline});
        } else if (f.id == "game_mode") {
            out_fields.push_back({f.id, fname, g.mode.empty() ? "Siege" : g.mode, f.is_inline});
        } else if (f.id == "city" || f.id == "server_region") {
            out_fields.push_back({f.id, fname, g.city.empty() ? "Aquatos" : g.city, f.is_inline});
        } else if (f.id == "max_agents") {
            out_fields.push_back({f.id, fname, std::to_string(max_players), f.is_inline});
        } else if (f.id == "time_limit" || f.id == "par_time") {
            out_fields.push_back({f.id, fname, g.time_limit.empty() ? "No limit" : g.time_limit, f.is_inline});
        } else if (f.id == "score_limit") {
            out_fields.push_back({f.id, fname, g.score_limit.empty() ? "No limit" : g.score_limit, f.is_inline});
        } else if (f.id == "vehicles") {
            out_fields.push_back({f.id, fname, g.vehicles.empty() ? "Enabled" : g.vehicles, f.is_inline});
        } else if (f.id == "friendly_fire") {
            out_fields.push_back({f.id, fname, g.friendly_fire.empty() ? "Off" : g.friendly_fire, f.is_inline});
        } else if (f.id == "nodes") {
            out_fields.push_back({f.id, fname, nodes_text, f.is_inline});
        } else if (f.id == "weapons") {
            out_fields.push_back({f.id, fname, g.weapons.empty() ? "All 8 Enabled" : g.weapons, f.is_inline});
        } else if (f.id == "rules" || f.id == "filter") {
            out_fields.push_back({f.id, fname, g.rules.empty() ? "Standard Rules" : g.rules, f.is_inline});
        } else if (f.id == "platform") {
            out_fields.push_back({f.id, fname, platform_summary, f.is_inline});
        } else if (f.id == "roster") {
            out_fields.push_back({f.id, fname + " (" + std::to_string(cur_players) + "/" + std::to_string(max_players) + ")",
                                  roster_grouped, f.is_inline});
        } else if (f.id == "mission") {
            out_fields.push_back({f.id, fname, map_name, f.is_inline});
        } else if (f.id == "game_region") {
            out_fields.push_back({f.id, fname, game_region, f.is_inline});
        } else if (f.id == "agents_count") {
            out_fields.push_back({f.id, fname, std::to_string(cur_players) + " / " + std::to_string(max_players), f.is_inline});
        } else if (f.id == "runtime") {
            out_fields.push_back({f.id, fname, format_duration_hms(elapsed_sec), f.is_inline});
        } else if (f.id == "host") {
            out_fields.push_back({f.id, fname, host_display, f.is_inline});
        } else if (f.id == "players_only") {
            out_fields.push_back({f.id, fname + " (" + std::to_string(cur_players) + "/" + std::to_string(max_players) + ")",
                                  extra_players, f.is_inline});
        } else if (f.id == "room_name") {
            out_fields.push_back({f.id, fname, g.name.empty() ? host_display : g.name, f.is_inline});
        } else if (f.id == "world_id") {
            out_fields.push_back({f.id, fname, "#" + std::to_string(g.world_id ? g.world_id : 1), f.is_inline});
        } else if (f.id == "password") {
            out_fields.push_back({f.id, fname, g.password ? "Required" : "None (Open)", f.is_inline});
        } else if (f.id == "end_reason") {
            out_fields.push_back({f.id, fname, ended ? (end_reason.empty() ? "Completed" : std::string(end_reason)) : "Active", f.is_inline});
        }
    }

    const std::size_t pos_title = card.section_order.find("title");
    const std::size_t pos_sub = card.section_order.find("subtitle");
    const std::size_t pos_fields = card.section_order.find("fields");
    std::string embed_author;
    std::string embed_title = title;
    std::string embed_desc = mission_line;
    if (!mission_line.empty() && pos_sub < pos_title) {
        embed_author = mission_line;
        embed_desc.clear();
    }
    if (pos_fields < pos_title) {
        out_fields.push_back({"title_field", "Game", embed_title, false});
        embed_title.clear();
    }
    if (!embed_desc.empty() && pos_fields < pos_sub) {
        out_fields.push_back({"sub_field", "Map", embed_desc, false});
        embed_desc.clear();
    }

    std::ostringstream json;
    json << "{\"username\":" << discord_json_str(discord_server_name)
         << ",\"embeds\":[{\"color\":" << color;
    if (!embed_author.empty())
        json << ",\"author\":{\"name\":" << discord_json_str(embed_author) << "}";
    if (!embed_title.empty())
        json << ",\"title\":" << discord_json_str(embed_title);
    if (!embed_desc.empty())
        json << ",\"description\":" << discord_json_str(embed_desc);
    if (card.thumbnail_mode == "right_bottom" || card.thumbnail_mode == "right_both" ||
        card.thumbnail_mode == "logo_top_cover_bottom" || card.thumbnail_mode == "logo_only") {
        if (card.show_top_logo && !logo_url.empty())
            json << ",\"thumbnail\":{\"url\":" << discord_json_str(logo_url) << "}";
    } else if (card.thumbnail_mode == "right" && !thumb_url.empty()) {
        json << ",\"thumbnail\":{\"url\":" << discord_json_str(thumb_url) << "}";
    }
    if ((card.thumbnail_mode == "right_bottom" || card.thumbnail_mode == "right_both" ||
         card.thumbnail_mode == "bottom" || card.thumbnail_mode == "logo_top_cover_bottom") && !thumb_url.empty()) {
        json << ",\"image\":{\"url\":" << discord_json_str(thumb_url) << "}";
    }
    out_fields.push_back({"dns_ip", "\xE2\x80\x8B", discord_dns_content(config_.public_ip, true), false});
    json << ",\"fields\":[";
    for (std::size_t i = 0; i < out_fields.size(); ++i) {
        if (i > 0) json << ",";
        json << "{\"name\":" << discord_json_str(out_fields[i].name)
             << ",\"value\":" << discord_json_str(out_fields[i].value)
             << ",\"inline\":" << (out_fields[i].is_inline ? "true" : "false") << "}";
    }
    json << "]";
    if (card.show_timestamp && now > 0)
        json << ",\"timestamp\":" << discord_json_str(format_iso8601_utc(now));
    json << "}]}";
    return json.str();
}

void OmegaServer::sync_uya_discord_games(const std::vector<UyaMatchState>& live_games) {
    const auto urls = discord_webhooks_for_module("rcuya");
    std::set<std::uint32_t> seen;
    for (const auto& g : live_games) {
        if (g.world_id == 0) continue;
        seen.insert(g.world_id);
        const std::uint32_t discord_wid = 0x80000000u | g.world_id;
        const auto it = uya_tracked_games_.find(g.world_id);
        if (it == uya_tracked_games_.end()) {
            uya_tracked_games_.emplace(g.world_id, g);
            if (discord_notify_ && !urls.empty()) {
                const std::string payload = build_uya_discord_game_payload(g, false);
                for (const auto& url : urls)
                    discord_notify_(discord_wid, DiscordAction::Create, url, payload);
            }
        } else {
            auto& prev = it->second;
            const std::uint64_t best_age = std::max(prev.age_s, g.age_s);
            const bool changed = prev.name != g.name || prev.region != g.region || prev.city != g.city ||
                                 prev.map != g.map || prev.mode != g.mode || prev.rules != g.rules ||
                                 prev.time_limit != g.time_limit || prev.score_limit != g.score_limit ||
                                 prev.vehicles != g.vehicles || prev.friendly_fire != g.friendly_fire ||
                                 prev.nodes != g.nodes || prev.base_defenses != g.base_defenses ||
                                 prev.unlimited_ammo != g.unlimited_ammo || prev.weapons != g.weapons ||
                                 prev.status != g.status || prev.host != g.host ||
                                 prev.player_count != g.player_count || prev.max_players != g.max_players ||
                                 prev.password != g.password || prev.players != g.players;
            prev = g;
            prev.age_s = best_age;
            if (changed && discord_notify_ && !urls.empty()) {
                const std::string payload = build_uya_discord_game_payload(prev, false);
                for (const auto& url : urls)
                    discord_notify_(discord_wid, DiscordAction::Update, url, payload);
            }
        }
    }
    for (auto it = uya_tracked_games_.begin(); it != uya_tracked_games_.end();) {
        if (!seen.count(it->first)) {
            const std::uint32_t discord_wid = 0x80000000u | it->first;
            if (discord_notify_ && !urls.empty()) {
                const std::string payload = build_uya_discord_game_payload(it->second, true, it->second.age_s, "Completed");
                for (const auto& url : urls)
                    discord_notify_(discord_wid, DiscordAction::End, url, payload);
            }
            it = uya_tracked_games_.erase(it);
        } else {
            ++it;
        }
    }
}

void OmegaServer::poll_uya_discord_games(std::uint64_t now) {
    if (!discord_notify_ || discord_webhooks_for_module("rcuya").empty()) return;
    if (uya_discord_polled_at_ != 0 && now < uya_discord_polled_at_ + 2) return;
    uya_discord_polled_at_ = now;
    const auto dir = web_uya::directory();
    if (dir.empty()) return;
    const auto snap = web_uya::load_snapshot(dir);
    if (!snap) return;
    std::vector<UyaMatchState> live;
    live.reserve(snap->games.size());
    for (const auto& sg : snap->games) {
        UyaMatchState m;
        m.world_id = sg.world_id;
        m.name = sg.name;
        m.region = sg.region;
        m.city = sg.city;
        m.map = sg.map;
        m.mode = sg.mode;
        m.rules = sg.rules;
        m.time_limit = sg.time_limit;
        m.score_limit = sg.score_limit;
        m.vehicles = sg.vehicles;
        m.friendly_fire = sg.friendly_fire;
        m.nodes = sg.nodes;
        m.base_defenses = sg.base_defenses;
        m.unlimited_ammo = sg.unlimited_ammo;
        m.spawn_weapons = sg.spawn_weapons;
        m.weapons = sg.weapons;
        m.status = sg.status;
        m.host = sg.host;
        m.player_count = sg.player_count;
        m.max_players = sg.max_players;
        m.password = sg.password;
        m.age_s = sg.age_s;
        for (const auto& sp : sg.players) m.players.push_back({sp.name, sp.platform});
        live.push_back(std::move(m));
    }
    sync_uya_discord_games(live);
}

namespace {

std::string_view outbreak_character_name(std::int16_t character_id, std::int16_t character_kind) {
    if (character_id < 0) return {};
    if (character_kind == 0) {
        switch (character_id) {
        case 0: return "Kevin";
        case 1: return "Mark";
        case 2: return "Jim";
        case 3: return "George";
        case 4: return "David";
        case 5: return "Alyssa";
        case 6: return "Yoko";
        case 7: return "Cindy";
        default: return {};
        }
    }
    const int npc = static_cast<int>(character_id) - 1;
    switch (npc) {
    case 0: return "MacDowell";
    case 1: return "Rodriguez";
    case 2: return "Conrad";
    case 3:
    case 4: return "HUNK";
    case 5:
    case 6: return "Miguel";
    case 7: return "Luke";
    case 8: return "MacDowell";
    case 9: return "Arnold";
    case 10: return "Matt";
    case 11: return "Billy";
    case 12:
    case 13:
    case 14: return "Hirsh";
    case 15: return "Scott Jones";
    case 16: return "Peter Jenkins";
    case 17: return "Marvin";
    case 18: return "Fred";
    case 19: return "Andy";
    case 20: return "Marvin";
    case 21: return "Jean";
    case 22: return "Tony";
    case 23: return "Tony";
    case 24: return "Patrick";
    case 25: return "Lloyd";
    case 26: return "Austin";
    case 27: return "Clint";
    case 28: return "Bone";
    case 29: return "Bob";
    case 30: return "Jack";
    case 31: return "Nathan";
    case 32: return "Samuel";
    case 33: return "MacDowell";
    case 34:
    case 35: return "Will";
    case 36: return "Roger";
    case 37: return "MacDowell";
    case 38: return "Carter";
    case 39: return "Dr. Mueller";
    case 40:
    case 41: return "Frost";
    case 42: return "Jake";
    case 43: return "Gary";
    case 44: return "Richard";
    case 45:
    case 46: return "Mickey";
    case 47:
    case 48:
    case 49: return "Al";
    case 50: return "Ben";
    case 51: return "Lucy";
    case 52:
    case 53: return "Regen";
    case 54: return "Monica";
    case 55: return "Linda";
    case 56: return "Rita";
    case 57: return "MacDowell";
    case 58: return "Mary";
    case 59: return "Kate";
    case 60:
    case 61: return "MacDowell";
    case 62:
    case 63: return "Danny";
    case 64:
    case 65: return "Gill";
    case 69: return "Ethan";
    case 72: return "Cindy";
    case 73: return "Keith";
    case 80:
    case 81: return "Kurt";
    case 82: return "Gary";
    case 83: return "Al";
    case 86: return "Dorothy";
    case 90: return "Yoko";
    case 99: return "Mr. Grey";
    case 100: return "Raymond";
    case 101: return "Arthur";
    case 102: return "Aaron";
    case 103: return "Dorian";
    case 104: return "Elliot";
    case 105: return "Eric";
    case 106: return "Harry";
    case 107: return "Mr. Red";
    case 108: return "Mr. Blue";
    case 109: return "Mr. Green";
    case 110: return "Mr. Gold";
    case 111: return "Mr. Black";
    case 112: return "Karl";
    case 113:
    case 114: return "Dustin";
    case 115: return "Derek";
    case 116: return "Ms. White";
    case 117: return "Ms. Peach";
    case 118: return "Ms. Water";
    case 119: return "Len";
    case 120: return "Nick";
    case 121: return "Sean";
    case 122: return "Phillip";
    case 123: return "Donald";
    case 124: return "Matthew";
    case 125: return "Robert";
    case 126: return "Chuck";
    case 127: return "Ginger";
    case 128: return "Laura";
    case 129: return "Amelia";
    case 130:
    case 131: return "Ethan";
    case 132: return "Howard";
    case 134: return "Isaac";
    case 136:
    case 137: return "Kathy";
    case 138:
    case 139: return "Elena";
    case 140: return "Frank";
    case 141: return "Kathy";
    case 150: return "Rodney";
    case 199: return "Cindy";
    case 200: return "Kevin";
    case 201: return "Mark";
    case 202: return "Jim";
    case 203: return "George";
    case 204: return "David";
    case 205: return "Alyssa";
    case 206: return "Yoko";
    case 207: return "Cindy";
    default: return "Survivor";
    }
}

std::string_view outbreak_difficulty_name(std::uint8_t d) {
    switch (d) {
    case 0: return "Easy";
    case 1: return "Normal";
    case 2: return "Hard";
    case 3: return "Very Hard";
    default: return "Normal";
    }
}

}  // namespace

std::string OmegaServer::build_outbreak_discord_game_payload(std::string_view game_id, const OutbreakRoomView& g,
                                                             bool ended, std::uint64_t duration_seconds,
                                                             std::string_view end_reason, bool is_test) const {
    const auto& card = discord_card_for_module(game_id);
    const bool is_f2 = (game_id == "reobf2");
    const std::string discord_server_name = !card.bot_username.empty() ? card.bot_username : std::string("UmbrellaNet");

    const std::string& reg = g.host_region;
    const bool is_pal = (reg == "PAL");
    const bool is_jp = (reg == "NTSC-J");
    const bool is_full = (!g.in_game && g.max_players > 0 && g.cur_players >= g.max_players);
    const std::string status_word = ended
        ? (card.status_ended.empty() ? "Ended" : card.status_ended)
        : (g.in_game ? (card.status_in_progress.empty() ? "Playing" : card.status_in_progress)
                     : (is_full ? (card.status_full.empty() ? "Full" : card.status_full)
                                : (card.status_open.empty() ? "Open to join" : card.status_open)));
    const int color = ended ? 0xDD2E44 : (g.in_game ? 0xF4900C : (is_full ? 0x55ACEE : 0x78B159));

    std::string title_base = is_pal ? card.title_pal : (is_jp ? card.title_jp : card.title_us);
    if (title_base.empty()) {
        title_base = is_f2 ? (is_jp ? "Biohazard Outbreak File 2 (NTSC-J)"
                                    : (is_pal ? "Resident Evil Outbreak File #2 (PAL)"
                                              : "Resident Evil Outbreak File #2 (NTSC-U/C)"))
                           : (is_jp ? "Biohazard Outbreak (NTSC-J)"
                                    : (is_pal ? "Resident Evil Outbreak (PAL)"
                                              : "Resident Evil Outbreak (NTSC-U/C)"));
    }
    if (!card.show_title_region) {
        const auto pos = title_base.rfind(" (");
        if (pos != std::string::npos && title_base.back() == ')') title_base.resize(pos);
    }
    const std::string status_emoji = ended ? "\xF0\x9F\x94\xB4 " : (g.in_game ? "\xF0\x9F\x9F\xA0 " : (is_full ? "\xF0\x9F\x94\xB5 " : "\xF0\x9F\x9F\xA2 "));
    const std::string embed_title = (card.show_title_status_prefix ? status_emoji : std::string()) + title_base;

    const std::string scenario_label = !g.scenario_name.empty() ? g.scenario_name : "Outbreak";
    std::string embed_desc;
    if (card.show_mission_subtitle) {
        std::string pfx = card.mission_subtitle_prefix.empty() ? "Scenario: " : card.mission_subtitle_prefix;
        if (pfx.find("**") == std::string::npos) {
            std::string trimmed = pfx;
            while (!trimmed.empty() && trimmed.back() == ' ') trimmed.pop_back();
            pfx = "**" + trimmed + "** ";
        }
        embed_desc = pfx + scenario_label;
    }

    auto plat_badge = [&](std::string_view tr) -> std::string {
        if (!card.player_show_platform) return {};
        const std::string_view key = (tr == "KDDI") ? "ps2" : "ps2";
        const std::string_view tag = (key == "ps2") ? std::string_view(card.icon_ps2) : std::string_view();
        if (!tag.empty()) return std::string(tag);
        return tr == "KDDI" ? "[JP PS2]" : "[PS2]";
    };

    auto fmt_mmss = [](std::uint64_t secs) -> std::string {
        const std::uint64_t h = secs / 3600;
        const std::uint64_t m = (secs % 3600) / 60;
        const std::uint64_t s = secs % 60;
        char buf[32];
        if (h > 0) std::snprintf(buf, sizeof(buf), "%llu:%02llu:%02llu",
                                 static_cast<unsigned long long>(h),
                                 static_cast<unsigned long long>(m),
                                 static_cast<unsigned long long>(s));
        else std::snprintf(buf, sizeof(buf), "%02llu:%02llu",
                           static_cast<unsigned long long>(m),
                           static_cast<unsigned long long>(s));
        return buf;
    };

    std::vector<std::string> roster_lines;
    std::string host_line;
    for (std::size_t i = 0; i < g.members.size(); ++i) {
        const auto& m = g.members[i];
        const auto& t = m.telemetry;
        std::string line;
        if (m.is_host || i == 0) line += "\xE2\x98\x85 ";
        if (card.player_show_host_prefix && (m.is_host || i == 0)) {
            line += card.host_prefix.empty() ? "Host: " : card.host_prefix;
        }
        const std::string badge = plat_badge(m.transport);
        if (!badge.empty()) line += badge + " ";
        const std::string pname = !m.nickname.empty() ? m.nickname : (!m.username.empty() ? m.username : "Survivor");
        line += "**" + pname + "**";
        const std::string cname = !t.character_name.empty()
            ? t.character_name
            : std::string(outbreak_character_name(
                  t.character_id >= 0 ? t.character_id : m.character_id, m.character_kind));
        if (!cname.empty()) {
            line += " (" + cname;
            if (t.active) {
                if (!t.room_name.empty()) line += " \xC2\xB7 " + t.room_name;
                if (t.dead || t.zombified) {
                    line += t.zombified ? " \xC2\xB7 ZOMBIE" : " \xC2\xB7 DEAD";
                } else if (t.max_hp > 0) {
                    line += " \xC2\xB7 " + std::to_string(t.hp) + "/" + std::to_string(t.max_hp) + " HP";
                    const char* vlbl = t.virus_stage == 0 ? "<50%"
                                     : t.virus_stage == 1 ? "50-79%"
                                     : t.virus_stage == 2 ? "80-89%" : "90%+";
                    line += std::string(" \xC2\xB7 ") + vlbl;
                }
            }
            line += ")";
        }
        if (i == 0 || m.is_host) host_line = line;
        roster_lines.push_back(std::move(line));
    }
    for (const auto& dm : g.departed_members) {
        const std::string dname = !dm.nickname.empty() ? dm.nickname : (!dm.username.empty() ? dm.username : "Survivor");
        const std::string reason = dm.depart_reason == "died"
            ? ("Died \xC2\xB7 " + fmt_mmss(dm.died_elapsed_s ? dm.died_elapsed_s : dm.departed_elapsed_s) + " in")
            : (dm.depart_reason == "quit_downed"
                   ? ("Quit while downed \xC2\xB7 " + fmt_mmss(dm.departed_elapsed_s) + " in")
                   : ("Disconnected \xC2\xB7 " + fmt_mmss(dm.departed_elapsed_s) + " in"));
        roster_lines.push_back("*" + dname + " \xE2\x80\x94 " + reason + "*");
    }
    if (host_line.empty()) host_line = !g.host_name.empty() ? g.host_name : "Unknown";
    if (roster_lines.empty()) roster_lines.push_back(host_line);

    std::string grouped_roster;
    for (std::size_t i = 0; i < roster_lines.size(); ++i) {
        if (i > 0) grouped_roster += "\n";
        grouped_roster += roster_lines[i];
    }
    std::string players_only_text;
    if (roster_lines.size() > 1) {
        for (std::size_t i = 1; i < roster_lines.size(); ++i) {
            if (i > 1) players_only_text += "\n";
            players_only_text += roster_lines[i];
        }
    } else {
        players_only_text = "None";
    }

    const std::uint64_t now_ts = clock_ ? clock_() : static_cast<std::uint64_t>(std::time(nullptr));
    const std::uint64_t active_elapsed = g.in_game ? (g.match_elapsed_s > 0 ? g.match_elapsed_s : g.age_s) : g.age_s;
    const std::uint64_t final_secs = ended ? duration_seconds : active_elapsed;
    const std::string frozen_dur = [&]() {
        if (final_secs >= 3600) return std::to_string(final_secs / 3600) + "h " + std::to_string((final_secs % 3600) / 60) + "m";
        if (final_secs >= 60) return std::to_string(final_secs / 60) + "m " + std::to_string(final_secs % 60) + "s";
        return std::to_string(final_secs) + "s";
    }();
    const std::uint64_t wait_lim = g.wait_limit_s > 0 ? g.wait_limit_s : 1800;
    const std::uint64_t wait_rem = wait_lim > g.age_s ? (wait_lim - g.age_s) : 0;
    const std::uint64_t anchor_epoch = now_ts > active_elapsed ? (now_ts - active_elapsed) : now_ts;
    const std::uint64_t launch_epoch = now_ts + wait_rem;
    const std::string dur_str = ended
        ? frozen_dur
        : (g.in_game
               ? ("Started <t:" + std::to_string(anchor_epoch) + ":R> (<t:" + std::to_string(anchor_epoch) + ":T>)")
               : ("Starts <t:" + std::to_string(launch_epoch) + ":R> (opened <t:" + std::to_string(anchor_epoch) + ":R>)"));

    const std::string base_dns = discord_dns_content(config_.public_ip, true);
    const std::string live_content = ended
        ? (base_dns + " \xC2\xB7 \xF0\x9F\x8F\x81 **Ended** \xE2\x80\x94 Final time: `" + fmt_mmss(final_secs) + "`")
        : (g.in_game
               ? (base_dns + " \xC2\xB7 \xF0\x9F\x9F\xA2 **LIVE** \xE2\x80\x94 Scenario started <t:" +
                  std::to_string(anchor_epoch) + ":R> (<t:" + std::to_string(anchor_epoch) + ":T>)")
               : (base_dns + " \xC2\xB7 \xE2\x8F\xB3 **" + (is_full ? "FULL" : "OPEN") +
                  "** \xE2\x80\x94 Auto-starts <t:" + std::to_string(launch_epoch) + ":R>"));
    const std::string game_region_val = is_f2
        ? (is_pal ? "PAL (SLES-53319)" : (is_jp ? "NTSC-J (SLPM-65692)" : "NTSC-U/C (SLUS-20984)"))
        : (is_pal ? "PAL (SLES-51589)" : (is_jp ? "NTSC-J (SLPM-65428)" : "NTSC-U/C (SLUS-20765)"));

    struct OutField { std::string name; std::string value; bool is_inline; };
    std::vector<OutField> out_fields;
    for (const auto& f : card.fields) {
        const bool show = f.enabled || (f.id == "runtime" && ended && card.show_runtime_on_end);
        if (!show) continue;
        const std::string fname = f.label.empty() ? std::string(default_module_discord_field_label(game_id, f.id)) : f.label;
        auto push = [&](const std::string& n, std::string v) {
            if (!v.empty()) out_fields.push_back({n.empty() ? f.id : n, std::move(v), f.is_inline});
        };
        if (f.id == "status") push(fname, status_word);
        else if (f.id == "town") push(fname, g.town_name.empty() ? "Lobby" : g.town_name);
        else if (f.id == "area") push(fname, g.area_name.empty() ? ("Area " + std::to_string(g.area_id)) : g.area_name);
        else if (f.id == "room_name") push(fname, g.name.empty() ? ("Room #" + std::to_string(g.room_oid)) : g.name);
        else if (f.id == "scenario") push(fname, scenario_label);
        else if (f.id == "difficulty") push(fname, std::string(outbreak_difficulty_name(g.difficulty)));
        else if (f.id == "friendly_fire") push(fname, g.friendly_fire ? "On" : "Off");
        else if (f.id == "nightmare") push(fname, g.nightmare ? "On" : "Off");
        else if (f.id == "infinity") push(fname, g.infinity ? "On" : "Off");
        else if (f.id == "server_region") push(fname, is_jp ? "JP (cnLBS)" : (is_pal ? "PAL (SNAP)" : "USA (SNAP)"));
        else if (f.id == "game_region") push(fname, game_region_val);
        else if (f.id == "max_agents") push(fname, std::to_string(g.max_players));
        else if (f.id == "agents_count") push(fname, std::to_string(g.cur_players) + " / " + std::to_string(g.max_players));
        else if (f.id == "host") push(fname, host_line);
        else if (f.id == "players_only") push(fname + " (" + std::to_string(g.cur_players) + "/" + std::to_string(g.max_players) + ")", players_only_text);
        else if (f.id == "roster") push(fname + " (" + std::to_string(g.cur_players) + "/" + std::to_string(g.max_players) + ")", grouped_roster);
        else if (f.id == "password") push(fname, g.has_password ? "Protected" : "None (Open)");
        else if (f.id == "runtime") push(fname, dur_str);
        else if (f.id == "end_reason") push(fname, ended ? (end_reason.empty() ? "Completed" : std::string(end_reason)) : "Active");
    }

    const std::string& img_url = is_pal ? card.image_pal : (is_jp ? card.image_jp : card.image_us);
    const std::string& logo_url = card.logo_url;
    const std::string& mode = card.thumbnail_mode;

    auto write_slot_json = [&](std::ostringstream& os, const OutbreakInventorySlotView& s) {
        os << "{\"slot_index\":" << static_cast<unsigned>(s.slot_index)
           << ",\"item_id\":" << s.item_id
           << ",\"item_name\":" << discord_json_str(s.item_name)
           << ",\"item_category\":" << discord_json_str(s.item_category)
           << ",\"count\":" << s.count
           << ",\"uses_observed\":" << s.uses_observed
           << ",\"equipped\":" << (s.equipped ? "true" : "false")
           << ",\"is_pack_slot\":" << (s.is_pack_slot ? "true" : "false") << "}";
    };
    auto write_member_json = [&](std::ostringstream& os, const OutbreakRoomMemberView& m) {
        const auto& t = m.telemetry;
        const std::int16_t eff_cid = t.character_id >= 0 ? t.character_id : m.character_id;
        const std::string eff_cname = !t.character_name.empty()
            ? t.character_name
            : std::string(outbreak_character_name(eff_cid, m.character_kind));
        os << "{\"user_id\":" << m.user_id
           << ",\"slot_index\":" << static_cast<unsigned>(m.slot_index)
           << ",\"username\":" << discord_json_str(m.username)
           << ",\"nickname\":" << discord_json_str(m.nickname)
           << ",\"region\":" << discord_json_str(m.region)
           << ",\"transport\":" << discord_json_str(m.transport)
           << ",\"character_id\":" << eff_cid
           << ",\"character_kind\":" << m.character_kind
           << ",\"is_host\":" << (m.is_host ? "true" : "false")
           << ",\"disconnected\":" << (m.disconnected ? "true" : "false")
           << ",\"depart_reason\":" << discord_json_str(m.depart_reason)
           << ",\"departed_elapsed_s\":" << m.departed_elapsed_s
           << ",\"died_elapsed_s\":" << m.died_elapsed_s
           << ",\"telemetry\":{\"active\":" << (t.active ? "true" : "false")
           << ",\"character_id\":" << eff_cid
           << ",\"costume\":" << static_cast<unsigned>(t.costume)
           << ",\"npc_model\":" << static_cast<unsigned>(t.npc_model ? t.npc_model : (m.character_kind > 0 ? m.character_kind : 0))
           << ",\"character_name\":" << discord_json_str(eff_cname)
           << ",\"room_id\":" << t.room_id
           << ",\"room_name\":" << discord_json_str(t.room_name)
           << ",\"hp\":" << t.hp
           << ",\"max_hp\":" << t.max_hp
           << ",\"condition\":" << discord_json_str(t.condition)
           << ",\"bleeding\":" << (t.bleeding ? "true" : "false")
           << ",\"poisoned\":" << (t.poisoned ? "true" : "false")
           << ",\"dying\":" << (t.dying ? "true" : "false")
           << ",\"down\":" << (t.down ? "true" : "false")
           << ",\"dead\":" << (t.dead ? "true" : "false")
           << ",\"zombified\":" << (t.zombified ? "true" : "false")
           << ",\"virus_stage\":" << static_cast<unsigned>(t.virus_stage)
           << ",\"virus_min_pct\":" << static_cast<unsigned>(t.virus_min_pct)
           << ",\"virus_max_pct\":" << static_cast<unsigned>(t.virus_max_pct)
           << ",\"action\":" << static_cast<unsigned>(t.action)
           << ",\"equipped_item_id\":" << t.equipped_item_id
           << ",\"equipped_weapon\":" << discord_json_str(t.equipped_weapon)
           << ",\"equipped_ammo\":" << t.equipped_ammo
           << ",\"personal_item_id\":" << t.personal_item_id
           << ",\"personal_item_name\":" << discord_json_str(t.personal_item_name)
           << ",\"personal_item_icon\":" << discord_json_str(t.personal_item_icon)
           << ",\"has_backpack\":" << ((t.has_backpack || eff_cid == 6) ? "true" : "false")
           << ",\"items\":[";
        for (std::size_t si = 0; si < t.items.size(); ++si) {
            if (si > 0) os << ",";
            write_slot_json(os, t.items[si]);
        }
        os << "],\"pack_items\":[";
        for (std::size_t pi = 0; pi < t.pack_items.size(); ++pi) {
            if (pi > 0) os << ",";
            write_slot_json(os, t.pack_items[pi]);
        }
        os << "]}}";
    };

    std::ostringstream json;
    json << "{\"username\":" << discord_json_str(discord_server_name)
         << ",\"content\":" << discord_json_str(live_content)
         << ",\"embeds\":[{\"color\":" << color;
    if (is_test) json << ",\"author\":{\"name\":\"Test Notification\"}";
    json << ",\"title\":" << discord_json_str(embed_title + (is_test ? " (Test)" : ""));
    if (!embed_desc.empty()) json << ",\"description\":" << discord_json_str(embed_desc);
    if (mode != "none") {
        if ((mode == "right_bottom" || mode == "right_both" || mode == "logo_only" || mode == "logo_top_cover_bottom") &&
            card.show_top_logo && !logo_url.empty()) {
            json << ",\"thumbnail\":{\"url\":" << discord_json_str(logo_url) << "}";
        } else if ((mode == "right" || mode == "right_bottom" || mode == "right_both") && !img_url.empty()) {
            json << ",\"thumbnail\":{\"url\":" << discord_json_str(img_url) << "}";
        }
        if ((mode == "bottom" || mode == "logo_top_cover_bottom") && !img_url.empty()) {
            json << ",\"image\":{\"url\":" << discord_json_str(img_url) << "}";
        }
    }
    json << ",\"fields\":[";
    for (std::size_t i = 0; i < out_fields.size(); ++i) {
        if (i > 0) json << ",";
        json << "{\"name\":" << discord_json_str(out_fields[i].name)
             << ",\"value\":" << discord_json_str(out_fields[i].value)
             << ",\"inline\":" << (out_fields[i].is_inline ? "true" : "false") << "}";
    }
    json << "]";
    if (card.show_timestamp) {
        json << ",\"timestamp\":" << discord_json_str(format_iso8601_utc(now_ts));
    }
    json << "}],\"outbreak_card\":{\"game_id\":" << discord_json_str(game_id)
         << ",\"ended\":" << (ended ? "true" : "false")
         << ",\"end_reason\":" << discord_json_str(ended ? (end_reason.empty() ? "Completed" : end_reason) : std::string_view{})
         << ",\"duration_seconds\":" << final_secs
         << ",\"room_oid\":" << g.room_oid
         << ",\"slot_id\":" << g.slot_id
         << ",\"name\":" << discord_json_str(g.name)
         << ",\"town_name\":" << discord_json_str(g.town_name)
         << ",\"area_name\":" << discord_json_str(g.area_name)
         << ",\"scenario_id\":" << g.scenario_id
         << ",\"scenario_name\":" << discord_json_str(scenario_label)
         << ",\"difficulty\":" << static_cast<unsigned>(g.difficulty)
         << ",\"difficulty_name\":" << discord_json_str(outbreak_difficulty_name(g.difficulty))
         << ",\"host_region\":" << discord_json_str(g.host_region)
         << ",\"cur_players\":" << g.cur_players
         << ",\"launched_players\":" << std::max(g.cur_players, g.launched_players)
         << ",\"max_players\":" << (g.max_players ? g.max_players : 4u)
         << ",\"has_password\":" << (g.has_password ? "true" : "false")
         << ",\"friendly_fire\":" << (g.friendly_fire ? "true" : "false")
         << ",\"nightmare\":" << (g.nightmare ? "true" : "false")
         << ",\"infinity\":" << (g.infinity ? "true" : "false")
         << ",\"in_game\":" << (g.in_game ? "true" : "false")
         << ",\"age_s\":" << g.age_s
         << ",\"wait_limit_s\":" << wait_lim
         << ",\"match_elapsed_s\":" << active_elapsed
         << ",\"members\":[";
    for (std::size_t mi = 0; mi < g.members.size(); ++mi) {
        if (mi > 0) json << ",";
        write_member_json(json, g.members[mi]);
    }
    json << "],\"departed_members\":[";
    for (std::size_t di = 0; di < g.departed_members.size(); ++di) {
        if (di > 0) json << ",";
        OutbreakRoomMemberView dm = g.departed_members[di];
        dm.disconnected = true;
        write_member_json(json, dm);
    }
    json << "]}}";
    return json.str();
}

void OmegaServer::poll_outbreak_discord_games(std::uint64_t now) {
    if (!discord_notify_ || !outbreak_snapshot_.running) return;
    if (worker_infos_.contains("reobf1") || worker_infos_.contains("reobf2")) return;
    if (discord_webhooks_for_module("reobf1").empty() && discord_webhooks_for_module("reobf2").empty()) return;
    if (outbreak_discord_polled_at_ != 0 && now < outbreak_discord_polled_at_ + 2) return;
    outbreak_discord_polled_at_ = now;

    auto member_structural_eq = [](const OutbreakRoomMemberView& a, const OutbreakRoomMemberView& b) {
        return a.user_id == b.user_id && a.slot_index == b.slot_index &&
               a.username == b.username && a.nickname == b.nickname &&
               a.region == b.region && a.transport == b.transport &&
               a.character_id == b.character_id && a.character_kind == b.character_kind &&
               a.is_host == b.is_host && a.disconnected == b.disconnected &&
               a.depart_reason == b.depart_reason &&
               a.telemetry.character_id == b.telemetry.character_id &&
               a.telemetry.dead == b.telemetry.dead &&
               a.telemetry.zombified == b.telemetry.zombified &&
               a.telemetry.down == b.telemetry.down;
    };
    auto members_structural_eq = [&](const std::vector<OutbreakRoomMemberView>& a,
                                     const std::vector<OutbreakRoomMemberView>& b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i)
            if (!member_structural_eq(a[i], b[i])) return false;
        return true;
    };
    auto member_card_telemetry_eq = [](const OutbreakRoomMemberView& a, const OutbreakRoomMemberView& b) {
        const auto& ta = a.telemetry;
        const auto& tb = b.telemetry;
        return ta.active == tb.active && ta.room_id == tb.room_id &&
               ta.hp == tb.hp && ta.max_hp == tb.max_hp &&
               ta.condition == tb.condition && ta.bleeding == tb.bleeding &&
               ta.poisoned == tb.poisoned && ta.virus_stage == tb.virus_stage &&
               ta.equipped_item_id == tb.equipped_item_id &&
               ta.equipped_ammo == tb.equipped_ammo &&
               ta.items == tb.items && ta.pack_items == tb.pack_items;
    };

    std::set<std::uint32_t> seen;
    auto process_mod = [&](std::string_view gid, const OutbreakModuleView& mv, std::uint32_t wid_mask) {
        const auto urls = discord_webhooks_for_module(gid);
        for (const auto& r : mv.rooms) {
            if (r.room_oid == 0) continue;
            const std::uint32_t key = wid_mask | r.room_oid;
            seen.insert(key);
            const auto it = outbreak_tracked_rooms_.find(key);
            if (it == outbreak_tracked_rooms_.end()) {
                outbreak_tracked_rooms_.emplace(key, r);
                outbreak_discord_last_push_[key] = now;
                if (!urls.empty()) {
                    const std::string payload = build_outbreak_discord_game_payload(gid, r, false);
                    for (const auto& url : urls)
                        discord_notify_(key, DiscordAction::Create, url, payload);
                }
            } else {
                auto& prev = it->second;
                const std::uint64_t best_age = std::max(prev.age_s, r.age_s);
                const std::uint64_t best_match = r.in_game ? std::max(prev.match_elapsed_s, r.match_elapsed_s) : r.match_elapsed_s;
                const bool structural_changed =
                    prev.name != r.name || prev.town_name != r.town_name ||
                    prev.area_name != r.area_name || prev.scenario_id != r.scenario_id ||
                    prev.scenario_name != r.scenario_name || prev.difficulty != r.difficulty ||
                    prev.cur_players != r.cur_players || prev.launched_players != r.launched_players ||
                    prev.max_players != r.max_players || prev.has_password != r.has_password ||
                    prev.friendly_fire != r.friendly_fire || prev.nightmare != r.nightmare ||
                    prev.infinity != r.infinity || prev.in_game != r.in_game ||
                    prev.host_region != r.host_region ||
                    !members_structural_eq(prev.members, r.members) ||
                    !members_structural_eq(prev.departed_members, r.departed_members);
                bool telemetry_changed = (prev.members.size() != r.members.size());
                if (!telemetry_changed) {
                    for (std::size_t i = 0; i < r.members.size(); ++i) {
                        if (!member_card_telemetry_eq(prev.members[i], r.members[i])) {
                            telemetry_changed = true;
                            break;
                        }
                    }
                }
                const std::uint64_t last_push = outbreak_discord_last_push_[key];
                const bool throttled_refresh_due =
                    r.in_game && now >= last_push + 20 && (telemetry_changed || best_match >= prev.match_elapsed_s + 15);
                prev = r;
                prev.age_s = best_age;
                prev.match_elapsed_s = best_match;
                if ((structural_changed || throttled_refresh_due) && !urls.empty()) {
                    outbreak_discord_last_push_[key] = now;
                    const std::string payload = build_outbreak_discord_game_payload(gid, prev, false);
                    for (const auto& url : urls)
                        discord_notify_(key, DiscordAction::Update, url, payload);
                }
            }
        }
    };

    process_mod("reobf1", outbreak_snapshot_.reobf1, 0x40000000u);
    process_mod("reobf2", outbreak_snapshot_.reobf2, 0x60000000u);

    for (auto it = outbreak_tracked_rooms_.begin(); it != outbreak_tracked_rooms_.end();) {
        if (!seen.count(it->first)) {
            const std::string& gid = it->second.game_id.empty() ? std::string("reobf1") : it->second.game_id;
            const auto urls = discord_webhooks_for_module(gid);
            const std::uint64_t final_dur =
                (it->second.in_game && it->second.match_elapsed_s > 0) ? it->second.match_elapsed_s : it->second.age_s;
            if (!urls.empty()) {
                const std::string payload = build_outbreak_discord_game_payload(gid, it->second, true, final_dur, "Completed");
                for (const auto& url : urls)
                    discord_notify_(it->first, DiscordAction::End, url, payload);
            }
            outbreak_discord_last_push_.erase(it->first);
            it = outbreak_tracked_rooms_.erase(it);
        } else {
            ++it;
        }
    }
}

void OmegaServer::notify_discord_game_created(const ServerGame& g) {
    const std::string gid = game_id_for_app(g.app_id);
    if (!discord_notify_ || gid.empty()) return;
    const auto urls = discord_webhooks_for_module(gid);
    if (urls.empty()) return;
    g.discord_runtime_updated_at = clock_ ? clock_() : 0;
    const std::string payload = (gid == "rcuya")
        ? build_uya_discord_game_payload(uya_match_from_game(g), false)
        : build_discord_game_payload(g, false);
    for (const auto& url : urls)
        discord_notify_(g.world_id, DiscordAction::Create, url, payload);
}

void OmegaServer::notify_discord_game_updated(const ServerGame& g) {
    const std::string gid = game_id_for_app(g.app_id);
    if (!discord_notify_ || gid.empty()) return;
    const auto urls = discord_webhooks_for_module(gid);
    if (urls.empty()) return;
    g.discord_runtime_updated_at = clock_ ? clock_() : 0;
    const std::string payload = (gid == "rcuya")
        ? build_uya_discord_game_payload(uya_match_from_game(g), false)
        : build_discord_game_payload(g, false);
    for (const auto& url : urls)
        discord_notify_(g.world_id, DiscordAction::Update, url, payload);
}

void OmegaServer::poll_sfos_discord_runtime(std::uint64_t now) {
    if (!discord_notify_ || now == 0) return;
    const auto urls = discord_webhooks_for_module("sfos");
    if (urls.empty()) return;
    bool runtime_visible = false;
    for (const auto& f : config_.discord_card.fields) {
        if (f.id == "runtime" && f.enabled) {
            runtime_visible = true;
            break;
        }
    }
    if (!runtime_visible) return;
    // Update at most one in-progress SFOS card per tick, and at least 30s apart per match, to respect Discord rate limits.
    for (const auto& [wid, g] : games_) {
        (void)wid;
        if (g.from_worker || game_id_for_app(g.app_id) != "sfos" || !g.in_progress || g.mission_started_at == 0) continue;
        if (g.discord_runtime_updated_at != 0 && now < g.discord_runtime_updated_at + 30) continue;
        notify_discord_game_updated(g);
        break;
    }
}

void OmegaServer::notify_discord_game_ended(const ServerGame& g, std::uint64_t duration_seconds, std::string_view why) {
    const std::string gid = game_id_for_app(g.app_id);
    if (!discord_notify_ || gid.empty()) return;
    const auto urls = discord_webhooks_for_module(gid);
    if (urls.empty()) return;
    const std::string payload = (gid == "rcuya")
        ? build_uya_discord_game_payload(uya_match_from_game(g), true, duration_seconds, why)
        : build_discord_game_payload(g, true, duration_seconds, why);
    for (const auto& url : urls)
        discord_notify_(g.world_id, DiscordAction::End, url, payload);
}

bool OmegaServer::set_account_staff_role(std::uint32_t account_id, std::string_view role, std::string_view game,
                                         std::string_view who, std::string& error) {
    const auto* target = accounts_.find(account_id);
    if (!target) { error = "No such account."; return false; }
    if (role == "game_moderator" ? (game.empty() || !find_game_module(game)) :
        (role != "player" && role != "moderator" && role != "admin")) {
        error = "Select a supported role and game module.";
        return false;
    }
    const auto id = target->id;
    const std::string tname = target->name;
    const auto before = accounts_;
    const bool admin = role == "admin", moderator = role == "moderator";
    accounts_.set_admin(id, admin);
    accounts_.set_moderator(id, moderator);
    const std::set<std::string> games = role == "game_moderator" ? std::set<std::string>{std::string(game)} : std::set<std::string>{};
    accounts_.set_mod_games(id, games);
    try {
        accounts_.save();
    } catch (const std::exception& e) {
        accounts_ = before;
        log(std::string("staff role change could not be saved: ") + e.what());
        error = "Could not save the staff role change.";
        return false;
    }
    for (auto& [conn, c] : conns_) {
        if (c.account_id == id) { c.admin = admin; c.moderator = moderator; }
    }
    log("admin " + std::string(who) + ": changed staff role for " + tname + " to " +
        std::string(role) + (games.empty() ? "" : " (" + std::string(game) + ")"));
    return true;
}

bool OmegaServer::set_account_staff_role(std::string_view name, std::string_view role, std::string_view game,
                                         std::string_view who, std::string& error,
                                         std::string_view target_game) {
    const auto* target = target_game.empty() ? resolve_admin_account(name) : accounts_.find(name, target_game);
    if (!target) { error = "No such account."; return false; }
    return set_account_staff_role(target->id, role, game, who, error);
}

std::string OmegaServer::admin_command(std::string_view line, std::string_view who) {
    const auto w = words(line);
    if (w.empty()) return "";
    const std::string& cmd = w[0];
    std::ostringstream out;
    auto audit = [&](const std::string& what) { log("admin " + std::string(who) + ": " + what); };
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (cmd == "help") {
        out << "commands: players | games | accounts | ban <name> <2h|7d|2w|1y|indefinite> [reason] | unban <name>\n"
               "  kick <name> [reason] | close <world id> | broadcast <text> | msg <name> <text> | cheats [on|off]\n"
               "  admin <name> on|off | moderator <name> on|off | password <name> <new password> | create <name> <password>\n"
               "  policy | policy usage|privacy <text> | policy privacy clear   (\\n = new line; bumps the version)\n"
               "  announce list | announce add <text> | announce del <n> | announce clear | motd <text>\n"
               "  mods   (the mod policy and each connection's mod report)\n"
               "  stats [name]   (each account's agent statistics record, or one account's)\n"
               "  results [n]    (the last n finished games, default 10)\n"
               "  limits [clear] (the rate limits, anti-abuse counters, failed-login locks and flood blocks; clear unlocks)\n"
               "  relay          (the in-level UDP relay: its limits, counters and endpoints)\n"
               "  dnas status|start|stop|restart   (optional local DNAS service helper)\n"
               "  status         (health: uptime, connections, players, games, accounts, relay endpoints / bytes)\n"
               "  shutdown [seconds|30s|5m|now|cancel] [reason] | restart [seconds|now|cancel] [reason]\n"
               "                 (warns the players, closes the games keeping their results, saves; default 60 s)\n"
               "  contacts <name> | recent <name>   (an account's contact list / invitations, its recent players)\n"
               "  filter [on|off] | filter test <text>   (the chat filter's default; a port player may choose its own)";
    } else if (cmd == "shutdown" || cmd == "restart") {
        out << stop_command(w, line, cmd == "restart");
        audit(std::string(line));
    } else if (cmd == "contacts" || cmd == "recent" || cmd == "filter") {
        out << social_command(w);
    } else if (cmd == "status") {
        out << status_text(now);
    } else if (cmd == "dnas") {
        if (w.size() != 2 || (w[1] != "status" && w[1] != "start" && w[1] != "stop" && w[1] != "restart"))
            return "dnas: status | start | stop | restart";
        if (!dnas_control_) return "dnas: unavailable";
        const std::string result = dnas_control_(w[1]);
        if (result.rfind("error:", 0) == 0) return "dnas: " + result;
        audit("dnas " + w[1]);
        out << "DNAS " << result;
    } else if (cmd == "players") {
        out << "players online: " << players().size();
        for (const auto& p : players())
            out << "\n  " << p.name << " (id " << p.account_id << ", " << platform_name(p.platform) << ", "
                << (p.world_id ? "world " + std::to_string(p.world_id) : std::string("lobby")) << (p.admin ? ", admin" : "")
                << ")";
    } else if (cmd == "games") {
        out << "games: " << games_.size();
        for (const auto& [id, g] : games_) {
            out << "\n  world " << id << " '" << g.game_name << "' " << g.players.size() << "/" << g.max_players
                << " host " << ipv4_text(g.host_ip) << ":" << g.host_port << " players:";
            for (std::uint32_t a : g.players)
                if (const Account* acc = accounts_.find(a)) out << ' ' << acc->name;
        }
    } else if (cmd == "accounts") {
        out << "accounts: " << accounts_.accounts().size();
        for (const auto& a : accounts_.accounts()) {
            out << "\n  " << a.id << ' ' << a.name << " [" << a.effective_game() << "]"
                << (a.admin ? " admin" : (a.moderator ? " moderator" : ""))
                << " policy v" << a.accepted_policy;
            if (a.banned_at(now))
                out << " BANNED " << (a.ban_until == kBanForever ? std::string("permanently") : "until " + std::to_string(a.ban_until))
                    << (a.ban_reason.empty() ? "" : ": " + a.ban_reason);
        }
    } else if (cmd == "ban" && w.size() >= 3) {
        const auto duration = parse_ban_duration(w[2]);
        if (!duration) return "ban: bad duration '" + w[2] + "'";
        const std::uint64_t until = *duration == kBanForever ? kBanForever : now + *duration;
        const std::string reason = rest_after(line, 3);
        const Account* target = resolve_admin_account(w[1]);
        if (!target || !accounts_.ban(target->id, until, reason)) return "ban: no account '" + w[1] + "'";
        accounts_.save();
        if (Conn* c = conn_of_account(target->id)) ban_kick_conn(*c, until, reason, now);
        audit(std::string(line));
        out << "banned " << target->name << (until == kBanForever ? " permanently" : " for " + w[2]);
    } else if (cmd == "unban" && w.size() >= 2) {
        const Account* target = resolve_admin_account(w[1]);
        if (!target || !accounts_.unban(target->id)) return "unban: no account '" + w[1] + "'";
        accounts_.save();
        audit(std::string(line));
        out << "unbanned " << target->name;
    } else if (cmd == "kick" && w.size() >= 2) {
        Conn* c = conn_of_name(w[1]);
        if (!c) {
            if (module_control_hook_) {
                for (const auto& ws : worker_sessions_) {
                    if (lower_name(ws.name) == lower_name(w[1]) ||
                        (!w[1].empty() && w[1][0] == '#' &&
                         std::to_string(ws.account_id) == w[1].substr(1))) {
                        if (auto res = module_control_hook_("command", ws.game_id, line)) {
                            audit(std::string(line));
                            return *res;
                        }
                    }
                }
            }
            return "kick: '" + w[1] + "' is not online";
        }
        const std::string kicked_name = c->name;
        const std::string reason = rest_after(line, 2);
        kick_conn(*c, reason.empty() ? "kicked by an admin" : reason);
        audit(std::string(line));
        out << "kicked " << kicked_name;
    } else if (cmd == "close" && w.size() >= 2) {
        const auto world = static_cast<std::uint32_t>(std::strtoul(w[1].c_str(), nullptr, 10));
        const auto git = games_.find(world);
        if (git == games_.end()) return "close: no world " + w[1];
        if (git->second.from_worker && module_control_hook_) {
            const std::string gid = game_id_for_app(git->second.app_id);
            if (auto res = module_control_hook_("command", gid, line)) {
                audit(std::string(line));
                return *res;
            }
        }
        close_world(world, "closed by an admin");
        broadcast_roster();
        audit(std::string(line));
        out << "closed world " << world;
    } else if ((cmd == "msg" || cmd == "tell") && w.size() >= 3) {
        // PORT-ONLY (134web1): a private server line to one player (ext::Notice Info for a port session with
        // cap::Notices, else a private ChatFwd from "omega_server", the original wire NETMESS shows).
        Conn* c = conn_of_name(w[1]);
        if (!c || !c->account_id) {
            if (module_control_hook_) {
                for (const auto& ws : worker_sessions_) {
                    if (ws.account_id &&
                        (lower_name(ws.name) == lower_name(w[1]) ||
                         (!w[1].empty() && w[1][0] == '#' &&
                          std::to_string(ws.account_id) == w[1].substr(1)))) {
                        if (auto res = module_control_hook_("command", ws.game_id, line)) {
                            audit(std::string(line));
                            return *res;
                        }
                    }
                }
            }
            return cmd + ": '" + w[1] + "' is not online";
        }
        const std::string msg_text = rest_after(line, 2);
        server_message(*c, notice::Info, "Admin: " + msg_text);
        if (c->world_id != 0 && c->kind == ClientKind::Original) {
            send_match_chat(c->world_id, "Admin", msg_text);
        }
        audit(std::string(line));
        out << "message sent to " << c->name;
    } else if (cmd == "broadcast" && w.size() >= 2) {
        const std::string text = rest_after(line, 1);
        for (const auto& [id, c] : conns_)
            if (c.account_id) server_message(c, notice::Broadcast, text);  // 132on2g: a private ChatFwd to the others
        for (const auto& [wid, g] : games_)
            if (!g.from_worker) send_match_chat(wid, "Server", text);
        if (module_control_hook_) (void)module_control_hook_("broadcast_command", {}, line);
        audit(std::string(line));
        out << "broadcast sent";
    } else if (cmd == "gamechat" && w.size() >= 3) {
        const auto world = static_cast<std::uint32_t>(std::strtoul(w[1].c_str(), nullptr, 10));
        if (const auto git = games_.find(world); git != games_.end() && git->second.from_worker && module_control_hook_) {
            if (auto res = module_control_hook_("command", game_id_for_app(git->second.app_id), line)) {
                audit(std::string(line));
                return *res;
            }
        }
        const std::string text = rest_after(line, 2);
        std::string err;
        if (!send_match_chat(world, "Admin", text, &err)) return "gamechat: " + err;
        audit(std::string(line));
        out << "in-match HUD message sent to world " << world;
    } else if (cmd == "cheats") {
        if (w.size() >= 2) {
            bool on = false;
            if (!flag_word(w[1], on)) return "cheats: on or off";
            config_.allow_cheats = on;
            push_cheat_policy();
            audit(std::string(line));
        }
        out << "allow_cheats=" << (config_.allow_cheats ? 1 : 0);
    } else if (cmd == "mods") {
        out << mods_status();
    } else if (cmd == "relay") {
        if (relay_)
            out << relay_->status(relay_now_ms()) << "\n  UDP port " << relay_port_;
        else
            out << "relay off (relay_port=0)";
    } else if (cmd == "stats" || cmd == "results") {
        out << stats_command(w);
    } else if (cmd == "limits") {
        out << limits_text(now);
        if (w.size() >= 2 && w[1] == "clear") {
            login_failures_.clear();
            registrations_.clear();
            login_by_ip_.clear();
            login_by_name_.clear();
            chat_by_ip_.clear();
            floods_.clear();
            audit("limits clear");
            out << "\ncleared the failed-login locks, the account-creation counts, the login / chat rate buckets and "
                   "the flood blocks";
        }
    } else if (cmd == "admin" && w.size() >= 3) {
        bool on = false;
        if (!flag_word(w[2], on)) return "admin: on or off";
        const Account* target = resolve_admin_account(w[1]);
        if (!target || !accounts_.set_admin(target->id, on)) return "admin: no account '" + w[1] + "'";
        accounts_.save();
        if (Conn* c = conn_of_account(target->id)) {
            c->admin = on;
            if (on) c->moderator = false;
        }
        audit(std::string(line));
        out << target->name << (on ? " is an admin" : " is not an admin");
    } else if (cmd == "moderator" && w.size() >= 3) {
        bool on = false;
        if (!flag_word(w[2], on)) return "moderator: on or off";
        const Account* target = resolve_admin_account(w[1]);
        if (!target || !accounts_.set_moderator(target->id, on)) return "moderator: no account '" + w[1] + "'";
        accounts_.save();
        if (Conn* c = conn_of_account(target->id)) {
            c->moderator = on;
            if (on) c->admin = false;
        }
        audit(std::string(line));
        out << target->name << (on ? " is a moderator" : " is not a moderator");
    } else if (cmd == "usergame" && w.size() >= 3) {
        const std::string gid = (w[2] == "all" || w[2] == "any") ? "all" : w[2];
        const Account* target = resolve_admin_account(w[1]);
        if (!target) return "usergame: no account '" + w[1] + "'";
        if (!accounts_.set_game_id(target->id, gid))
            return "usergame: '" + target->name + "' already exists in game '" + gid + "'";
        accounts_.save();
        audit(std::string(line));
        out << target->name << " assigned to game '" << gid << "'";
    } else if (cmd == "modgame" && w.size() >= 3) {
        const Account* target = resolve_admin_account(w[1]);
        if (!target) return "modgame: no account '" + w[1] + "'";
        if (w[2] == "clear" || w[2] == "none") {
            if (!accounts_.set_mod_games(target->id, {})) return "modgame: no account '" + w[1] + "'";
            accounts_.save();
            audit(std::string(line));
            out << "cleared per-game moderator permissions for " << target->name;
        } else if (w.size() >= 4 && (w[2] == "add" || w[2] == "del")) {
            const bool ok = (w[2] == "add") ? accounts_.add_mod_game(target->id, w[3])
                                            : accounts_.remove_mod_game(target->id, w[3]);
            if (!ok) return "modgame: no account '" + w[1] + "'";
            accounts_.save();
            audit(std::string(line));
            out << (w[2] == "add" ? "granted " : "removed ") << w[3] << " moderator role for " << target->name;
        } else {
            if (!accounts_.set_mod_games(target->id, {w[2]})) return "modgame: no account '" + w[1] + "'";
            accounts_.save();
            audit(std::string(line));
            out << target->name << " is now a game moderator for '" << w[2] << "'";
        }
    } else if (cmd == "gamemodule" && w.size() >= 2) {
        if (w[1] == "list") {
            out << "game_modules: " << config_.game_modules.size();
            for (const auto& m : config_.game_modules) {
                out << "\n  " << m.id << " (" << m.name << "): status=" << m.status
                    << " pool=" << m.pool_mode << (m.pool_endpoint.empty() ? "" : ":" + m.pool_endpoint)
                    << " separate_users=" << (m.separate_users ? 1 : 0);
                if (const auto wit = worker_infos_.find(m.id); wit != worker_infos_.end() && wit->second.supervised) {
                    out << " worker=" << wit->second.state;
                    if (wit->second.pid != 0) out << "(pid " << wit->second.pid << ")";
                }
            }
        } else if ((w[1] == "start" || w[1] == "stop" || w[1] == "shutdown" || w[1] == "restart") && w.size() == 3) {
            const auto* m = find_game_module(w[2]);
            if (!m) return "gamemodule: unknown module '" + w[2] + "'";
            const std::string op = (w[1] == "shutdown") ? "stop" : w[1];
            if (!module_control_hook_) {
                if (op == "stop") {
                    const std::size_t closed_n = close_games_for_module(m->id, "game module stopped by admin");
                    auto* mm = find_game_module_mutable(m->id);
                    if (mm) mm->status = "disabled";
                    save_policy();
                    broadcast_roster();
                    audit(std::string(line));
                    return "stopped game module " + m->id + " (closed " + std::to_string(closed_n) + " room(s))";
                }
                if (op == "start") {
                    auto* mm = find_game_module_mutable(m->id);
                    if (mm && mm->status == "disabled") mm->status = "online";
                    save_policy();
                    audit(std::string(line));
                    return "started game module " + m->id;
                }
                const std::size_t closed_n = close_games_for_module(m->id, "game module restarted by admin");
                broadcast_roster();
                audit(std::string(line));
                return "restarted game module " + m->id + " in-process (closed " + std::to_string(closed_n) + " room(s))";
            }
            if (op == "start") {
                auto* mm = find_game_module_mutable(m->id);
                if (mm && mm->status == "disabled") {
                    mm->status = "online";
                    save_policy();
                }
            }
            const auto res = module_control_hook_(op, m->id, {});
            audit(std::string(line));
            if (res) return *res;
            return "gamemodule: " + op + " unavailable for '" + m->id + "'";
        } else if (w[1] == "status" && w.size() == 4) {
            auto* m = find_game_module_mutable(w[2]);
            if (!m) return "gamemodule: unknown module '" + w[2] + "'";
            if (w[3] != "online" && w[3] != "maintenance" && w[3] != "disabled")
                return "gamemodule: status must be online, maintenance, or disabled";
            m->status = w[3];
            if (w[3] == "disabled") {
                close_games_for_module(m->id, "game module disabled by admin");
                broadcast_roster();
            }
            save_policy();
            if (module_control_hook_) (void)module_control_hook_("status", m->id, m->status);
            audit(std::string(line));
            out << "game module " << m->id << " status set to " << m->status;
        } else if (w[1] == "drain" && w.size() >= 3) {
            const auto* m = find_game_module(w[2]);
            if (!m) return "gamemodule: unknown module '" + w[2] + "'";
            if (module_control_hook_) {
                if (const auto res = module_control_hook_("drain", m->id, line)) {
                    audit(std::string(line));
                    return *res;
                }
            }
            const std::size_t closed_n = close_games_for_module(m->id, "game module maintenance");
            broadcast_roster();
            audit(std::string(line));
            out << "closed " << closed_n << " active room(s) for " << m->name;
        } else if (w[1] == "pool" && w.size() >= 4) {
            auto* m = find_game_module_mutable(w[2]);
            if (!m) return "gamemodule: unknown module '" + w[2] + "'";
            if (w[3] != "local" && w[3] != "remote") return "gamemodule: pool mode must be local or remote";
            m->pool_mode = w[3];
            m->pool_endpoint = (w[3] == "remote" && w.size() >= 5) ? w[4] : "";
            save_policy();
            if (module_control_hook_) (void)module_control_hook_("sync_module", m->id, {});
            audit(std::string(line));
            out << "game module " << m->id << " pool set to " << m->pool_mode
                << (m->pool_endpoint.empty() ? "" : " (" + m->pool_endpoint + ")");
        } else if (w[1] == "separate_users" && w.size() == 4) {
            auto* m = find_game_module_mutable(w[2]);
            if (!m) return "gamemodule: unknown module '" + w[2] + "'";
            bool on = true;
            if (!flag_word(w[3], on)) return "gamemodule: separate_users expects on/off or 1/0";
            m->separate_users = on;
            save_policy();
            audit(std::string(line));
            out << "game module " << m->id << " separate_users=" << (on ? 1 : 0);
        } else if (w[1] == "webhook" && w.size() >= 3) {
            if (!find_game_module(w[2])) return "gamemodule: unknown module '" + w[2] + "'";
            const std::string url = (w.size() >= 4 && w[3] != "clear") ? w[3] : "";
            return admin_command(url.empty() ? ("discord mod " + w[2] + " clear") : ("discord mod " + w[2] + " set " + url), who);
        } else if (w[1] == "add" && w.size() >= 5) {
            std::string gid = w[2];
            for (char& ch : gid) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            if (find_game_module(gid)) return "gamemodule: module '" + gid + "' already exists";
            ServerConfig::GameModuleConfig m;
            m.id = gid;
            m.platform_family = "PS2";
            m.status = "online";
            m.pool_mode = "local";
            m.separate_users = true;
            std::size_t ap = 0;
            while (ap < w[3].size()) {
                const std::size_t comma = w[3].find(',', ap);
                const std::string tok = w[3].substr(ap, comma == std::string::npos ? std::string::npos : comma - ap);
                const int aid = std::atoi(tok.c_str());
                if (aid > 0) m.app_ids.push_back(aid);
                if (comma == std::string::npos) break;
                ap = comma + 1;
            }
            m.name = rest_after(line, 4);
            m.regions_label = "AppID " + w[3];
            m.supported_fields = "status,server_region,max_agents,runtime,agency_cell,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason";
            config_.game_modules.push_back(std::move(m));
            save_policy();
            if (module_control_hook_) (void)module_control_hook_("add", gid, {});
            audit(std::string(line));
            out << "added game module '" << gid << "'";
        } else {
            return "gamemodule: list | start <id> | stop <id> | restart <id> | status <id> <online|maintenance|disabled> | drain <id> | pool <id> <local|remote> [endpoint] | separate_users <id> <0|1> | webhook <id> [url|clear] | add <id> <app_ids_csv> <name>";
        }
    } else if (cmd == "region" && w.size() >= 2) {
        if (w[1] == "list") {
            out << "sfos regions: " << kLocationFuntuna;
            for (std::int32_t rid = kLocationUsa; rid <= kLocationFuntuna; ++rid) {
                out << "\n  " << rid << ": " << location_name(rid)
                    << " [" << (sfos_region_enabled(rid) ? "online" : "disabled") << "]";
            }
            return out.str();
        }
        if (w.size() == 3) {
            const int rid = std::atoi(w[1].c_str());
            return manage_sfos_region(rid, w[2], who);
        }
        if (w.size() == 5 && w[2] == "fix") {
            const int rid = std::atoi(w[1].c_str());
            bool on = false;
            if (!flag_word(w[4], on)) return "region: fix state expects 1/0 or on/off";
            return set_sfos_region_fix(rid, w[3], on, who);
        }
        return "region: list | <1..8> <enable|disable|shutdown|restart> | <1..8> fix <tokyo_hazmat|carthage3_swat|ukraine_ivankov|audio_dialogue> <1|0>";
    } else if (cmd == "sfco_missions" || cmd == "sfls_missions") {
        const bool is_sfls = (cmd == "sfls_missions");
        const std::string label = is_sfls ? "sfls" : "sfco";
        if (module_control_hook_) {
            if (const auto res = module_control_hook_("command", label, line)) {
                auto& local_mstore = is_sfls ? sfls_missions_ : sfco_missions_;
                local_mstore.load();
                audit(std::string(line));
                return *res;
            }
        }
        auto& mstore = is_sfls ? sfls_missions_ : sfco_missions_;
        const std::string sub = w.size() >= 2 ? w[1] : "list";
        if (sub == "list") {
            const auto all = mstore.all_missions();
            out << label << " missions: " << all.size();
            for (const auto* m : all) {
                out << "\n  #" << m->id << " '" << m->name << "' by "
                    << ((m->owner_account == 10 && m->author.empty()) ? "SCE" : m->author)
                    << " (owner " << m->owner_account << ", hash " << m->hash
                    << ", theme " << m->theme << ", mode " << m->combat_type
                    << ", votes " << m->star_vote_count() << ", reports " << m->inappropriate_report_count()
                    << ", dl " << m->downloads << ", plays " << m->plays
                    << ", " << m->raw_data.size() << " B"
                    << (m->hidden ? ", HIDDEN" : "")
                    << (m->is_inappropriate ? ", INAPPROPRIATE" : "")
                    << (mstore.is_featured(m->id) ? ", FEATURED" : "") << ")";
            }
            return out.str();
        }
        if ((sub == "hide" || sub == "unhide" || sub == "delete") && w.size() == 3) {
            const std::int32_t mid = std::atoi(w[2].c_str());
            if (mid <= 0) return cmd + ": positive mission id expected";
            bool ok = false;
            if (sub == "delete") ok = mstore.erase_mission(mid);
            else ok = mstore.set_hidden(mid, sub == "hide");
            if (!ok) return cmd + ": no mission " + std::to_string(mid);
            audit(cmd + " " + sub + " " + std::to_string(mid));
            out << (sub == "delete" ? "deleted" : (sub == "hide" ? "hidden" : "unhidden")) << " mission " << mid;
            return out.str();
        }
        if ((sub == "inappropriate" || sub == "feature") && w.size() == 4) {
            const std::int32_t mid = std::atoi(w[2].c_str());
            bool on = false;
            if (mid <= 0 || !flag_word(w[3], on))
                return cmd + ": " + sub + " <id> <on|off>";
            const bool ok = (sub == "inappropriate") ? mstore.set_inappropriate(mid, on)
                                                     : mstore.set_featured(mid, on);
            if (!ok) return cmd + ": no mission " + std::to_string(mid);
            audit(cmd + " " + sub + " " + std::to_string(mid) + " " + (on ? "on" : "off"));
            out << "mission " << mid << ' ' << sub << '=' << (on ? "on" : "off");
            return out.str();
        }
        if (sub == "export" && (w.size() == 2 || w.size() == 3)) {
            std::optional<std::int32_t> mid;
            if (w.size() == 3) {
                const std::int32_t parsed = std::atoi(w[2].c_str());
                if (parsed <= 0) return cmd + ": positive mission id expected";
                mid = parsed;
            }
            const auto json = mstore.export_json(mid);
            if (!json) return cmd + ": no mission " + w[2];
            return *json;
        }
        if (sub == "import" && w.size() >= 3) {
            std::string err;
            const auto ids = mstore.import_json(rest_after(line, 2), std::nullopt, std::nullopt, &err);
            if (ids.empty()) return cmd + ": " + (err.empty() ? std::string("import failed") : err);
            audit(cmd + " import (" + std::to_string(ids.size()) + ")");
            out << "imported " << ids.size() << " mission(s):";
            for (const auto id : ids) out << " #" << id;
            return out.str();
        }
        return cmd + ": list | hide <id> | unhide <id> | inappropriate <id> <on|off> | feature <id> <on|off> | delete <id> | export [id] | import <json>";
    } else if (cmd == "mfa" && w.size() >= 3) {
        if (w[2] == "off") {
            const Account* target = resolve_admin_account(w[1]);
            if (!target || !accounts_.set_totp(target->id, "")) return "mfa: no account '" + w[1] + "'";
            accounts_.save();
            audit("mfa " + target->name + " off");
            out << "mfa disabled for " << target->name;
        } else {
            return "mfa: off";
        }
    } else if (cmd == "password" && w.size() >= 3) {
        const Account* target = resolve_admin_account(w[1]);
        if (!target || !accounts_.set_password(target->id, w[2])) return "password: no account or bad password";
        accounts_.save();
        audit("password " + target->name + " <hidden>");
        out << "password set for " << target->name;
    } else if (cmd == "create" && w.size() >= 3) {
        std::string cname = w[1];
        std::string cgame;
        if (w.size() >= 4) cgame = w[3];
        else if (const std::size_t at = cname.rfind('@'); at != std::string::npos && at > 0 && at + 1 < cname.size()) {
            const std::string gpart = cname.substr(at + 1);
            if (gpart == "all" || find_game_module(gpart)) {
                cgame = gpart;
                cname.resize(at);
            }
        }
        const std::string scope = cgame.empty() ? account_game_scope("sfos")
                                                : (cgame == "all" ? std::string("all") : account_game_scope(cgame));
        std::uint32_t created_id = 0;
        const CreateResult r = accounts_.create(cname, w[2], now, &created_id, scope);
        if (r != CreateResult::Created) return "create: refused (name taken or invalid)";
        if (!cgame.empty()) accounts_.set_game_id(created_id, cgame);
        accounts_.save();
        audit("create " + cname + " <hidden>" + (cgame.empty() ? "" : (" " + cgame)));
        out << "created " << cname << " (#" << created_id << ")";
    } else if (cmd == "policy" && w.size() == 1) {
        out << "policy version " << config_.policy_version << "\n[usage]\n" << config_.usage_policy << "\n[privacy]\n"
            << (config_.privacy_policy.empty() ? "(empty: the page is skipped)" : config_.privacy_policy);
    } else if (cmd == "policy" && w.size() >= 3 && (w[1] == "usage" || w[1] == "privacy")) {
        // `--` lets the web editor save the literal privacy text "clear";
        // the console's existing `policy privacy clear` still empties it.
        const bool literal = w[2] == "--" && w.size() >= 4;
        const std::string text = (w[1] == "privacy" && w.size() == 3 && w[2] == "clear") ? "" :
                                 unescape_text(rest_after(line, literal ? 3 : 2));
        if (w[1] == "usage" && text.empty()) return "policy: the usage policy cannot be empty";
        (w[1] == "usage" ? config_.usage_policy : config_.privacy_policy) = text;
        ++config_.policy_version;
        save_policy();
        audit(w[1] + " policy edited, version " + std::to_string(config_.policy_version));
        out << w[1] << " policy set; version " << config_.policy_version
            << " (every account accepts it again at its next connect)";
    } else if (cmd == "announce" && w.size() >= 2) {
        if (w[1] == "list") {
            out << "announcements: " << config_.announcements.size();
            for (std::size_t i = 0; i < config_.announcements.size(); ++i)
                out << "\n  " << (i + 1) << ": " << config_.announcements[i];
            return out.str();
        }
        if (w[1] == "add" && w.size() >= 3) {
            config_.announcements.push_back(unescape_text(rest_after(line, 2)));
        } else if (w[1] == "set" && w.size() >= 4) {
            if (w[2].empty() || !std::all_of(w[2].begin(), w[2].end(), [](unsigned char c) { return std::isdigit(c); }))
                return "announce: bad index";
            const auto n = std::strtoul(w[2].c_str(), nullptr, 10);
            if (n < 1 || n > config_.announcements.size()) return "announce: no announcement " + w[2];
            config_.announcements[static_cast<std::size_t>(n - 1)] = unescape_text(rest_after(line, 3));
        } else if (w[1] == "del" && w.size() >= 3) {
            const auto n = std::strtoul(w[2].c_str(), nullptr, 10);
            if (n < 1 || n > config_.announcements.size()) return "announce: no announcement " + w[2];
            config_.announcements.erase(config_.announcements.begin() + static_cast<std::ptrdiff_t>(n - 1));
        } else if (w[1] == "clear") {
            config_.announcements.clear();
        } else {
            return "announce: list | add <text> | del <n> | clear";
        }
        save_policy();
        audit(std::string(line));
        out << "announcements: " << config_.announcements.size();
    } else if (cmd == "motd" && w.size() >= 2) {
        const std::string text = unescape_text(rest_after(line, 1));
        if (config_.announcements.empty())
            config_.announcements.push_back(text);
        else
            config_.announcements[0] = text;
        save_policy();
        audit(std::string(line));
        out << "motd set (announcement 1)";
    } else if (cmd == "discord") {
        std::string target_gid = "sfos";
        std::size_t arg_off = 1;
        if (w.size() >= 3 && w[1] == "mod") {
            target_gid = w[2];
            arg_off = 3;
        }
        auto* gm = find_game_module_mutable(target_gid);
        if (!gm) return "discord: unknown game module '" + target_gid + "'";
        const std::size_t rem = w.size() - arg_off;
        if (rem == 0) {
            const std::string url = module_discord_webhook_text(target_gid);
            out << "discord_webhook=" << (url.empty() ? "(not configured)" : url)
                << "\ndiscord_card=" << format_discord_card_config(discord_card_for_module(target_gid));
        } else if (w[arg_off] == "clear" && rem == 1) {
            gm->discord_webhook_url.clear();
            if (target_gid == "sfos") config_.discord_webhook_url.clear();
            save_policy();
            audit("discord " + target_gid + " clear");
            out << "discord webhook cleared";
        } else if (w[arg_off] == "set" && rem == 2) {
            const auto parsed_urls = parse_discord_webhook_list(w[arg_off + 1]);
            if (parsed_urls.empty())
                return "discord: invalid webhook URL (expected https://discord.com/api/webhooks/<id>/<token>)";
            gm->discord_webhook_url = join_discord_webhook_list(parsed_urls);
            if (target_gid == "sfos") config_.discord_webhook_url.clear();
            save_policy();
            audit("discord " + target_gid + " set <webhook>");
            out << "discord webhook saved (" << parsed_urls.size() << ")";
        } else if (w[arg_off] == "add" && rem == 2) {
            const auto added = parse_discord_webhook_list(w[arg_off + 1]);
            if (added.empty())
                return "discord: invalid webhook URL (expected https://discord.com/api/webhooks/<id>/<token>)";
            auto current = discord_webhooks_for_module(target_gid);
            for (const auto& u : added) {
                if (std::find(current.begin(), current.end(), u) == current.end())
                    current.push_back(u);
            }
            gm->discord_webhook_url = join_discord_webhook_list(current);
            if (target_gid == "sfos") config_.discord_webhook_url.clear();
            save_policy();
            audit("discord " + target_gid + " add <webhook>");
            out << "discord webhook added (" << current.size() << " total)";
        } else if (w[arg_off] == "remove" && rem == 2) {
            auto current = discord_webhooks_for_module(target_gid);
            const std::string& target = w[arg_off + 1];
            auto it = std::find(current.begin(), current.end(), target);
            if (it == current.end() && !target.empty() &&
                std::all_of(target.begin(), target.end(), [](unsigned char c) { return std::isdigit(c); })) {
                const std::size_t idx = std::strtoul(target.c_str(), nullptr, 10);
                if (idx < current.size()) it = current.begin() + static_cast<std::ptrdiff_t>(idx);
            }
            if (it == current.end()) return "discord: webhook not found";
            current.erase(it);
            gm->discord_webhook_url = join_discord_webhook_list(current);
            if (target_gid == "sfos") config_.discord_webhook_url.clear();
            save_policy();
            audit("discord " + target_gid + " remove <webhook>");
            out << "discord webhook removed (" << current.size() << " remaining)";
        } else if (w[arg_off] == "card" && rem == 2) {
            if (w[arg_off + 1] == "reset") {
                discord_card_for_module_mutable(target_gid) = ServerConfig::default_module_discord_card_config(target_gid);
                save_policy();
                audit("discord " + target_gid + " card reset");
                out << "discord card layout reset to default";
            } else {
                ServerConfig::DiscordCardConfig parsed;
                if (!parse_module_discord_card_config(target_gid, w[arg_off + 1], parsed))
                    return "discord: invalid card layout specification";
                discord_card_for_module_mutable(target_gid) = std::move(parsed);
                save_policy();
                audit("discord " + target_gid + " card updated");
                out << "discord card layout saved";
            }
        } else if (w[arg_off] == "test" && rem >= 1 && rem <= 5) {
            const auto urls = discord_webhooks_for_module(target_gid);
            if (urls.empty()) return "discord: no webhook URL configured";
            if (!discord_notify_) return "discord: webhook sender unavailable";
            const std::string st = rem >= 2 ? w[arg_off + 1] : "open";
            const std::string reg = rem >= 3 ? w[arg_off + 2] : "us";
            std::string_view clean_who = who;
            if (clean_who.rfind("web:", 0) == 0) clean_who.remove_prefix(4);
            if (clean_who.empty() || clean_who == "token" || clean_who == "console")
                clean_who = (target_gid == "rcuya") ? "Ratchet" : "Daniel";

            std::string payload;
            if (target_gid == "rcuya") {
                static constexpr const char* kUyaMaps[10] = {
                    "Bakisi Isles", "Hoven Gorge", "Outpost X12", "Korgon Outpost", "Metropolis",
                    "Blackwater City", "Command Center", "Blackwater Docks", "Aquatos Sewers", "Marcadia Palace"
                };
                static constexpr const char* kUyaModes[4] = {
                    "Siege", "Capture the Flag", "Deathmatch", "Team Deathmatch"
                };
                const int map_idx = rem >= 4 ? std::clamp(std::atoi(w[arg_off + 3].c_str()), 0, 9) : 0;
                const int mode_idx = rem >= 5 ? std::clamp(std::atoi(w[arg_off + 4].c_str()), 0, 3) : 0;
                UyaMatchState sample;
                sample.world_id = 1;
                sample.name = std::string(clean_who);
                sample.region = (reg == "pal") ? "PAL" : "NTSC-U/C";
                sample.city = "Aquatos";
                sample.map = kUyaMaps[map_idx];
                sample.mode = kUyaModes[mode_idx];
                sample.time_limit = "15 min";
                sample.score_limit = mode_idx == 1 ? "5 Caps" : (mode_idx >= 2 ? "25 Kills" : "Base Destroyed");
                sample.vehicles = "Enabled";
                sample.friendly_fire = "Off";
                sample.nodes = "On";
                sample.base_defenses = "On";
                sample.unlimited_ammo = "Off";
                sample.weapons = "Gravity Bomb, Blitz Cannon, Flux Rifle, Mini Rocket Tube, Lava Gun, Morph-O-Ray, Mines, Holoshield";
                sample.rules = "15 min, " + sample.score_limit + ", Vehicles";
                sample.status = (st == "progress" || st == "in_progress") ? "in_progress" : ((st == "full") ? "full" : "open");
                sample.host = std::string(clean_who);
                sample.max_players = 8;
                const bool is_ended = (st == "ended");
                const int p_count = (st == "full") ? 8 : ((st == "progress" || st == "in_progress") ? 6 : (is_ended ? 4 : 2));
                sample.player_count = static_cast<std::uint64_t>(p_count);
                sample.age_s = is_ended ? 492 : 135;
                const char* uya_names[8] = {nullptr, "Clank", "Qwark", "Skidd", "Nefarious", "Lawrence", "Sasha", "Al"};
                const char* uya_plats[8] = {"PS2", "PCSX2", "PS3", "PS2", "PCSX2", "PS2", "PCSX2", "PS3"};
                for (int i = 0; i < p_count; ++i) {
                    sample.players.push_back({i == 0 ? std::string(clean_who) : std::string(uya_names[i]), uya_plats[i]});
                }
                payload = build_uya_discord_game_payload(sample, is_ended, sample.age_s,
                                                         is_ended ? "Match Completed" : std::string_view{}, true);
            } else if (target_gid == "reobf1" || target_gid == "reobf2") {
                const bool is_f2 = (target_gid == "reobf2");
                static constexpr const char* kF1Scens[5] = {
                    "Outbreak", "Below Freezing Point", "The Hive", "Hellfire", "Decisions, Decisions"
                };
                static constexpr const char* kF2Scens[11] = {
                    "Wild Things", "Underbelly", "Flashback", "Desperate Times", "End of the Road",
                    "Elimination 1", "Elimination 2", "Elimination 3", "Showdown 1", "Showdown 2", "Showdown 3"
                };
                const int s_idx = rem >= 4 ? std::clamp(std::atoi(w[arg_off + 3].c_str()), 0, is_f2 ? 10 : 4) : 0;
                const int d_idx = rem >= 5 ? std::clamp(std::atoi(w[arg_off + 4].c_str()), 0, 3) : 1;
                OutbreakRoomView sample;
                sample.room_oid = 1;
                sample.game_id = target_gid;
                sample.plaza_id = 1;
                sample.area_id = 1;
                sample.name = std::string(clean_who) + "'s Room";
                sample.town_name = is_f2 ? "FREE AREA 1" : "Down Town";
                sample.area_name = "Area 1";
                sample.scenario_id = static_cast<std::uint16_t>(s_idx + 1);
                sample.scenario_name = is_f2 ? kF2Scens[s_idx] : kF1Scens[s_idx];
                sample.difficulty = static_cast<std::uint8_t>(d_idx);
                sample.host_region = (reg == "pal") ? "PAL" : ((reg == "jp") ? "NTSC-J" : "NTSC-U/C");
                sample.host_name = std::string(clean_who);
                sample.max_players = 4;
                const bool is_ended = (st == "ended");
                const int p_count = (st == "full") ? 4 : ((st == "progress" || st == "in_progress") ? 3 : (is_ended ? 2 : 1));
                sample.cur_players = static_cast<std::uint32_t>(p_count);
                sample.launched_players = sample.in_game ? 4u : sample.cur_players;
                sample.in_game = (st == "progress" || st == "in_progress");
                sample.age_s = is_ended ? 742 : 95;
                sample.wait_limit_s = 1800;
                sample.match_elapsed_s = sample.in_game ? 258 : (is_ended ? 742 : 0);
                if (sample.in_game) sample.launched_players = 4u;
                const char* ob_names[4] = {nullptr, "Alyssa", "Yoko", "Mark"};
                const std::int16_t ob_chars[4] = {0, 5, 6, 1};
                const char* ob_char_full[4] = {"Kevin Ryman", "Alyssa Ashcroft", "Yoko Suzuki", "Mark Wilkins"};
                const std::int16_t ob_max_hp[4] = {2300, 2000, 1300, 3000};
                const std::int16_t ob_cur_hp[4] = {2300, 1340, 1300, 2850};
                const char* ob_conds[4] = {"Fine", "Caution", "Fine", "Fine"};
                const char* ob_rooms[4] = {"J's BAR", "Staff Room", "Rooftop", "Liquor Room"};
                const char* ob_gear_ico[4] = {"personal_kevin", "personal_alyssa", "personal_yoko", "personal_mark"};
                const char* ob_gear_nm[4] = {"Kevin's .45 Auto", "Picking Tool Set", "Knapsack", "Mark's Handgun"};
                for (int i = 0; i < p_count; ++i) {
                    OutbreakRoomMemberView m;
                    m.user_id = 900001u + static_cast<std::uint32_t>(i);
                    m.slot_index = static_cast<std::uint8_t>(i);
                    m.username = (i == 0) ? std::string(clean_who) : std::string(ob_names[i]);
                    m.nickname = m.username;
                    m.region = sample.host_region;
                    m.transport = (reg == "jp") ? "KDDI" : "SNAP";
                    m.character_id = ob_chars[i];
                    m.character_kind = 0;
                    m.is_host = (i == 0);
                    m.in_game_connected = sample.in_game;
                    m.telemetry.active = sample.in_game || is_ended;
                    m.telemetry.slot_index = static_cast<std::uint8_t>(i);
                    m.telemetry.character_id = ob_chars[i];
                    m.telemetry.character_name = ob_char_full[i];
                    m.telemetry.room_id = static_cast<std::uint16_t>(i + 1);
                    m.telemetry.room_name = m.telemetry.active ? ob_rooms[i] : "Waiting Room";
                    m.telemetry.max_hp = ob_max_hp[i];
                    m.telemetry.hp = m.telemetry.active ? ob_cur_hp[i] : ob_max_hp[i];
                    m.telemetry.condition = ob_conds[i];
                    m.telemetry.virus_stage = static_cast<std::uint8_t>(i == 1 ? 1 : 0);
                    m.telemetry.virus_min_pct = i == 1 ? 50 : 0;
                    m.telemetry.virus_max_pct = i == 1 ? 79 : 49;
                    m.telemetry.personal_item_icon = ob_gear_ico[i];
                    m.telemetry.personal_item_name = ob_gear_nm[i];
                    m.telemetry.has_backpack = (ob_chars[i] == 6);
                    if (m.telemetry.active) {
                        if (i == 0) {
                            m.telemetry.equipped_item_id = 0x190;
                            m.telemetry.personal_item_id = 0x190;
                            m.telemetry.equipped_ammo = 7;
                            m.telemetry.items = {
                                {1, 0x05, "Shotgun", "shotgun", 6, 0, false, false},
                                {2, 0x40, "First Aid Spray", "aid_spray", 1, 0, false, false},
                                {3, 0x12, ".45 Auto Rounds", "ammo", 14, 0, false, false},
                                {0, -1, "", "empty", -1, 0, false, false},
                            };
                        } else if (i == 1) {
                            m.telemetry.bleeding = true;
                            m.telemetry.items = {
                                {4, 0x01, "Handgun", "handgun", 15, 0, true, false},
                                {5, 0x38, "Green Herb", "herb_green", 1, 0, false, false},
                                {6, 0x60, "Staff Room Key", "key", 1, 0, false, false},
                                {0, -1, "", "empty", -1, 0, false, false},
                            };
                        } else if (i == 2) {
                            m.telemetry.items = {
                                {7, 0x3B, "Mixed Herb (G+R)", "herb_mixed", 1, 0, false, false},
                                {8, 0x42, "Anti-Virus", "antivirus", 1, 0, false, false},
                                {0, -1, "", "empty", -1, 0, false, false},
                                {0, -1, "", "empty", -1, 0, false, false},
                            };
                            m.telemetry.pack_items = {
                                {9, 0x10, "Handgun Rounds", "ammo", 30, 0, false, true},
                                {10, 0x39, "Blue Herb", "herb_blue", 1, 0, false, true},
                                {0, -1, "", "empty", -1, 0, false, true},
                                {0, -1, "", "empty", -1, 0, false, true},
                            };
                        }
                    }
                    sample.members.push_back(std::move(m));
                }
                if (sample.in_game) {
                    OutbreakRoomMemberView dm;
                    dm.user_id = 900099u;
                    dm.slot_index = 3;
                    dm.username = "Jim";
                    dm.nickname = "Jim";
                    dm.region = sample.host_region;
                    dm.transport = "SNAP";
                    dm.character_id = 2;
                    dm.disconnected = true;
                    dm.depart_reason = "died";
                    dm.died_elapsed_s = 194;
                    dm.departed_elapsed_s = 205;
                    dm.telemetry.character_id = 2;
                    dm.telemetry.character_name = "Jim Chapman";
                    dm.telemetry.dead = true;
                    sample.departed_members.push_back(std::move(dm));
                }
                payload = build_outbreak_discord_game_payload(target_gid, sample, is_ended, sample.age_s,
                                                              is_ended ? "Scenario Cleared" : std::string_view{}, true);
            } else {
                const int m_idx = rem >= 4 ? std::clamp(std::atoi(w[arg_off + 3].c_str()), 0, 17) : 2;
                const int f_idx = rem >= 5 ? std::clamp(std::atoi(w[arg_off + 4].c_str()), 0, 4) : 0;
                ServerGame sample;
                sample.world_id = 1;
                sample.app_id = (reg == "pal") ? 10414 : ((reg == "jp") ? 10794 : 10411);
                sample.game_name = std::string(clean_who) + "\t4\t" + std::to_string(m_idx) + "\t" +
                                   std::to_string(f_idx) + "\t1";
                sample.max_players = 4;
                sample.mgcl_conn = 1;
                sample.host_account = 900001u;
                const bool is_ended = (st == "ended");
                const int p_count = (st == "full") ? 4 : ((st == "progress" || st == "in_progress") ? 3 : (is_ended ? 2 : 1));
                const char* sample_names[4] = {nullptr, "Lian", "Gabe", "Teresa"};
                const std::uint32_t sample_ranks[4] = {21, 5, 17, 2};
                for (int i = 0; i < p_count; ++i) {
                    const std::uint32_t pid = 900001u + static_cast<std::uint32_t>(i);
                    sample.players.push_back(pid);
                    sample.player_slots[static_cast<std::size_t>(i)] = pid;
                    GameResultPlayer grp;
                    grp.account = pid;
                    grp.name = (i == 0) ? std::string(clean_who) : std::string(sample_names[i]);
                    StatsBlob b{};
                    b[0] = kStatsBlobVersion;
                    b[1] = static_cast<std::uint8_t>(sample_ranks[i]);
                    b[2] = static_cast<std::uint8_t>(60 - i * 4);
                    b[3] = static_cast<std::uint8_t>(54 - i * 4);
                    b[4] = 12;
                    put_i32(b, 0x1c, 140 - i * 30);
                    put_i32(b, 0x20, 18 - i * 3);
                    grp.entry = b;
                    put_i32(b, 0x10, 45);
                    put_i32(b, 0x1c, 152 - i * 30);
                    grp.final = b;
                    sample.results[pid] = std::move(grp);
                }
                if (st == "full") {
                    sample.world_status = kWorldClosed;
                    sample.in_progress = false;
                } else if (st == "progress" || st == "in_progress") {
                    sample.world_status = kWorldClosed;
                    sample.in_progress = true;
                } else {
                    sample.world_status = kWorldStaging;
                    sample.in_progress = false;
                }
                payload = build_discord_game_payload(sample, is_ended, is_ended ? 181 : 0,
                                                     is_ended ? "Mission Completed" : std::string_view{}, true);
            }
            for (const auto& url : urls) {
                const std::string res = discord_notify_(0, DiscordAction::Test, url, payload);
                if (res.rfind("error:", 0) == 0) return "discord: " + res;
            }
            audit("discord " + target_gid + " test");
            out << "discord test notification sent";
        } else {
            return "discord: [mod <id>] set <url> | add <url> | remove <url> | clear | test | card <spec|reset>";
        }
    } else {
        return "unknown or incomplete command '" + cmd + "' (try help)";
    }
    return out.str();
}

// ---- Native UYA (10684 NTSC-U/C, 10683 PAL) Medius 1.50 handlers ------------------------------------------------

void OmegaServer::ensure_default_uya_channels() {
    bool has_limbo = false;
    std::uint32_t city_mask = 0;
    for (const auto& [cid, ch] : channels_) {
        (void)cid;
        if (game_id_for_app(ch.app_id) != "rcuya") continue;
        if (ch.generic_field_1 == 6) has_limbo = true;
        else if (ch.generic_field_1 == 1) city_mask |= ch.generic_field_2;
    }
    if (!has_limbo && channels_.size() < kMaxChannels) {
        ServerChannel ch;
        ch.id = next_channel_++;
        ch.name = "HR00000001";
        ch.app_id = games::kRcuyaNtscAppId;
        ch.max_players = 224;
        ch.generic_field_1 = 6;
        ch.generic_field_level = 0x20;
        channels_[ch.id] = ch;
    }
    for (int i = 0; i < 5 && channels_.size() < kMaxChannels; ++i) {
        const std::uint32_t bit = 1u << i;
        if (city_mask & bit) continue;
        ServerChannel ch;
        ch.id = next_channel_++;
        char buf[32];
        std::snprintf(buf, sizeof(buf), "CY00000000-%02d", i);
        ch.name = buf;
        ch.app_id = games::kRcuyaNtscAppId;
        ch.max_players = 64;
        ch.generic_field_1 = 1;
        ch.generic_field_2 = bit;
        ch.generic_field_level = 3;
        channels_[ch.id] = ch;
    }
}

void OmegaServer::set_uya_policy(std::string usage_policy, std::vector<std::string> announcements,
                                 std::string_view who) {
    config_.uya_usage_policy = std::move(usage_policy);
    config_.uya_announcements = std::move(announcements);
    save_policy();
    log("admin " + std::string(who) + ": updated UYA EULA and announcements");
}

UyaMatchState OmegaServer::uya_match_from_game(const ServerGame& g) const {
    static constexpr const char* kUyaMapNames[] = {
        "Unknown Map", "Bakisi Isles", "Hoven Gorge", "Outpost X12", "Korgon Outpost", "Metropolis",
        "Blackwater City", "Command Center", "Blackwater Docks", "Aquatos Sewers", "Marcadia Palace"
    };
    static constexpr const char* kUyaWeaponNames[8] = {
        "Gravity Bomb", "Blitz Cannon", "Flux Rifle", "Mini Rocket Tube",
        "Lava Gun", "Morph-O-Ray", "Mines", "Holoshield"
    };
    UyaMatchState m;
    m.world_id = g.world_id;
    std::string clean_name(g.game_name.c_str());
    if (clean_name.size() > 18) clean_name.resize(18);
    while (!clean_name.empty() && (clean_name.back() == ' ' || clean_name.back() == '\0' || clean_name.back() == '\t'))
        clean_name.pop_back();
    if (clean_name.empty()) clean_name = "UYA Match";
    m.name = clean_name;
    m.region = (g.app_id == games::kRcuyaPalAppId) ? "PAL" : "NTSC-U/C";
    const std::int32_t loc = (g.generic_fields[0] >= 40 && g.generic_fields[0] <= 44)
                           ? g.generic_fields[0]
                           : ((g.location_id >= 40 && g.location_id <= 44) ? g.location_id : 40);
    m.city = location_name(loc);
    const auto gf3 = static_cast<std::uint32_t>(g.generic_fields[2]);
    const bool has_packed_name = (gf3 == 0 && g.game_name.size() >= 0x1a &&
                                  static_cast<std::uint8_t>(g.game_name[0x16]) >= 1 &&
                                  static_cast<std::uint8_t>(g.game_name[0x16]) <= 10);
    const int map_idx = has_packed_name ? static_cast<int>(static_cast<std::uint8_t>(g.game_name[0x16]))
                                        : static_cast<int>((gf3 >> 3) & 0xFu);
    m.map = (map_idx >= 1 && map_idx <= 10) ? kUyaMapNames[map_idx] : "Bakisi Isles";
    const int mode_idx = has_packed_name ? static_cast<int>(static_cast<std::uint8_t>(g.game_name[0x17]))
                                         : static_cast<int>((gf3 >> 11) & 0x3u);
    const bool teams = has_packed_name ? (g.game_name[0x18] != 0) : (((gf3 >> 18) & 1u) != 0);
    m.mode = (mode_idx == 0) ? "Siege"
           : (mode_idx == 1) ? "Capture the Flag"
           : (mode_idx == 2) ? (teams ? "Team Deathmatch" : "Deathmatch")
           : (mode_idx == 3) ? "Team Deathmatch"
                             : "Siege";
    const int time_mins = has_packed_name ? static_cast<int>(static_cast<std::uint8_t>(g.game_name[0x19]))
                                          : static_cast<int>(gf3 & 0x7u) * 5;
    const int frag_limit = static_cast<int>((gf3 >> 19) & 0x7u) * 5;
    const int cap_limit = static_cast<int>((gf3 >> 23) & 0xFu);
    const bool vehicles = ((gf3 >> 13) & 1u) == 0;
    const bool friendly_fire = ((gf3 >> 14) & 1u) != 0;
    const bool nodes = ((gf3 >> 28) & 1u) != 0;
    const bool base_defenses = ((gf3 >> 29) & 1u) != 0;
    const bool chargeboots = ((gf3 >> 30) & 1u) != 0;
    const bool unlimited_ammo = ((gf3 >> 31) & 1u) != 0;
    m.time_limit = time_mins > 0 ? std::to_string(time_mins) + " min" : "No limit";
    m.score_limit = (mode_idx == 2) ? (frag_limit > 0 ? std::to_string(frag_limit) + " Kills" : "No limit")
                  : (mode_idx == 1) ? (cap_limit > 0 ? std::to_string(cap_limit) + " Caps" : "No limit")
                                    : "Base Destroyed";
    m.vehicles = vehicles ? "Enabled" : "Disabled";
    m.friendly_fire = friendly_fire ? "On" : "Off";
    m.nodes = nodes ? "On" : "Off";
    m.base_defenses = base_defenses ? "On" : "Off";
    m.unlimited_ammo = unlimited_ammo ? "On" : "Off";
    m.spawn_weapons = chargeboots ? "Chargeboots" : "Standard";
    const int wmask = g.skill_level & 0xFF;
    if (wmask == 0) {
        m.weapons = "All 8 Enabled";
    } else {
        std::string wlist;
        for (int i = 0; i < 8; ++i) {
            if (((wmask >> i) & 1) == 0) {
                if (!wlist.empty()) wlist += ", ";
                wlist += kUyaWeaponNames[i];
            }
        }
        m.weapons = wlist.empty() ? "None" : wlist;
    }
    std::string rules;
    auto add_rule = [&](std::string_view part) {
        if (!rules.empty()) rules += ", ";
        rules += part;
    };
    if (g.rules_set == 1) add_rule("Clan");
    else if (g.rules_set == 2) add_rule("Clan Challenge");
    add_rule(m.time_limit);
    if (mode_idx == 2 && frag_limit > 0) add_rule(std::to_string(frag_limit) + " kills");
    else if (mode_idx == 1 && cap_limit > 0) add_rule(std::to_string(cap_limit) + " caps");
    if (vehicles) add_rule("Vehicles");
    if (friendly_fire) add_rule("Friendly Fire");
    if (mode_idx == 0) {
        if (nodes) add_rule("Nodes");
        if (base_defenses) add_rule("Base Defenses");
    }
    if (unlimited_ammo) add_rule("Unlimited Ammo");
    m.rules = std::move(rules);

    const int pcount = std::max<int>(static_cast<int>(g.players.size()),
                                     g.world_report ? g.world_report->player_count : 0);
    m.player_count = static_cast<std::uint64_t>(std::max(1, pcount));
    m.max_players = static_cast<std::uint64_t>(std::max(1, g.max_players));
    m.password = !g.password.empty();
    m.status = (g.in_progress || g.world_status == kWorldActive) ? "in_progress"
             : (static_cast<int>(m.player_count) >= g.max_players) ? "full"
                                                                   : "open";
    const std::uint64_t now = clock_ ? clock_() : 0;
    m.age_s = (now > g.created && g.created > 0) ? (now - g.created) : 0;
    if (const Account* ha = accounts_.find(g.host_account)) m.host = ha->name;
    else if (!g.players.empty()) {
        if (const Account* fa = accounts_.find(g.players.front())) m.host = fa->name;
    }
    for (std::uint32_t pid : g.players) {
        const Account* acc = accounts_.find(pid);
        if (!acc) continue;
        std::string plat = "PS2";
        if (const auto hw = account_hw_os_.find(pid); hw != account_hw_os_.end()) {
            if (hw->second == "pcsx2") plat = "PCSX2";
            else if (hw->second == "ps3") plat = "PS3";
        }
        std::string disp_name = acc->name;
        if (const auto* clan = social_.clan_for(pid); clan && !clan->name.empty()) {
            const std::string tag = clan->name.substr(0, std::min<std::size_t>(clan->name.size(), 4));
            disp_name = "[" + tag + "] " + disp_name;
        }
        m.players.push_back({std::move(disp_name), std::move(plat)});
    }
    return m;
}

std::vector<UyaMatchState> OmegaServer::uya_live_matches() const {
    std::vector<UyaMatchState> out;
    for (const auto& [wid, g] : games_) {
        if (g.world_status != kWorldClosed && game_id_for_app(g.app_id) == "rcuya")
            out.push_back(uya_match_from_game(g));
    }
    return out;
}

void OmegaServer::on_set_lobby_world_filter(Conn& c, std::span<const std::uint8_t> req, std::uint16_t resp_type) {
    LobbyWorldFilter lf;
    lf.mask1 = static_cast<std::uint32_t>(get_i32(req, 0x18));
    lf.mask2 = static_cast<std::uint32_t>(get_i32(req, 0x1c));
    lf.mask3 = static_cast<std::uint32_t>(get_i32(req, 0x20));
    lf.mask4 = static_cast<std::uint32_t>(get_i32(req, 0x24));
    lf.filter_type = get_i32(req, 0x28);
    lf.mask_level = get_i32(req, 0x2c);
    const bool is_clear = (lf.filter_type == 0 &&
                           lf.mask1 == 0xFFFFFFFFu && lf.mask2 == 0xFFFFFFFFu &&
                           lf.mask3 == 0xFFFFFFFFu && lf.mask4 == 0xFFFFFFFFu);
    lf.active = !is_clear;
    c.lobby_filter = lf;
    if (c.account_id != 0) account_lobby_filter_[c.account_id] = lf;
    auto r = response(req, 0x34);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(lf.mask1));
    put_i32(r, 0x20, static_cast<std::int32_t>(lf.mask2));
    put_i32(r, 0x24, static_cast<std::int32_t>(lf.mask3));
    put_i32(r, 0x28, static_cast<std::int32_t>(lf.mask4));
    put_i32(r, 0x2c, lf.filter_type);
    put_i32(r, 0x30, lf.mask_level);
    send(c.id, resp_type, r);
}

void OmegaServer::on_channel_list_extra_info(Conn& c, std::span<const std::uint8_t> req) {
    ensure_default_uya_channels();
    LobbyWorldFilter lf = c.lobby_filter;
    if (!lf.active && c.account_id != 0) {
        if (const auto it = account_lobby_filter_.find(c.account_id); it != account_lobby_filter_.end())
            lf = it->second;
    }
    std::vector<const ServerChannel*> rows;
    for (const auto& [id, ch] : channels_) {
        if (game_id_for_app(ch.app_id) != c.game_id) continue;
        if (c.game_id == "rcuya" && ch.generic_field_1 == 0) continue;
        if (lf.active) {
            if (lf.filter_type == 1) {  // MediusLobbyFilterTypeEquals
                if (ch.generic_field_1 != lf.mask1 || ch.generic_field_2 != lf.mask2 ||
                    ch.generic_field_3 != lf.mask3 || ch.generic_field_4 != lf.mask4)
                    continue;
            } else {
                if ((lf.mask1 && (ch.generic_field_1 & lf.mask1) == 0) ||
                    (lf.mask2 && (ch.generic_field_2 & lf.mask2) == 0) ||
                    (lf.mask3 && (ch.generic_field_3 & lf.mask3) == 0) ||
                    (lf.mask4 && (ch.generic_field_4 & lf.mask4) == 0))
                    continue;
            }
        }
        rows.push_back(&ch);
    }
    if (rows.empty()) {
        auto r = response(req, 0x80);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[0x7c] = 1;
        send(c.id, mid::ChannelListExtraInfoResponse, r);
        return;
    }
    auto put_u16_le = [](std::span<std::uint8_t> s, std::size_t off, std::uint16_t v) {
        s[off] = static_cast<std::uint8_t>(v & 0xff);
        s[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xff);
    };
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const ServerChannel& ch = *rows[i];
        auto r = response(req, 0x80);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(ch.id));
        put_u16_le(r, 0x20, static_cast<std::uint16_t>(channel_member_count(ch.id)));
        put_u16_le(r, 0x22, static_cast<std::uint16_t>(ch.max_players > 0 ? ch.max_players : 224));
        put_i32(r, 0x24, ch.password.empty() ? 0 : 1);
        put_i32(r, 0x28, static_cast<std::int32_t>(ch.generic_field_1));
        put_i32(r, 0x2c, static_cast<std::int32_t>(ch.generic_field_2));
        put_i32(r, 0x30, static_cast<std::int32_t>(ch.generic_field_3));
        put_i32(r, 0x34, static_cast<std::int32_t>(ch.generic_field_4));
        put_i32(r, 0x38, ch.generic_field_level);
        put_str(r, 0x3c, 64, ch.name);
        r[0x7c] = (i + 1 == rows.size()) ? 1 : 0;
        send(c.id, mid::ChannelListExtraInfoResponse, r);
    }
    if (c.kind == ClientKind::Original && !c.hw_probed) send_ps2_hardware_probe(c);
}

void OmegaServer::on_channel_list(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<const ServerChannel*> rows;
    for (const auto& [id, ch] : channels_) {
        if (game_id_for_app(ch.app_id) == c.game_id) rows.push_back(&ch);
    }
    if (rows.empty()) {
        auto r = response(req, 0x68);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[0x64] = 1;
        send(c.id, mid::ChannelListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < rows.size(); ++i) {
        auto r = response(req, 0x68);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(rows[i]->id));
        put_str(r, 0x20, 64, rows[i]->name);
        put_i32(r, 0x60, static_cast<std::int32_t>(channel_member_count(rows[i]->id)));
        r[0x64] = (i + 1 == rows.size()) ? 1 : 0;
        send(c.id, mid::ChannelListResponse, r);
    }
}

void OmegaServer::on_create_game_uya(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, msize::CreateGameResponse);
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
        send(c.id, mid::CreateGameResponse0, r);
        return;
    }
    const std::int32_t req_app = get_i32(req, 0x28);
    const std::string gid = game_id_for_app(req_app != 0 ? req_app : c.app_id);
    if (games::is_psp_syphon(req_app)) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::CreateGameResponse0, r);
        return;
    }
    if (const auto* gm = find_game_module(gid); gm && gm->status != "online" && !c.admin && !c.moderator) {
        put_i32(r, kStatusOffset, status::RequestDenied);
        send(c.id, mid::CreateGameResponse0, r);
        server_message(c, notice::Info, gm->name + " is currently under maintenance.");
        return;
    }
    leave_world(c);
    ServerGame g;
    g.world_id = allocate_world_id();
    g.location_id = location_of(c);
    g.app_id = req_app != 0 ? req_app : (c.app_id ? c.app_id : games::kRcuyaNtscAppId);
    g.min_players = get_i32(req, 0x2c);
    g.max_players = std::clamp(get_i32(req, 0x30), 1, 8);
    g.game_level = get_i32(req, 0x34);
    if (req.size() >= 0x38 + 64)
        g.game_name.assign(reinterpret_cast<const char*>(req.data() + 0x38), 64);
    else
        g.game_name = get_str(req, 0x38, 64);
    g.password = get_str(req, 0x78, 32);
    g.spectator_password = get_str(req, 0x98, 32);
    g.skill_level = get_i32(req, 0xb8);
    g.rules_set = get_i32(req, 0xbc);
    g.generic_fields[0] = get_i32(req, 0xc0);
    g.generic_fields[1] = get_i32(req, 0xc4);
    g.generic_fields[2] = get_i32(req, 0xc8);
    g.game_host_type = get_i32(req, 0xcc);
    if (g.game_host_type == 0) g.game_host_type = 3;
    g.attributes = get_i32(req, 0xd0);
    g.host_conn = c.id;
    g.host_account = c.account_id;
    g.host_ip = c.peer_ip;
    g.host_port = config_.advertised_uya_dme_port
                      ? config_.advertised_uya_dme_port
                      : (config_.uya_dme_port ? config_.uya_dme_port : 10073);
    g.players.push_back(c.account_id);
    g.player_slots[0] = c.account_id;
    g.created = clock_ ? clock_() : 0;
    g.game_stats.assign(256, 0);
    c.world_id = g.world_id;
    games_[g.world_id] = g;
    enter_world_stats(games_[g.world_id], c);
    put_i32(r, kStatusOffset, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(g.world_id));
    send(c.id, mid::CreateGameResponse0, r);
    log("game (UYA) " + std::to_string(g.world_id) + " created by " + c.name + ": '" + g.game_name + "'");
    broadcast_roster();
    notify_discord_game_created(games_[g.world_id]);
}

void OmegaServer::on_game_list_extra_info(Conn& c, std::span<const std::uint8_t> req) {
    const bool psp_syphon = games::is_psp_syphon_game(c.game_id);
    const auto answer = psp_syphon ? mid::sfco::GamesResponse : mid::GameListExtraInfoResponse0;
    const std::size_t count = psp_syphon ? 8 : 3;
    const std::size_t flags = 0x34 + count * 4;
    const std::size_t end = flags + 12 + 64 + kStatsFieldSize;
    std::size_t skip = 0, limit = games_.size();
    if (psp_syphon) {
        ExtReader page(req.subspan(0x16));
        const auto number = page.u16();
        limit = page.u16();
        if (limit == 0) limit = 50;
        if (number > 1) skip = (number - 1) * limit;
    }
    auto match_filter = [&](const ServerGame& g, const Conn::SfcoGameFilter& flt) {
        if (!flt.active) return true;
        std::int32_t candidate = 0;
        bool known_field = true;
        if (flt.field >= 1 && flt.field <= 8) {
            candidate = g.generic_fields[static_cast<std::size_t>(flt.field - 1)];
        } else if (flt.field == 9) {
            candidate = g.skill_level;
        } else if (flt.field == 10) {
            // Medius 3.02 MEDIUS_FILTER_LOBBY_WORLD_ID (0x4e35a8..0x4e35d4 in LS_PVP.PRX):
            const std::uint32_t gch = g.channel_id ? g.channel_id : channel_of(c);
            candidate = static_cast<std::int32_t>(gch);
        } else {
            known_field = false;
        }
        if (!known_field) return true;
        const std::uint32_t m = flt.mask ? flt.mask : 0xFFFFFFFFu;
        const std::uint32_t lhs = static_cast<std::uint32_t>(candidate) & m;
        const std::uint32_t rhs = static_cast<std::uint32_t>(flt.value) & m;
        switch (flt.op) {
        case 2: return lhs == rhs;
        case 3: return lhs != rhs;
        case 4: return candidate < flt.value;
        case 5: return candidate > flt.value;
        case 6: return candidate <= flt.value;
        case 7: return candidate >= flt.value;
        default: return true;
        }
    };
    std::vector<const ServerGame*> open;
    for (const auto& [id, g] : games_) {
        if (open.size() == limit) break;
        if (g.world_status == kWorldClosed || g.players.empty()) continue;
        if (game_id_for_app(g.app_id) != c.game_id) continue;
        if (psp_syphon) {
            bool ok = true;
            if (!c.sfco_game_filters.empty()) {
                for (const auto& [fid, flt] : c.sfco_game_filters) {
                    (void)fid;
                    if (!match_filter(g, flt)) {
                        ok = false;
                        break;
                    }
                }
            } else if (c.sfco_game_filter.active) {
                ok = match_filter(g, c.sfco_game_filter);
            }
            if (!ok) continue;
        }
        if (skip) {
            --skip;
            continue;
        }
        open.push_back(&g);
    }
    if (open.empty()) {
        auto r = response(req, end + 4);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[end] = 1;
        send(c.id, answer, r);
        return;
    }
    auto put_u16_le = [](std::span<std::uint8_t> s, std::size_t off, std::uint16_t v) {
        s[off] = static_cast<std::uint8_t>(v & 0xff);
        s[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xff);
    };
    for (std::size_t i = 0; i < open.size(); ++i) {
        const ServerGame& g = *open[i];
        auto r = response(req, end + 4);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(g.world_id));
        const int pcount = std::max<int>(1, static_cast<int>(g.players.size()));
        put_u16_le(r, 0x20, static_cast<std::uint16_t>(pcount));
        put_u16_le(r, 0x22, static_cast<std::uint16_t>(g.min_players > 0 ? g.min_players : 1));
        put_u16_le(r, 0x24, static_cast<std::uint16_t>(g.max_players));
        put_i32(r, 0x28, g.game_level);
        put_i32(r, 0x2c, g.skill_level);
        put_i32(r, 0x30, g.rules_set);
        for (std::size_t k = 0; k < count; ++k) put_i32(r, 0x34 + k * 4, g.generic_fields[k]);
        put_i32(r, flags, g.password.empty() ? 0 : 1);
        put_i32(r, flags + 4, g.world_status);
        put_i32(r, flags + 8, g.game_host_type ? g.game_host_type : 3);
        std::memcpy(r.data() + flags + 12, g.game_name.data(), std::min<std::size_t>(64, g.game_name.size()));
        std::copy_n(g.game_stats.begin(), std::min(g.game_stats.size(), kStatsFieldSize), r.begin() + flags + 76);
        r[end] = (i + 1 == open.size()) ? 1 : 0;
        send(c.id, answer, r);
    }
}

void OmegaServer::on_game_world_player_list(Conn& c, std::span<const std::uint8_t> req) {
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const auto it = games_.find(world);
    std::vector<const Account*> list;
    if (it != games_.end() && !games::is_psp_syphon(it->second.app_id)) {
        for (std::uint32_t pid : it->second.players) {
            if (const Account* a = accounts_.find(pid)) list.push_back(a);
        }
    }
    if (list.empty()) {
        auto r = response(req, 0x148);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[0x144] = 1;
        send(c.id, mid::GameWorldPlayerListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, 0x148);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
        put_str(r, 0x20, 32, list[i]->name);
        if (const AccountStatsRecord* s = stats_.find(list[i]->id))
            std::copy(s->blob.begin(), s->blob.end(), r.begin() + 0x40);
        put_i32(r, 0x140, 1);  // Ethernet
        r[0x144] = (i + 1 == list.size()) ? 1 : 0;
        send(c.id, mid::GameWorldPlayerListResponse, r);
    }
}

void OmegaServer::on_lobby_world_player_list(Conn& c, std::span<const std::uint8_t> req) {
    const auto room = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const bool psp_syphon = games::is_psp_syphon_game(c.game_id);
    std::vector<const Conn*> list;
    for (const auto& [id, other] : conns_) {
        if ((psp_syphon || games::is_psp_syphon_game(other.game_id)) &&
            c.game_id != other.game_id)
            continue;
        if (!other.closing && other.account_id &&
            (room == 0 || channel_of(other) == room || (psp_syphon && channel_of(other) == 0)))
            list.push_back(&other);
    }
    if (list.empty()) {
        auto r = response(req, 0x14c);
        put_i32(r, kStatusOffset, kMediusNoResult);
        r[0x148] = 1;
        send(c.id, mid::LobbyWorldPlayerListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, 0x14c);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, list[i]->world_id ? 3 : (channel_of(*list[i]) ? 2 : 1));
        put_i32(r, 0x20, static_cast<std::int32_t>(list[i]->account_id));
        put_str(r, 0x24, 32, list[i]->name);
        if (games::is_psp_syphon_game(c.game_id)) {
            ensure_psp_stats_loaded();
            const std::vector<std::uint8_t>* prof = &list[i]->sfco_profile;
            if (prof->empty()) {
                if (const auto pit = account_sfco_profile_.find(list[i]->account_id); pit != account_sfco_profile_.end())
                    prof = &pit->second;
            }
            if (!prof->empty()) {
                std::copy_n(prof->begin(), std::min<std::size_t>(prof->size(), 256), r.begin() + 0x44);
            }
        } else if (const AccountStatsRecord* s = stats_.find(list[i]->account_id))
            std::copy(s->blob.begin(), s->blob.end(), r.begin() + 0x44);
        put_i32(r, 0x144, 1);
        r[0x148] = (i + 1 == list.size()) ? 1 : 0;
        send(c.id, mid::LobbyWorldPlayerListResponse, r);
    }
}

void OmegaServer::on_end_game_report(Conn& c, std::span<const std::uint8_t> req) {
    const auto world = static_cast<std::uint32_t>(get_i32(req, 0x14));
    if (const auto it = games_.find(world); it != games_.end() && games::is_psp_syphon(it->second.app_id)) return;
    if (world != 0 && games_.count(world)) {
        close_world(world, "end game report");
        broadcast_roster();
    } else if (c.world_id != 0) {
        leave_world(c);
        broadcast_roster();
    }
}

void OmegaServer::on_player_info(Conn& c, std::span<const std::uint8_t> req) {
    const std::int32_t raw_id = get_i32(req, 0x28);
    auto r = response(req, 0x14c);
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
        send(c.id, mid::PlayerInfoResponse, r);
        return;
    }
    if (raw_id < 0) {
        put_i32(r, kStatusOffset, status::Success);
        put_i32(r, 0x3c, c.app_id ? c.app_id : games::kRcuyaNtscAppId);
        put_i32(r, 0x40, 0);  // MediusPlayerDisconnected
        put_i32(r, 0x44, 1);  // Ethernet
        send(c.id, mid::PlayerInfoResponse, r);
        return;
    }
    const auto id = static_cast<std::uint32_t>(raw_id);
    const Account* a = accounts_.find(id);
    if (!a) {
        put_i32(r, kStatusOffset, status::AccountNotFound);
    } else {
        put_i32(r, kStatusOffset, status::Success);
        put_str(r, 0x1c, 32, a->name);
        put_i32(r, 0x3c, c.app_id ? c.app_id : games::kRcuyaNtscAppId);
        const Conn* o = conn_of_account(id);
        put_i32(r, 0x40, o ? (o->world_id ? 3 : 2) : 0);
        put_i32(r, 0x44, 1);
        if (const AccountStatsRecord* s = stats_.find(id))
            std::copy(s->blob.begin(), s->blob.end(), r.begin() + 0x48);
    }
    send(c.id, mid::PlayerInfoResponse, r);
}

void OmegaServer::on_find_player(Conn& c, std::span<const std::uint8_t> req) {
    const std::int32_t search_type = get_i32(req, 0x28);
    const auto target_id = static_cast<std::uint32_t>(get_i32(req, 0x2c));
    const std::string target_name = get_str(req, 0x30, 32);
    const Account* a = nullptr;
    if (c.account_id) {
        const std::string conn_gid = c.game_id.empty() ? game_id_for_app(c.app_id) : c.game_id;
        a = (search_type == 0) ? accounts_.find(target_id)
                               : accounts_.find(target_name, account_game_scope(conn_gid));
    }
    auto r = response(req, 0x70);
    const Conn* o = a ? conn_of_account(a->id) : nullptr;
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
    } else if (!a || !o) {
        put_i32(r, kStatusOffset, status::AccountNotFound);
    } else {
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, o->app_id ? o->app_id : games::kRcuyaNtscAppId);
        put_str(r, 0x20, 32, o->world_id ? "UYA Game" : "UYA Lobby");
        put_i32(r, 0x40, o->world_id ? 1 : 0);  // ApplicationType: 1 = Game, 0 = LobbyChatChannel
        put_i32(r, 0x44, static_cast<std::int32_t>(o->world_id ? o->world_id : channel_of(*o)));
        put_i32(r, 0x48, static_cast<std::int32_t>(a->id));
        put_str(r, 0x4c, 32, a->name);
    }
    r[0x6c] = 1;
    send(c.id, mid::FindPlayerResponse, r);
}

void OmegaServer::on_buddy_add_direct(Conn& c, std::span<const std::uint8_t> req) {
    const auto target = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, 0x1c);
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (!accounts_.find(target) || target == c.account_id) code = status::AccountNotFound;
    else {
        social_.add_contacts(c.account_id, target);
        save_social();
    }
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::AddToBuddyListResponse, r);
}

void OmegaServer::on_buddy_list_basic(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<const Account*> list;
    if (c.account_id) {
        for (std::uint32_t id : social_.contacts(c.account_id))
            if (const Account* a = accounts_.find(id)) list.push_back(a);
    }
    if (list.empty()) {
        auto r = response(req, 0x48);
        put_i32(r, kStatusOffset, c.account_id ? kMediusNoResult : status::WMError);
        r[0x44] = 1;
        send(c.id, mid::GetBuddyListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, 0x48);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
        put_str(r, 0x20, 32, list[i]->name);
        const Conn* o = conn_of_account(list[i]->id);
        put_i32(r, 0x40, o ? (o->world_id ? 3 : 2) : 0);
        r[0x44] = (i + 1 == list.size()) ? 1 : 0;
        send(c.id, mid::GetBuddyListResponse, r);
    }
}

void OmegaServer::on_ignore_list(Conn& c, std::span<const std::uint8_t> req) {
    std::vector<const Account*> list;
    if (c.account_id) {
        for (std::uint32_t id : social_.ignored(c.account_id))
            if (const Account* a = accounts_.find(id)) list.push_back(a);
    }
    if (list.empty()) {
        auto r = response(req, 0x48);
        put_i32(r, kStatusOffset, c.account_id ? kMediusNoResult : status::WMError);
        r[0x44] = 1;
        send(c.id, mid::GetIgnoreListResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, 0x48);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i]->id));
        put_str(r, 0x20, 32, list[i]->name);
        const Conn* o = conn_of_account(list[i]->id);
        put_i32(r, 0x40, o ? (o->world_id ? 3 : 2) : 0);
        r[0x44] = (i + 1 == list.size()) ? 1 : 0;
        send(c.id, mid::GetIgnoreListResponse, r);
    }
}

void OmegaServer::on_ignore_add(Conn& c, std::span<const std::uint8_t> req) {
    const auto target = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, 0x1c);
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (!accounts_.find(target) || target == c.account_id) code = status::AccountNotFound;
    else if (social_.add_ignore(c.account_id, target)) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::AddToIgnoreListResponse, r);
}

void OmegaServer::on_ignore_remove(Conn& c, std::span<const std::uint8_t> req) {
    const auto target = static_cast<std::uint32_t>(get_i32(req, 0x28));
    auto r = response(req, 0x1c);
    std::int32_t code = status::Success;
    if (!c.account_id) code = status::WMError;
    else if (social_.remove_ignore(c.account_id, target)) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::RemoveFromIgnoreListResponse, r);
}

void OmegaServer::on_clear_game_list_filter(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::ClearGameListFilterResponse, r);
}

void OmegaServer::on_get_game_list_filter(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x30);
    put_i32(r, kStatusOffset, kMediusNoResult);
    r[0x2c] = 1;
    send(c.id, mid::GetGameListFilterResponse0, r);
}

void OmegaServer::on_get_world_security_level(Conn& c, std::span<const std::uint8_t> req) {
    const auto world_id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const std::int32_t app_type = get_i32(req, 0x2c);
    bool has_pass = false;
    if (const auto git = games_.find(world_id); git != games_.end()) has_pass = !git->second.password.empty();
    else if (const auto cit = channels_.find(world_id); cit != channels_.end()) has_pass = !cit->second.password.empty();
    auto r = response(req, 0x28);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(world_id));
    put_i32(r, 0x20, app_type);
    put_i32(r, 0x24, has_pass ? 1 : 0);
    send(c.id, mid::GetWorldSecurityLevelResponse, r);
}

void OmegaServer::on_chat_toggle(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::ChatToggleResponse, r);
}

void OmegaServer::on_binary_message(Conn& c, std::span<const std::uint8_t> req) {
    if (!c.account_id) return;
    const std::int32_t msg_type = get_i32(req, 0x28);
    const std::int32_t target_id = get_i32(req, 0x2c);
    const std::int32_t msg_size = std::clamp(get_i32(req, 0x30), 0, 384);
    std::vector<std::uint8_t> fwd(0x1b0, 0);
    put_str(fwd, 0, kMessageIdLength, get_str(req, 0, kMessageIdLength));
    put_i32(fwd, 0x18, msg_type);
    put_i32(fwd, 0x1c, static_cast<std::int32_t>(c.account_id));
    put_i32(fwd, 0x20, msg_size);
    const std::size_t copy_len = std::min<std::size_t>(static_cast<std::size_t>(msg_size),
                                                       req.size() > 0x34 ? req.size() - 0x34 : 0);
    if (copy_len > 0) std::copy_n(req.begin() + 0x34, copy_len, fwd.begin() + 0x24);
    const std::uint32_t room = channel_of(c);
    for (const auto& [id, other] : conns_) {
        if (other.closing || !other.account_id || id == c.id) continue;
        const bool match = (msg_type != 0 && target_id > 0)
            ? (static_cast<std::int32_t>(other.account_id) == target_id)
            : ((c.world_id != 0 && other.world_id == c.world_id) || (room != 0 && channel_of(other) == room));
        if (match) send(id, mid::BinaryFwdMessage, fwd);
    }
}

void OmegaServer::on_generic_chat_message(Conn& c, std::span<const std::uint8_t> req) {
    on_chat(c, req);
}

void OmegaServer::on_generic_chat_set_filter(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x2c);
    put_i32(r, 0x18, status::Success);
    if (req.size() >= 0x34) std::copy_n(req.begin() + 0x18, 0x10, r.begin() + 0x1c);
    send(c.id, mid::GenericChatSetFilterResponse, r);
}

void OmegaServer::on_update_ladder_stats_wide(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    if (!c.account_id) {
        put_i32(r, kStatusOffset, status::WMError);
        send(c.id, mid::UpdateLadderStatsWideResponse, r);
        return;
    }
    const std::int32_t ladder_type = get_i32(req, 0x18);
    StatsStore::UyaWideStats w{};
    for (std::size_t i = 0; i < 100 && 0x1c + i * 4 + 4 <= req.size(); ++i)
        w[i] = get_i32(req, 0x1c + i * 4);
    if (ladder_type == 1) {
        if (const auto* clan = social_.clan_for(c.account_id);
            clan && (clan->game_id.empty() || clan->game_id == c.game_id)) {
            stats_.update_uya_clan_wide(clan->id, w);
            mark_stats_dirty();
        }
    } else {
        if (c.game_id == "rcuya") {
            if (w[0] < 40 || w[0] > 44) w[0] = (c.location_id >= 40 && c.location_id <= 44) ? c.location_id : 40;
            c.location_id = w[0];
            account_location_[c.account_id] = w[0];
        }
        stats_.update_uya_wide(c.account_id, w);
        mark_stats_dirty();
    }
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::UpdateLadderStatsWideResponse, r);
}

void OmegaServer::on_get_ladder_stats_wide(Conn& c, std::span<const std::uint8_t> req) {
    const std::int32_t target_id = get_i32(req, 0x18);
    const std::int32_t ladder_type = get_i32(req, 0x1c);
    auto r = response(req, 0x1b0);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, target_id);
    StatsStore::UyaWideStats w{};
    if (ladder_type == 1) {
        if (target_id > 0) {
            const auto cid = static_cast<std::uint32_t>(target_id);
            const auto* clan = social_.clan(cid);
            if (!games::is_psp_syphon_game(c.game_id) ||
                (clan && (clan->game_id.empty() || clan->game_id == c.game_id))) {
                if (const auto* found = stats_.find_uya_clan_wide(cid)) w = *found;
            }
        }
    } else {
        const auto uid = static_cast<std::uint32_t>(target_id > 0 ? target_id : static_cast<std::int32_t>(c.account_id));
        const Account* acc = uid ? accounts_.find(uid) : nullptr;
        if (!games::is_psp_syphon_game(c.game_id) || (acc && acc->can_access_game(c.game_id, true))) {
            if (const auto* found = stats_.find_uya_wide(uid)) w = *found;
        }
        if (c.game_id == "rcuya") {
            if (w[0] < 40 || w[0] > 44) w[0] = 40;
            const auto* clan = uid ? social_.clan_for(uid) : nullptr;
            w[12] = clan ? static_cast<std::int32_t>(clan->id) : -1;
            w[65] = w[12];
        }
    }
    for (std::size_t i = 0; i < 100; ++i) put_i32(r, 0x20 + i * 4, w[i]);
    send(c.id, mid::GetLadderStatsWideResponse, r);
}

void OmegaServer::on_ladder_list_extra_info(Conn& c, std::span<const std::uint8_t> req) {
    const int stat_idx = std::clamp(get_i32(req, 0x18), 0, 99);
    const bool descending = get_i32(req, 0x1c) != 0;
    const int start_pos = std::max(1, get_i32(req, 0x20));
    const int page_size = std::clamp(get_i32(req, 0x24), 1, 64);
    struct Entry {
        const Account* acc = nullptr;
        std::int32_t val = 0;
    };
    std::vector<Entry> ranked;
    for (const auto& acc : accounts_.accounts()) {
        if ((acc.game_id.empty() ? "sfos" : acc.game_id) != "rcuya") continue;
        const auto* w = stats_.find_uya_wide(acc.id);
        ranked.push_back({&acc, w ? (*w)[static_cast<std::size_t>(stat_idx)] : 0});
    }
    std::sort(ranked.begin(), ranked.end(), [&](const Entry& a, const Entry& b) {
        if (a.val != b.val) return descending ? (a.val > b.val) : (a.val < b.val);
        return a.acc->id < b.acc->id;
    });
    const std::size_t begin = static_cast<std::size_t>(start_pos - 1);
    if (begin >= ranked.size()) {
        auto r = response(req, 0x1d8);
        put_i32(r, 0x18, kMediusNoResult);
        r[0x1d4] = 1;
        send(c.id, mid::LadderListExtraInfoResponse, r);
        return;
    }
    const std::size_t end = std::min(ranked.size(), begin + static_cast<std::size_t>(page_size));
    for (std::size_t i = begin; i < end; ++i) {
        const Account& a = *ranked[i].acc;
        auto r = response(req, 0x1d8);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(i + 1));
        put_i32(r, 0x20, ranked[i].val);
        put_i32(r, 0x24, static_cast<std::int32_t>(a.id));
        put_str(r, 0x28, 32, a.name);
        if (const AccountStatsRecord* s = stats_.find(a.id))
            std::copy(s->blob.begin(), s->blob.end(), r.begin() + 0x48);
        if (const Conn* o = conn_of_account(a.id)) {
            put_i32(r, 0x148, o->world_id ? 3 : 2);
            const std::uint32_t ch_id = channel_of(*o);
            const auto ch_it = ch_id ? channels_.find(ch_id) : channels_.end();
            put_i32(r, 0x14c, static_cast<std::int32_t>(ch_id ? ch_id : 1));
            put_i32(r, 0x150, static_cast<std::int32_t>(o->world_id));
            put_str(r, 0x154, 64, ch_it != channels_.end() ? ch_it->second.name : config_.server_name);
            if (const auto git = games_.find(o->world_id); git != games_.end())
                put_str(r, 0x194, 64, git->second.game_name);
        }
        r[0x1d4] = (i + 1 == end) ? 1 : 0;
        send(c.id, mid::LadderListExtraInfoResponse, r);
    }
}

void OmegaServer::on_ladder_position_extra_info(Conn& c, std::span<const std::uint8_t> req) {
    const auto target_id = static_cast<std::uint32_t>(get_i32(req, 0x18));
    const int stat_idx = std::clamp(get_i32(req, 0x1c), 0, 99);
    const bool descending = get_i32(req, 0x20) != 0;
    struct Entry {
        std::uint32_t id = 0;
        std::int32_t val = 0;
    };
    std::vector<Entry> ranked;
    for (const auto& acc : accounts_.accounts()) {
        if ((acc.game_id.empty() ? "sfos" : acc.game_id) != "rcuya") continue;
        const auto* w = stats_.find_uya_wide(acc.id);
        ranked.push_back({acc.id, w ? (*w)[static_cast<std::size_t>(stat_idx)] : 0});
    }
    std::sort(ranked.begin(), ranked.end(), [&](const Entry& a, const Entry& b) {
        if (a.val != b.val) return descending ? (a.val > b.val) : (a.val < b.val);
        return a.id < b.id;
    });
    std::uint32_t pos = 1;
    for (std::size_t i = 0; i < ranked.size(); ++i) {
        if (ranked[i].id == target_id) {
            pos = static_cast<std::uint32_t>(i + 1);
            break;
        }
    }
    auto r = response(req, 0x24);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(pos));
    put_i32(r, 0x20, static_cast<std::int32_t>(std::max<std::size_t>(1, ranked.size())));
    send(c.id, mid::LadderPositionExtraInfoResponse, r);
}

void OmegaServer::on_get_total_rankings(Conn& c, std::span<const std::uint8_t> req) {
    std::size_t count = 0;
    for (const auto& acc : accounts_.accounts()) {
        if ((acc.game_id.empty() ? "sfos" : acc.game_id) == "rcuya") ++count;
    }
    auto r = response(req, 0x20);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(std::max<std::size_t>(1, count)));
    send(c.id, mid::GetTotalRankingsResponse, r);
}

void OmegaServer::on_clan_ladder_list(Conn& c, std::span<const std::uint8_t> req) {
    const int stat_idx = std::clamp(get_i32(req, 0x18), 0, 99);
    const bool descending = get_i32(req, 0x1c) != 0;
    const int start_pos = std::max(1, get_i32(req, 0x20));
    const int page_size = std::clamp(get_i32(req, 0x24), 1, 64);
    struct Entry {
        const SocialStore::Clan* clan = nullptr;
        std::int32_t val = 0;
    };
    std::vector<Entry> ranked;
    for (const auto& [cid, cl] : social_.clans()) {
        const auto* w = stats_.find_uya_clan_wide(cid);
        ranked.push_back({&cl, w ? (*w)[static_cast<std::size_t>(stat_idx)] : 0});
    }
    std::sort(ranked.begin(), ranked.end(), [&](const Entry& a, const Entry& b) {
        if (a.val != b.val) return descending ? (a.val > b.val) : (a.val < b.val);
        return a.clan->id < b.clan->id;
    });
    const std::size_t begin = static_cast<std::size_t>(start_pos - 1);
    if (begin >= ranked.size()) {
        auto r = response(req, 0x48);
        put_i32(r, 0x40, kMediusNoResult);
        r[0x44] = 1;
        send(c.id, mid::ClanLadderListResponse, r);
        return;
    }
    const std::size_t end = std::min(ranked.size(), begin + static_cast<std::size_t>(page_size));
    for (std::size_t i = begin; i < end; ++i) {
        auto r = response(req, 0x48);
        put_i32(r, 0x18, static_cast<std::int32_t>(ranked[i].clan->id));
        put_str(r, 0x1c, 32, ranked[i].clan->name);
        put_i32(r, 0x3c, static_cast<std::int32_t>(i + 1));
        put_i32(r, 0x40, status::Success);
        r[0x44] = (i + 1 == end) ? 1 : 0;
        send(c.id, mid::ClanLadderListResponse, r);
    }
}

void OmegaServer::on_clan_ladder_position(Conn& c, std::span<const std::uint8_t> req) {
    const auto clan_id = static_cast<std::uint32_t>(get_i32(req, 0x18));
    const int stat_idx = std::clamp(get_i32(req, 0x1c), 0, 99);
    const bool descending = get_i32(req, 0x20) != 0;
    struct Entry {
        std::uint32_t id = 0;
        std::int32_t val = 0;
    };
    std::vector<Entry> ranked;
    for (const auto& [cid, cl] : social_.clans()) {
        const auto* w = stats_.find_uya_clan_wide(cid);
        ranked.push_back({cid, w ? (*w)[static_cast<std::size_t>(stat_idx)] : 0});
    }
    std::sort(ranked.begin(), ranked.end(), [&](const Entry& a, const Entry& b) {
        if (a.val != b.val) return descending ? (a.val > b.val) : (a.val < b.val);
        return a.id < b.id;
    });
    std::uint32_t pos = 1;
    for (std::size_t i = 0; i < ranked.size(); ++i) {
        if (ranked[i].id == clan_id) {
            pos = static_cast<std::uint32_t>(i + 1);
            break;
        }
    }
    auto r = response(req, 0x24);
    put_i32(r, 0x18, status::Success);
    put_i32(r, 0x1c, static_cast<std::int32_t>(pos));
    put_i32(r, 0x20, static_cast<std::int32_t>(std::max<std::size_t>(1, ranked.size())));
    send(c.id, mid::ClanLadderPositionResponse, r);
}

void OmegaServer::on_clan_transfer_leadership(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    const auto new_leader = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const std::int32_t code = c.account_id ? social_.transfer_clan_leadership(c.account_id, new_leader) : status::WMError;
    if (code == status::Success) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::TransferClanLeadershipResponse, r);
}

void OmegaServer::on_clan_update_stats(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    const auto clan_id = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const std::int32_t code = c.account_id ? social_.set_clan_stats(c.account_id, clan_id, req.subspan(0x2c, 256))
                                           : status::WMError;
    if (code == status::Success) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::UpdateClanStatsResponse, r);
}

void OmegaServer::on_clan_modify_message(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    const std::int32_t code = c.account_id ? social_.set_clan_message(c.account_id, get_str(req, 0x2c, 200))
                                           : status::WMError;
    if (code == status::Success) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::ModifyClanMessageResponse, r);
}

void OmegaServer::on_clan_invitations_sent(Conn& c, std::span<const std::uint8_t> req) {
    const auto list = c.account_id ? social_.clan_invitations_sent(c.account_id)
                                   : std::vector<SocialStore::ClanInvitation>{};
    if (list.empty()) {
        auto r = response(req, 0x114);
        put_i32(r, kStatusOffset, c.account_id ? kMediusNoResult : status::WMError);
        r[0x110] = 1;
        send(c.id, mid::GetClanInvitationsSentResponse, r);
        return;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto r = response(req, 0x114);
        put_i32(r, 0x18, status::Success);
        put_i32(r, 0x1c, static_cast<std::int32_t>(list[i].account));
        if (const Account* a = accounts_.find(list[i].account)) put_str(r, 0x20, 32, a->name);
        put_str(r, 0x40, 200, list[i].message);
        put_i32(r, 0x108, 0);
        put_i32(r, 0x10c, static_cast<std::int32_t>(list[i].id));
        r[0x110] = (i + 1 == list.size()) ? 1 : 0;
        send(c.id, mid::GetClanInvitationsSentResponse, r);
    }
}

void OmegaServer::on_clan_revoke_invitation(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    const auto target = static_cast<std::uint32_t>(get_i32(req, 0x28));
    const std::int32_t code = c.account_id ? social_.revoke_clan_invitation(c.account_id, target) : status::WMError;
    if (code == status::Success) save_social();
    put_i32(r, kStatusOffset, code);
    send(c.id, mid::RevokeClanInvitationResponse, r);
}

void OmegaServer::on_clan_request_challenge(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::RequestClanTeamChallengeResponse, r);
}

void OmegaServer::on_clan_get_challenges(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c4);
    put_i32(r, kStatusOffset, kMediusNoResult);
    r[0x1bc] = 1;
    send(c.id, mid::GetClanTeamChallengesResponse, r);
}

void OmegaServer::on_clan_respond_challenge(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::RespondToClanTeamChallengeResponse, r);
}

void OmegaServer::on_clan_revoke_challenge(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::RevokeClanTeamChallengeResponse, r);
}

void OmegaServer::on_clan_challenge_history(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x28);
    put_i32(r, kStatusOffset, kMediusNoResult);
    r[0x24] = 1;
    send(c.id, mid::GetClanTeamChallengeHistoryResponse, r);
}

void OmegaServer::on_account_delete(Conn& c, std::span<const std::uint8_t> req) {
    auto r = response(req, 0x1c);
    put_i32(r, kStatusOffset, status::Success);
    send(c.id, mid::AccountDeleteResponse, r);
}

void OmegaServer::on_file_op(Conn& c, std::uint16_t resp_type, std::span<const std::uint8_t> req) {
    const std::size_t sz = (resp_type == mid::FileDownloadResponse) ? 0x144 : 0x1c;
    auto r = response(req, sz);
    put_i32(r, kStatusOffset, status::Success);
    if (resp_type == mid::FileDownloadResponse) put_i32(r, 0x13c, 3);  // MediusXferStatus: Completed
    send(c.id, resp_type, r);
}

}  // namespace omega::online
