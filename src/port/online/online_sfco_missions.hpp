#pragma once
// Custom mission storage and moderation backend for Syphon Filter: Combat Ops
// (US NPUG-80114 / 21064, EU NPEG-00004 / 21074).

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace omega::online {

class SfcoMissionStore {
public:
    static constexpr std::size_t kMaxMissionBytes = 98304;  // Covers 81,960-byte ENCB payloads.

    struct Mission {
        std::int32_t id = 0;
        std::uint32_t owner_account = 0;
        std::string hash;
        std::string name;
        std::string author;
        std::int32_t theme = 0;
        std::int32_t combat_type = 0;
        std::int32_t terrain = 0;
        std::int32_t time_of_day = 0;
        std::int32_t weather = 0;
        std::int32_t is_inappropriate = 0;
        bool hidden = false;
        std::int32_t downloads = 0;
        std::int32_t plays = 0;
        std::int32_t total_play_minutes = 0;
        std::int32_t team_a_wins = 0;
        std::int32_t team_b_wins = 0;
        std::map<std::uint32_t, std::int32_t> votes;  // account_id -> 1..5 or -2 (inappropriate)
        std::vector<std::uint8_t> raw_data;

        int star_vote_count() const;
        double average_rating() const;
        int inappropriate_report_count() const;
    };

    struct ImportSpec {
        std::uint32_t owner_account = 10;
        std::string name;
        std::string author;
        std::string hash;
        std::int32_t theme = 0;
        std::int32_t combat_type = 0;
        std::int32_t terrain = 0;
        std::int32_t time_of_day = 0;
        std::int32_t weather = 0;
        std::int32_t is_inappropriate = 0;
        bool hidden = false;
        bool featured = false;
        bool newest = true;
        std::vector<std::uint8_t> raw_data;
    };

    explicit SfcoMissionStore(std::filesystem::path file = {}) : file_(std::move(file)) {}
    ~SfcoMissionStore() noexcept;
    SfcoMissionStore(const SfcoMissionStore&) = default;
    SfcoMissionStore& operator=(const SfcoMissionStore&) = default;
    SfcoMissionStore(SfcoMissionStore&& other) noexcept;
    SfcoMissionStore& operator=(SfcoMissionStore&& other) noexcept;

    void set_file(std::filesystem::path file) { file_ = std::move(file); }
    const std::filesystem::path& file() const { return file_; }

    void load();
    void save() const;
    bool dirty() const { return dirty_; }
    void flush() const;

    const Mission* find_by_id(std::int32_t id) const;
    const Mission* find_visible_by_id(std::int32_t id) const;
    const Mission* find_by_hash(std::string_view hash) const;
    std::int32_t reserve_or_update_submit(std::uint32_t account_id, std::string name, std::int32_t theme,
                                          std::int32_t combat_type, std::string author, std::int32_t terrain,
                                          std::string hash);
    bool store_upload_bytes(std::int32_t id, std::span<const std::uint8_t> bytes);
    bool init_metadata(std::int32_t id, std::uint32_t account_id, std::string name, std::int32_t theme,
                       std::int32_t combat_type, std::string author, std::int32_t terrain, std::string hash,
                       std::int32_t time_of_day, std::int32_t weather);
    const Mission* increment_download(std::int32_t id);
    void list_add(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id);
    void list_remove(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id);
    std::vector<const Mission*> get_list(std::uint32_t account_id, std::int32_t list_type) const;
    std::vector<const Mission*> all_official() const;
    std::vector<const Mission*> get_popular(std::size_t max_count) const;
    std::int32_t get_vote(std::uint32_t account_id, std::int32_t mission_id) const;
    void cast_vote(std::uint32_t account_id, std::int32_t mission_id, std::int32_t rating);
    void record_match_stats(std::int32_t mission_id, std::int32_t play_minutes, std::int32_t winning_team);

    // Admin moderation & backup/curation operations:
    std::vector<const Mission*> all_missions() const;
    bool in_list(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id) const;
    bool is_featured(std::int32_t id) const { return in_list(10, 3, id); }
    bool is_newest(std::int32_t id) const { return in_list(12, 2, id); }
    bool set_hidden(std::int32_t id, bool hidden);
    bool set_inappropriate(std::int32_t id, bool inappropriate);
    bool set_featured(std::int32_t id, bool featured);
    bool erase_mission(std::int32_t id);
    std::optional<std::string> export_json(std::optional<std::int32_t> id = std::nullopt) const;
    std::int32_t import_mission(ImportSpec spec, std::string* error = nullptr);
    std::vector<std::int32_t> import_json(std::string_view json_text,
                                          std::optional<std::uint32_t> override_owner = std::nullopt,
                                          std::optional<bool> override_featured = std::nullopt,
                                          std::string* error = nullptr);

    static std::string encode_base64(std::span<const std::uint8_t> bytes);
    static std::optional<std::vector<std::uint8_t>> decode_base64(std::string_view text);

private:
    std::filesystem::path file_;
    std::int32_t next_id_ = 1;
    std::map<std::int32_t, Mission> missions_;
    std::map<std::pair<std::uint32_t, std::int32_t>, std::vector<std::int32_t>> lists_;
    mutable bool dirty_ = false;
};

}  // namespace omega::online
