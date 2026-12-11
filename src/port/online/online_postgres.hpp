#pragma once

#include <array>
#include <memory>
#include <string>
#include <string_view>

namespace omega::online {

enum class PlayerStore : unsigned { Accounts, Stats, Social };
enum class PostgresAccess { ReadOnly, Exclusive, Shared };
using PlayerSnapshots = std::array<std::string, 3>;

class PostgresPlayerStore {
public:
    PostgresPlayerStore(const std::string& service, PostgresAccess access);
    ~PostgresPlayerStore();
    PostgresPlayerStore(const PostgresPlayerStore&) = delete;
    PostgresPlayerStore& operator=(const PostgresPlayerStore&) = delete;

    std::string read(PlayerStore store);
    PlayerSnapshots read_all();
    void write(PlayerStore store, std::string_view data);
    void initialize(const PlayerSnapshots& snapshots);
    std::array<bool, 3> begin_shared_update();
    void commit_shared_update();
    void abandon_shared_update() noexcept;
    bool shared() const { return access_ == PostgresAccess::Shared; }
    void check_connection();
    bool failed() const { return failed_; }

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    PostgresAccess access_;
    bool failed_ = false;
    bool updating_ = false;
};

}  // namespace omega::online
