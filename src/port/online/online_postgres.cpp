#include "online_postgres.hpp"

#include <algorithm>
#include <stdexcept>

#ifdef OPENMEDIUS_POSTGRES
#include <libpq-fe.h>

#include <limits>

namespace omega::online {
namespace {

using Result = std::unique_ptr<PGresult, decltype(&PQclear)>;
constexpr std::array kNames = {"accounts", "stats", "social"};

std::size_t store_index(std::string_view name) {
    const auto it = std::find(kNames.begin(), kNames.end(), name);
    if (it == kNames.end()) throw std::runtime_error("PostgreSQL: unexpected player store");
    return static_cast<std::size_t>(it - kNames.begin());
}

std::string value(PGresult* result, int row, int column) {
    if (PQgetisnull(result, row, column)) throw std::runtime_error("PostgreSQL: incomplete player store");
    return {PQgetvalue(result, row, column), static_cast<std::size_t>(PQgetlength(result, row, column))};
}

[[noreturn]] void query_failed(std::string_view action, PGresult* result) {
    const auto* code = result ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : nullptr;
    throw std::runtime_error("PostgreSQL: " + std::string(action) +
                             (code ? " failed (SQLSTATE " + std::string(code) + ")" : " failed (connection or I/O error)"));
}

}  // namespace

struct PostgresPlayerStore::Impl {
    std::unique_ptr<PGconn, decltype(&PQfinish)> connection{nullptr, PQfinish};
    std::array<std::string, 3> revisions;

    Result execute(const char* sql, std::string_view action, ExecStatusType expected, int count = 0,
                   const char* const* values = nullptr, const int* lengths = nullptr,
                   const int* formats = nullptr, int result_format = 0) {
        Result result(PQexecParams(connection.get(), sql, count, nullptr, values, lengths, formats, result_format),
                      PQclear);
        if (!result || PQresultStatus(result.get()) != expected) query_failed(action, result.get());
        return result;
    }

    void lock_update() {
        execute("BEGIN ISOLATION LEVEL READ COMMITTED", "start player-data update", PGRES_COMMAND_OK);
        execute("SELECT pg_catalog.pg_advisory_xact_lock(1347375181, 2)", "lock player-data update", PGRES_TUPLES_OK);
    }

    void put(const char* statement, PlayerStore store, std::string_view data, bool versioned = false) {
        if (data.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
            throw std::runtime_error("PostgreSQL: player store is too large to save");
        const char* values[] = {kNames.at(static_cast<unsigned>(store)), data.empty() ? "" : data.data()};
        const int lengths[] = {0, static_cast<int>(data.size())};
        const int formats[] = {0, 1};
        const auto result = execute(statement, "save player store", versioned ? PGRES_TUPLES_OK : PGRES_COMMAND_OK,
                                    2, values, lengths, formats);
        if (std::string_view(PQcmdTuples(result.get())) != "1")
            throw std::runtime_error("PostgreSQL: expected to save exactly one player store");
        // Account changes must also refresh this node's cached session permissions on its next update.
        if (versioned && store != PlayerStore::Accounts)
            revisions.at(static_cast<unsigned>(store)) = value(result.get(), 0, 0);
    }
};

PostgresPlayerStore::PostgresPlayerStore(const std::string& service, PostgresAccess access)
    : impl_(std::make_unique<Impl>()), access_(access) {
    const char* keys[] = {"service", "application_name", "connect_timeout", nullptr};
    const char* values[] = {service.c_str(), "OpenMedius", "5", nullptr};
    impl_->connection.reset(PQconnectdbParams(keys, values, 0));
    if (!impl_->connection || PQstatus(impl_->connection.get()) != CONNECTION_OK)
        throw std::runtime_error("PostgreSQL: cannot connect; check the libpq service, credentials, and server");
    PQsetNoticeProcessor(impl_->connection.get(), [](void*, const char*) {}, nullptr);
    impl_->execute("SET statement_timeout = '5s'", "set statement timeout", PGRES_COMMAND_OK);
    if (access_ != PostgresAccess::ReadOnly) {
        // Keep the original session lock key so older binaries and maintenance commands cannot overlap with shared nodes.
        auto lock = impl_->execute(shared() ? "SELECT pg_catalog.pg_try_advisory_lock_shared(1347375181, 1)"
                                            : "SELECT pg_catalog.pg_try_advisory_lock(1347375181, 1)",
                                   "acquire player-data writer lock", PGRES_TUPLES_OK);
        if (PQntuples(lock.get()) != 1 || std::string_view(PQgetvalue(lock.get(), 0, 0)) != "t")
            throw std::runtime_error("PostgreSQL: another OpenMedius process owns this database's player data");
    }
    if (shared()) {
        impl_->execute("SET idle_in_transaction_session_timeout = '15s'", "set transaction idle timeout", PGRES_COMMAND_OK);
        impl_->execute("SET synchronous_commit = on", "require durable player-data commits", PGRES_COMMAND_OK);
        impl_->lock_update();
        const auto column = impl_->execute(
            "SELECT 1 FROM pg_catalog.pg_attribute "
            "WHERE attrelid = 'public.openmedius_player_store_v1'::pg_catalog.regclass "
            "AND attname = 'revision' AND NOT attisdropped",
            "check shared player-data schema (run import-player-data first)", PGRES_TUPLES_OK);
        if (PQntuples(column.get()) == 0) {
            impl_->execute("ALTER TABLE public.openmedius_player_store_v1 ADD COLUMN revision bigint NOT NULL DEFAULT 0",
                           "upgrade shared player-data schema", PGRES_COMMAND_OK);
        }
        impl_->execute("COMMIT", "commit shared player-data schema", PGRES_COMMAND_OK);
    }
}

PostgresPlayerStore::~PostgresPlayerStore() = default;

std::string PostgresPlayerStore::read(PlayerStore store) {
    const char* key = kNames.at(static_cast<unsigned>(store));
    const auto result = impl_->execute("SELECT payload FROM public.openmedius_player_store_v1 WHERE name = $1",
                                      "read player store (run import-player-data first)", PGRES_TUPLES_OK,
                                      1, &key, nullptr, nullptr, 1);
    if (PQntuples(result.get()) != 1 || PQgetisnull(result.get(), 0, 0))
        throw std::runtime_error("PostgreSQL: player data is incomplete; run import-player-data on an empty database or restore a backup");
    return value(result.get(), 0, 0);
}

PlayerSnapshots PostgresPlayerStore::read_all() {
    const auto result = impl_->execute("SELECT name, payload FROM public.openmedius_player_store_v1",
                                      "read player stores (run import-player-data first)", PGRES_TUPLES_OK,
                                      0, nullptr, nullptr, nullptr, 1);
    if (PQntuples(result.get()) != static_cast<int>(kNames.size()))
        throw std::runtime_error("PostgreSQL: player data is incomplete; run import-player-data on an empty database or restore a backup");
    PlayerSnapshots snapshots;
    for (int i = 0; i < PQntuples(result.get()); ++i)
        snapshots[store_index(value(result.get(), i, 0))] = value(result.get(), i, 1);
    return snapshots;
}

std::array<bool, 3> PostgresPlayerStore::begin_shared_update() {
    if (!shared() || updating_ || failed_) throw std::runtime_error("PostgreSQL: cannot start shared player-data update");
    impl_->lock_update();
    updating_ = true;
    const auto result = impl_->execute("SELECT name, revision FROM public.openmedius_player_store_v1",
                                      "check shared player-data revisions", PGRES_TUPLES_OK);
    if (PQntuples(result.get()) != static_cast<int>(kNames.size()))
        throw std::runtime_error("PostgreSQL: player data is incomplete");
    std::array<bool, 3> changed{};
    for (int i = 0; i < PQntuples(result.get()); ++i) {
        const auto index = store_index(value(result.get(), i, 0));
        auto revision = value(result.get(), i, 1);
        changed[index] = impl_->revisions[index] != revision;
        impl_->revisions[index] = std::move(revision);
    }
    return changed;
}

void PostgresPlayerStore::commit_shared_update() {
    if (!updating_ || failed_)
        throw std::runtime_error("PostgreSQL: shared player-data update failed; stopping without acknowledging it");
    const auto result = impl_->execute("COMMIT", "commit player-data update", PGRES_COMMAND_OK);
    if (std::string_view(PQcmdStatus(result.get())) != "COMMIT")
        throw std::runtime_error("PostgreSQL: player-data update was not committed");
    updating_ = false;
}

void PostgresPlayerStore::abandon_shared_update() noexcept {
    failed_ = true;
    updating_ = false;
    impl_->connection.reset();
}

void PostgresPlayerStore::write(PlayerStore store, std::string_view data) {
    try {
        if (access_ == PostgresAccess::ReadOnly || failed_ || (shared() && !updating_))
            throw std::runtime_error("PostgreSQL: player-data writer is unavailable");
        if (shared()) {
            impl_->put("UPDATE public.openmedius_player_store_v1 SET payload = $2::bytea, revision = revision + 1 "
                       "WHERE name = $1 RETURNING revision", store, data, true);
        } else {
            impl_->put("UPDATE public.openmedius_player_store_v1 SET payload = $2::bytea WHERE name = $1", store, data);
        }
    } catch (const std::exception&) {
        failed_ = true;
        throw;
    }
}

void PostgresPlayerStore::initialize(const PlayerSnapshots& snapshots) {
    if (access_ != PostgresAccess::Exclusive)
        throw std::runtime_error("PostgreSQL: initializing requires exclusive write access");
    impl_->execute("BEGIN", "start player-data import", PGRES_COMMAND_OK);
    impl_->execute(
        "CREATE TABLE IF NOT EXISTS public.openmedius_player_store_v1 ("
        "name text PRIMARY KEY CHECK (name IN ('accounts', 'stats', 'social')), payload bytea NOT NULL)",
        "create player-data table", PGRES_COMMAND_OK);
    const auto count = impl_->execute("SELECT count(*) FROM public.openmedius_player_store_v1",
                                      "check import destination", PGRES_TUPLES_OK);
    if (PQntuples(count.get()) != 1 || std::string_view(PQgetvalue(count.get(), 0, 0)) != "0")
        throw std::runtime_error("PostgreSQL: import refused because the database already contains player data");
    for (unsigned i = 0; i < snapshots.size(); ++i)
        impl_->put("INSERT INTO public.openmedius_player_store_v1 (name, payload) VALUES ($1, $2::bytea)",
                   static_cast<PlayerStore>(i), snapshots[i]);
    impl_->execute("COMMIT", "commit player-data import", PGRES_COMMAND_OK);
}

void PostgresPlayerStore::check_connection() {
    if (failed_) throw std::runtime_error("PostgreSQL: a player-data write failed; stopping without falling back to files");
    impl_->execute("SELECT 1", "check player-data connection", PGRES_TUPLES_OK);
}

}  // namespace omega::online

#else

namespace omega::online {
namespace {
[[noreturn]] void unavailable() {
    throw std::runtime_error("PostgreSQL: this binary was built without OPENMEDIUS_POSTGRES");
}
}  // namespace

struct PostgresPlayerStore::Impl {};
PostgresPlayerStore::PostgresPlayerStore(const std::string&, PostgresAccess access) : access_(access) { unavailable(); }
PostgresPlayerStore::~PostgresPlayerStore() = default;
std::string PostgresPlayerStore::read(PlayerStore) { unavailable(); }
PlayerSnapshots PostgresPlayerStore::read_all() { unavailable(); }
void PostgresPlayerStore::write(PlayerStore, std::string_view) { unavailable(); }
void PostgresPlayerStore::initialize(const PlayerSnapshots&) { unavailable(); }
std::array<bool, 3> PostgresPlayerStore::begin_shared_update() { unavailable(); }
void PostgresPlayerStore::commit_shared_update() { unavailable(); }
void PostgresPlayerStore::abandon_shared_update() noexcept {}
void PostgresPlayerStore::check_connection() { unavailable(); }

}  // namespace omega::online

#endif
