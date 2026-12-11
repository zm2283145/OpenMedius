# PostgreSQL player data

OpenMedius can keep accounts, stats, and social data in PostgreSQL instead of writable text files. It keeps the existing formats as three binary snapshots and retains IDs, password hashes, MFA secrets and replay counters, game scopes, roles, stats, and social links without conversion. By default, each database serves one **exclusive writer**, even if the public and admin HTTPS proxies are on separate hosts. Multiple Omega Strain servers can opt into [shared writes](#share-player-data-across-omega-strain-servers).

The policy file, server config, keys, and logs stay local. Active sessions and matches are still kept in memory. Treat database backups, exported player data, and the original files as sensitive.

## Set up the database

1. Install the PostgreSQL client development library (`libpq-dev` on Debian or Ubuntu) and build with `cmake -S . -B build -DOPENMEDIUS_POSTGRES=ON`. Build `omega_server` with `cmake --build build --target omega_server`. Install `libpq` on the runtime host. A default build does not depend on PostgreSQL.
2. Create a dedicated PostgreSQL database and a non-superuser role that owns it. Do not share that database with other applications. Connect directly or through a session-mode proxy: a transaction-pooling proxy cannot preserve the session locks.
3. Configure a [libpq service](https://www.postgresql.org/docs/current/libpq-pgservice.html) named `openmedius`. For a same-host Linux deployment with a matching database and OS role and peer authentication:

   ```ini
   [openmedius]
   host=/var/run/postgresql
   dbname=openmedius
   user=omega
   ```

   Set `PGSERVICEFILE` for the process and maintenance commands if you use a custom path. With the hardened systemd unit, place the file outside the protected home directory (for example in `/etc/omega_server/`). For a remote database, use TLS with `sslmode=verify-full` and a private network. Keep passwords in a restricted libpq password file (`PGPASSFILE` for an explicit path), not in the service name, repository, or command line.

## Migrate and verify

Rehearse on an isolated database before scheduling downtime. Use the same `--data-dir`, `--config`, and any custom store paths that the server uses.

For a synthetic rehearsal against an empty, disposable database, run `python3 tests/postgres_player_data_test.py build/omega_server openmedius_test`, where `openmedius_test` is its libpq service name. The test starts both exclusive and shared nodes and uses `psql` to inject a failed commit. It deliberately populates and alters the target database; never use the production service name.

1. Gracefully stop the game service so the source files no longer change. Back up the full data directory and retain the prior binary and config. Do not expose the new service to players until smoke checks pass.
2. Add `postgres_service=openmedius` to `omega_server.cfg`. Run these as the service user with the same libpq environment:

   ```bash
   omega_server import-player-data --data-dir /var/lib/omega_server --config omega_server.cfg
   omega_server check --data-dir /var/lib/omega_server --config omega_server.cfg
   ```

   The import requires all three legacy files at their configured paths; supply an explicitly empty file only for a store that had no data. For an entirely new server, use `import-player-data --empty` instead. The importer validates the files and writes them in a single transaction, then reads them back for verification. Import refuses to overwrite an existing database. It does not change the source files.
3. Start the new service. Confirm the logs report `PostgreSQL (exclusive writer)`. Verify a test login, stats and contacts, the admin dashboard, and a representative retail game connection before reopening access. Schedule PostgreSQL backups and monitor database failures; the flat-file backup rotation no longer covers the migrated player data.

## Share player data across Omega Strain servers

1. Rehearse on an isolated database and back up the target PostgreSQL database. Stop all OpenMedius writers before switching an existing database to shared mode. For an empty database, first run `import-player-data` as above, including `--empty` for a fresh installation. Do not import a second server's independent store into a populated database.
2. Use a separate data directory and distinct client endpoints for each game server. Give each node an updated PostgreSQL-enabled binary and a `postgres_service` that targets the **same database**, and set `postgres_shared=1` on each. Use the same `max_results` on each node so that no node unexpectedly prunes the shared history. Keep each node's player policy text and version consistent.
3. Start the first node with the role that owns the player-data table; it adds a revision column in place, without changing the snapshots. Start the remaining nodes and look for `PostgreSQL (shared writers)` on each. A legacy or default exclusive writer cannot run alongside shared writers. Changing the mode requires a process restart.

Account creation, password and MFA changes, moderation writes, statistics, and contacts use the latest committed data. Each request's persistent changes commit together before the server sends its reply. A failed database operation stops the affected node instead of sending success or switching to local files. The game reports a complete per-player stats record, so for the same account the latest accepted report replaces the prior record; separate accounts' updates and completed matches are retained according to the shared history limit.

Use this mode with a small number of Omega Strain servers and a low-latency private database connection. Updates are serialized and a changed snapshot is still written as a whole; this is not a high-throughput, independently partitioned database for multiple playable titles. Game and web sessions, online presence, live matches, and rate limits are local to each node. A persisted ban or deletion applies to future requests and is picked up by peers on their next refresh; it does not depend on running a global session service. A local world ID can appear more than once in the combined match history. No matchmaking or automatic routing is provided.

## Roll back safely

To return to exclusive PostgreSQL, stop **every** shared node first, remove `postgres_shared=1`, and start only one writer on that database. The extra revision column can remain. Do not run imports or exports while shared nodes are running.

Before players are let back in, stop the new service and restore the old binary and config with the unchanged legacy files. Once the new service has accepted changes that need to be kept, stop it, back up PostgreSQL, and export the latest snapshots into an existing, empty private directory:

```bash
umask 077
omega_server export-player-data --data-dir /var/lib/omega_server --config omega_server.cfg --export-dir /secure/rollback
```

The export writes the three default `omega_*.txt` file names. Validate the files in an isolated data directory with PostgreSQL disabled, then restore them to the configured legacy paths before starting the old service. Do not simply disable `postgres_service` after reopening access: the original files will not contain new writes. If PostgreSQL becomes unavailable, the server stops rather than switching data sources.
