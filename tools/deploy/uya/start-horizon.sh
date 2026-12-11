#!/bin/sh
set -eu

build=${1:?usage: start-horizon.sh BUILD_DIRECTORY STATE_DIRECTORY TEST_BIND_IPV4 ADVERTISED_IPV4}
state=${2:?missing dedicated state directory}
bind=${3:?missing secondary bind address}
advertise=${4:?missing advertised secondary address}
match_test=${OPENMEDIUS_UYA_MATCH_TEST:-0}
instance=${OPENMEDIUS_UYA_INSTANCE:-lab}
control=${OPENMEDIUS_UYA_CONTROL_DIR:-}
handoff=${OPENMEDIUS_UYA_HANDOFF_SECRET_FILE:-}
case "$build:$state" in /*:/*) ;; *) printf 'Use absolute build and state directories\n' >&2; exit 2 ;; esac
case "$match_test" in 0|1|2) ;; *) printf 'OPENMEDIUS_UYA_MATCH_TEST must be 0, 1, or 2\n' >&2; exit 2 ;; esac
test "$(cat "$build/out/HORIZON-REVISION")" = a262a795c84f40832721a5b2e95857a7064588d9
case "$instance" in
    lab) name=openmedius-uya-horizon; role=uya-lab ;;
    production) name=openmedius-uya-horizon-prod; role=uya-prod ;;
    *) printf 'OPENMEDIUS_UYA_INSTANCE must be lab or production\n' >&2; exit 2 ;;
esac
if [ "$instance" = production ] && { [ -z "$handoff" ] || [ -z "$control" ] || [ "$match_test" != 2 ]; }; then
    printf 'Production testing requires private handoff, separate controls, and the two DME slots\n' >&2
    exit 2
fi
if docker container inspect "$name" >/dev/null 2>&1; then
    printf 'The %s container already exists; inspect it first\n' "$name" >&2
    exit 1
fi

if [ ! -e "$state" ]; then
    umask 077
    mkdir -- "$state"
    python3 - "$state" "$bind" "$advertise" <<'PY'
import ipaddress
import json
import secrets
import sys
from pathlib import Path

state = Path(sys.argv[1])
bind, advertised = (ipaddress.IPv4Address(x) for x in sys.argv[2:])
if bind.is_unspecified or advertised.is_unspecified:
    raise SystemExit("Use explicit staging addresses")
config = state / "config"
config.mkdir()
settings = {"UsePublicIp": True, "PublicIpOverride": str(advertised), "PluginsPath": "/app/no-plugins"}
logging = {"LogLevel": "Information", "RollingFileCount": 2, "RollingFileSize": 1048576}
for file, body in {
    "db.config.json": {"SimulatedMode": True, "SimulatedEncryptionKey": secrets.token_hex(32)},
    "medius.json": dict(settings, NATIp=str(advertised), Logging=dict(logging, LogPath="logs/medius.log")),
    "dme.json": dict(settings, ApplicationIds=[10683, 10684], TCPPort=10073, UDPPort=50000,
                     Logging=dict(logging, LogPath="logs/dme.log")),
    "addresses.json": {"bind": str(bind), "advertise": str(advertised)},
}.items():
    (config / file).write_text(json.dumps(body) + "\n")
PY
    chown -R 1654:1654 "$state"
fi
python3 - "$state/config" "$bind" "$advertise" "$match_test" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
config = json.loads((root / "addresses.json").read_text())
if config != dict(bind=sys.argv[2], advertise=sys.argv[3]):
    raise SystemExit("The existing UYA state belongs to another endpoint")
if sys.argv[4] != "0":
    dme = json.loads((root / "dme.json").read_text())
    if (dme.get("TCPPort", 10073), dme.get("UDPPort", 50000)) != (10073, 50000):
        raise SystemExit("The DME configuration does not match the fixed staging match ports")
PY

if [ -z "$handoff" ]; then
    set -- --publish "$bind:10075:10075/tcp" --publish "$bind:10078:10078/tcp"
else
    case "$handoff" in /*) ;; *) printf 'Use an absolute private handoff secret path\n' >&2; exit 2 ;; esac
    handoff=$(realpath -e -- "$handoff")
    case "$handoff" in *,*) printf 'The UYA handoff secret path cannot contain a comma\n' >&2; exit 2 ;; esac
    test -f "$handoff" && test "$(stat -c '%s' -- "$handoff")" = 32 ||
        { printf 'The UYA handoff secret must be a private 32-byte file\n' >&2; exit 2; }
    handoff_group=$(stat -c '%g' -- "$handoff")
    case "$(stat -c '%a' -- "$handoff")" in 400|440|600|640) ;; *)
        printf 'The UYA handoff secret must not be writable by its group or accessible to others\n' >&2
        exit 2
    esac
    test "$handoff_group" != 0 ||
        { printf 'Use a dedicated non-root group for the UYA handoff secret\n' >&2; exit 2; }
    ports=$(python3 - "$state/config/medius.json" <<'PY'
import json
import os
import sys
from pathlib import Path

locals_ = [os.getenv(f"OPENMEDIUS_UYA_BACKEND_{name}_PORT", "") for name in ("MAS", "MLS")]
settings = json.loads(Path(sys.argv[1]).read_text())
inside = [settings.get("MASPort", 10075), settings.get("MLSPort", 10078)]
if (any(not s.isascii() or not s.isdecimal() or len(s) > 5 for s in locals_)
        or any(type(p) is not int or not 1 <= p <= 65535 for p in inside)
        or any(not 1024 <= int(p) <= 65535 for p in locals_)
        or int(locals_[0]) == int(locals_[1]) or inside[0] == inside[1]):
    raise SystemExit("Set distinct private UYA backend MAS and MLS ports")
print(" ".join(f"{host}:{dest}/tcp" for host, dest in zip(map(int, locals_), inside)))
PY
    )
    mas=${ports%% *}
    mls=${ports#* }
    set -- --publish "127.0.0.1:$mas" --publish "127.0.0.1:$mls" --group-add "$handoff_group" \
        --env OPENMEDIUS_UYA_HANDOFF_SECRET_FILE=/uya-handoff-key \
        --mount "type=bind,src=$handoff,dst=/uya-handoff-key,readonly"
fi
if [ "$match_test" != 0 ]; then
    set -- "$@" --publish "$bind:10073:10073/tcp" --publish "$bind:50000:50000/udp"
fi
if [ "$match_test" = 2 ]; then
    set -- "$@" --publish "$bind:50001:50001/udp"
fi
if [ -n "$control" ]; then
    case "$control" in
        /*) ;;
        *) printf 'Use an absolute, dedicated UYA control directory\n' >&2; exit 2 ;;
    esac
    control=$(realpath -e -- "$control")
    case "$control" in *,*) printf 'The UYA control path cannot contain a comma\n' >&2; exit 2 ;; esac
    if [ "$control" = / ] || [ ! -d "$control/reset" ] || [ -L "$control/reset" ]; then
        printf 'The UYA control directory must contain a real reset subdirectory\n' >&2
        exit 2
    fi
    control_group=$(stat -c '%g' -- "$control")
    if [ "$control_group" = 0 ] || [ "$(stat -c '%g' -- "$control/reset")" != "$control_group" ]; then
        printf 'Use the same dedicated non-root group for the UYA control directory and reset subdirectory\n' >&2; exit 2
    fi
    if [ -L "$control/auth" ] || { [ -e "$control/auth" ] && [ ! -d "$control/auth" ]; }; then
        printf 'The UYA account socket directory must be a real directory\n' >&2
        exit 2
    fi
    install -d -o 1654 -g "$control_group" -m 2750 "$control/auth"
    set -- "$@" --group-add "$control_group" --env OPENMEDIUS_UYA_CONTROL_DIR=/uya-control \
        --mount "type=bind,src=$control,dst=/uya-control"
fi

docker run -d --name "$name" --label "org.openmedius.role=$role" \
    --user 1654:1654 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 \
    --cpus .8 --memory 640m --memory-swap 640m --log-opt max-size=1m --log-opt max-file=2 \
    --env "OPENMEDIUS_UYA_TRACE=${OPENMEDIUS_UYA_TRACE:-0}" \
    --mount "type=bind,src=$build/out,dst=/app,readonly" \
    --mount "type=bind,src=$state,dst=/state" \
    "$@" \
    --workdir /state mcr.microsoft.com/dotnet/runtime:10.0 \
    dotnet /app/Server.Unified.Launcher.dll
