#!/bin/sh
# omega_server's Linux build without CMake (134az1; research/ONLINE_DEPLOY.md section 1). Portable C++20, needs only
# a C++20 compiler (g++ 11+ or clang 14+) and the server's own sources: no game data, no other part of the port.
#   tools/deploy/build_omega_server.sh [SOURCE_ROOT] [OUTPUT]      (defaults: . and ./omega_server)
# JOBS (default 2) compiles that many files at once; CXX picks the compiler. The Dockerfile and the Azure cloud-init
# run this script; `cmake -DOMEGA_SERVER_ONLY=ON` (CMakeLists.txt) is the CMake equivalent.
set -eu
src=${1:-.}
out=${2:-./omega_server}
cxx=${CXX:-g++}
jobs=${JOBS:-2}
flags="-std=c++20 -O2 -pthread -Wall -Wextra"
[ -f "$src/src/port/app/omega_server_main.cpp" ] || { echo "build_omega_server: no omega_server sources under $src" >&2; exit 1; }
unet_dir=""
if [ -f "$src/umbrellanet/include/umbrellanet/server.hpp" ]; then
    unet_dir="$src/umbrellanet"
elif [ -f "$src/../UmbrellaNet/include/umbrellanet/server.hpp" ]; then
    unet_dir="$src/../UmbrellaNet"
fi
unet_flags=""
if [ -n "$unet_dir" ]; then
    unet_flags="-DOPENMEDIUS_UMBRELLANET=1 -I$unet_dir/include"
fi
pg_cflags=""
pg_libs=""
if [ "${OPENMEDIUS_POSTGRES:-auto}" != "0" ] && [ -f /usr/include/postgresql/libpq-fe.h ]; then
    pg_cflags="-DOPENMEDIUS_POSTGRES=1 -I/usr/include/postgresql"
    pg_libs="-lpq"
fi
extra_cflags="$unet_flags $pg_cflags"
obj=$(mktemp -d)
trap 'rm -rf "$obj"' EXIT
if [ -n "$unet_dir" ]; then
    for uf in "$unet_dir"/src/*.cpp; do
        [ "$(basename "$uf")" = "main.cpp" ] && continue
        printf '%s\n' "$uf"
    done | xargs -P "$jobs" -I{} sh -c 'f="$1"; o="$2/unet_$(basename "$f" .cpp).o"; echo "  $3 [umbrellanet] $(basename "$f")"; exec $3 $4 -I"$5/include" -c "$f" -o "$o"' \
        sh {} "$obj" "$cxx" "$flags" "$unet_dir"
fi
ls "$src"/src/port/online/*.cpp "$src/src/port/app/omega_server_main.cpp" "$src/src/port/app/omega_server_load.cpp" |
    xargs -P "$jobs" -I{} sh -c 'f="$1"; o="$2/$(basename "$f" .cpp).o"; echo "  $3 $(basename "$f")"; exec $3 $4 $6 -I"$5/src/port/online" -I"$5/src/games" -c "$f" -o "$o"' \
        sh {} "$obj" "$cxx" "$flags" "$src" "$extra_cflags"
$cxx -pthread -o "$out" "$obj"/*.o $pg_libs
echo "build_omega_server: built $out${unet_dir:+ (with UmbrellaNet)}${pg_libs:+ (with PostgreSQL)}"