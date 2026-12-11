#!/bin/sh
set -eu

root=${1:?usage: build-horizon.sh ABSOLUTE_NEW_BUILD_DIRECTORY}
case "$root" in /*) ;; *) printf 'Use an absolute build directory\n' >&2; exit 2 ;; esac
test ! -e "$root"
umask 022
mkdir -- "$root"
git init -q "$root/source"
revision=a262a795c84f40832721a5b2e95857a7064588d9
git -C "$root/source" fetch -q --depth=1 https://github.com/Horizon-Private-Server/horizon-server.git "$revision"
git -C "$root/source" checkout -q --detach FETCH_HEAD
python3 "$(dirname "$0")/prepare-horizon.py" "$root/source"
mkdir -- "$root/out"

docker run --rm --name openmedius-uya-build --cpus .8 --memory 1200m --memory-swap 1200m \
    --mount "type=bind,src=$root/source,dst=/src" \
    --mount "type=bind,src=$root/out,dst=/out" \
    --workdir /src mcr.microsoft.com/dotnet/sdk:10.0 \
    dotnet publish Server.Unified.Launcher/Server.Unified.Launcher.csproj \
    --configuration Release --output /out -m:1 -p:UseSharedCompilation=false
test -s "$root/out/Server.Unified.Launcher.dll"
cp -- "$root/source/LICENSE" "$root/out/HORIZON-LICENSE"
docker pull mcr.microsoft.com/dotnet/runtime:10.0
printf '%s\n' "$revision" > "$root/out/HORIZON-REVISION"
printf 'UYA Horizon lab build ready\n'
