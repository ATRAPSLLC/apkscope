#!/bin/sh
# Builds the fixture image if needed and runs build.sh in it.
#
#   tests/samples/build/run.sh [stage...]
#   tests/samples/build/run.sh dotnet [store] [nuget]
#
# With no stage, every stage of build.sh runs. `dotnet` builds the assembly
# store fixtures instead, in the image of dotnet/Dockerfile with
# dotnet/build.sh. An image's tag is a digest of its Dockerfile, so editing
# it builds a new image and the old one can be pruned.
# The container runs as the calling user, so the outputs under tests/samples/
# are owned by them.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
samples=$(dirname "$here")
# The .NET SDK 8 CLI cannot create its named mutexes as a user the image
# has no account for, so the dotnet stage runs as root and gives its
# outputs to the calling user (OWNER) when it ends.
if [ "${1:-}" = dotnet ]; then
    image=apkscope-dotnet dockerfile="$here/dotnet/Dockerfile" script=/w/dotnet/build.sh
    user="0:0"
    shift
else
    image=apkscope-fixtures dockerfile="$here/Dockerfile" script=/w/build.sh
    user="$(id -u):$(id -g)"
fi
tag="$image:$(sha256sum "$dockerfile" | cut -c1-12)"
if ! docker image inspect "$tag" >/dev/null 2>&1; then
    docker build -q -t "$tag" - <"$dockerfile"
fi
exec docker run --rm -u "$user" -e HOME=/tmp -e OWNER="$(id -u):$(id -g)" \
    -v "$here:/w:ro" -v "$samples:/samples" -w /w "$tag" sh "$script" "$@"
