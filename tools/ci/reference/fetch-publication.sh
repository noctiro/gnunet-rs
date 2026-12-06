#!/bin/sh
# Fetch the inputs selected by the same policy the C builder verifies.
set -eu
output=${1:?Published input directory required}
mkdir -m 700 "$output"
for input in archive signature signing-key; do
    url=$(python3 -B tools/reference/build_reference.py --print-target "$input")
    name=${url##*/}
    if [ "$input" = signing-key ]; then name=release-key.asc; fi
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --max-time 90 --max-filesize 67108864 --output "$output/$name" "$url"
done
