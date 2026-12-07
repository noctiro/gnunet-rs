#!/bin/sh
# Install the Linux prerequisites shared by the official daemon comparisons.
set -eu
case ${1:?Published source selection required} in
    true) set -- gpg gpgv ;;
    false) set -- ;;
    *) exit 2 ;;
esac
sudo apt-get update
sudo apt-get install --no-install-recommends -y "$@" \
    build-essential git curl iproute2 python3 python3-venv pkg-config gettext \
    libltdl-dev libunistring-dev libsqlite3-dev libcurl4-gnutls-dev \
    libgcrypt20-dev libgmp-dev libgnutls28-dev libidn2-dev
