#!/bin/bash
# Supply normal development libraries to the private C reference build.
set -euo pipefail
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_UPGRADE=1
libraries=(gettext libtool libunistring sqlite curl libgcrypt libgpg-error gmp gnutls libidn2)
packages=(pkgconf "${libraries[@]}")
tool_packages=(pkgconf gettext)
case ${1:?Published source selection required} in
    true)
        if ! command -v gpg >/dev/null || ! command -v gpgv >/dev/null; then
            packages+=(gnupg)
            tool_packages+=(gnupg)
        fi
        ;;
    false) ;;
    *) exit 2 ;;
esac
missing=()
for name in "${packages[@]}"; do
    if ! brew --prefix --installed "$name" >/dev/null; then missing+=("$name"); fi
done
if [[ -n ${missing[0]:-} ]]; then brew install "${missing[@]}"; fi

tools=()
for name in "${tool_packages[@]}"; do
    prefix=$(brew --prefix --installed "$name")
    tools+=("$prefix/bin")
    PATH="$prefix/bin:$PATH"
done
pkg-config --version
gettext --version
if [[ $1 == true ]]; then
    gpg --version
    gpgv --version
fi
pkg_config_path='' cppflags='' ldflags=''
for name in "${libraries[@]}"; do
    prefix=$(brew --prefix --installed "$name")
    if [[ ! -d $prefix/include || ! -d $prefix/lib ]]; then
        printf 'Missing development files for %s under %s\n' "$name" "$prefix" >&2
        exit 1
    fi
    pkg_config_path="${pkg_config_path:+$pkg_config_path:}$prefix/lib/pkgconfig"
    cppflags="${cppflags:+$cppflags }-I$prefix/include"
    ldflags="${ldflags:+$ldflags }-L$prefix/lib"
done
printf '%s\n' "${tools[@]}" >> "$GITHUB_PATH"
# Keep Unix socket paths short without passing /tmp's symlink to the harness.
printf '%s\n' 'TMPDIR=/private/tmp' "REFERENCE_PKG_CONFIG_PATH=$pkg_config_path" \
    "REFERENCE_CPPFLAGS=$cppflags" "REFERENCE_LDFLAGS=$ldflags" >> "$GITHUB_ENV"
