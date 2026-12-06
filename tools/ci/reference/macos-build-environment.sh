#!/bin/bash
# Supply normal development libraries to the private C reference build.
set -euo pipefail
export HOMEBREW_NO_AUTO_UPDATE=1
libraries=(gettext libtool libunistring sqlite curl libgcrypt libgpg-error gmp gnutls libidn2)
packages=(pkgconf "${libraries[@]}")
case ${1:?Published source selection required} in
    true)
        if ! command -v gpg >/dev/null || ! command -v gpgv >/dev/null; then packages+=(gnupg); fi
        ;;
    false) ;;
    *) exit 2 ;;
esac
brew install "${packages[@]}"
pkg_config_path='' cppflags='' ldflags=''
for name in "${libraries[@]}"; do
    prefix=$(brew --prefix "$name")
    pkg_config_path="${pkg_config_path:+$pkg_config_path:}$prefix/lib/pkgconfig"
    cppflags="${cppflags:+$cppflags }-I$prefix/include"
    ldflags="${ldflags:+$ldflags }-L$prefix/lib"
done
printf '%s\n' "$(brew --prefix gettext)/bin" >> "$GITHUB_PATH"
printf 'REFERENCE_PKG_CONFIG_PATH=%s\nREFERENCE_CPPFLAGS=%s\nREFERENCE_LDFLAGS=%s\n' \
    "$pkg_config_path" "$cppflags" "$ldflags" >> "$GITHUB_ENV"
