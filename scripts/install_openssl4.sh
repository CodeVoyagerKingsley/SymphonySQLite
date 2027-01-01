#!/usr/bin/env bash
# Legacy helper: older prebuilt SymphonyCrypto .so releases dynamically linked
# OpenSSL 4 (DT_NEEDED: libcrypto.so.4 / libssl.so.4; RUNPATH included
# /usr/local/openssl-4.0.2/lib64). The current bundled 2.0.6 runtime statically
# links OpenSSL 4 and the C++ runtime, depending only on glibc, so CI no longer
# invokes this script; it remains for optional local OpenSSL 4 runtime builds.
# The build result is cached in a writable directory; only the runtime libraries are copied
# to the RUNPATH location under /usr/local.
set -euo pipefail

OPENSSL_VERSION="${OPENSSL_VERSION:-4.0.2}"
PREFIX="/usr/local/openssl-${OPENSSL_VERSION}"
CACHE_DIR="${OPENSSL4_CACHE_DIR:-${HOME}/.cache/openssl-${OPENSSL_VERSION}}"
BUILD_BASE="${RUNNER_TEMP:-/tmp}/openssl-${OPENSSL_VERSION}-build"

find_libdir() {
  local root="$1"
  if [ -f "${root}/lib64/libcrypto.so.4" ] && [ -f "${root}/lib64/libssl.so.4" ]; then
    echo "lib64"
  elif [ -f "${root}/lib/libcrypto.so.4" ] && [ -f "${root}/lib/libssl.so.4" ]; then
    echo "lib"
  else
    echo ""
  fi
}

if [ -f "${PREFIX}/lib64/libcrypto.so.4" ] && [ -f "${PREFIX}/lib64/libssl.so.4" ]; then
  echo "[openssl4] runtime already installed at ${PREFIX}/lib64"
  exit 0
fi

if [ -z "$(find_libdir "${CACHE_DIR}")" ]; then
  echo "[openssl4] building OpenSSL ${OPENSSL_VERSION} (shared, no-apps, no-docs)"
  mkdir -p "${BUILD_BASE}"
  cd "${BUILD_BASE}"
  curl -fsSL --retry 3 -o "openssl-${OPENSSL_VERSION}.tar.gz" \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
  curl -fsSL --retry 3 -o "openssl-${OPENSSL_VERSION}.tar.gz.sha256" \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz.sha256"
  expected="$(awk '{print $1}' "openssl-${OPENSSL_VERSION}.tar.gz.sha256")"
  echo "${expected}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c -
  tar -xzf "openssl-${OPENSSL_VERSION}.tar.gz"
  cd "openssl-${OPENSSL_VERSION}"
  ./Configure linux-x86_64 shared no-apps no-docs \
    --prefix="${CACHE_DIR}" --libdir=lib64
  make -j"$(nproc)"
  make install_sw
  cd /
  rm -rf "${BUILD_BASE}"
fi

CACHE_LIBDIR="$(find_libdir "${CACHE_DIR}")"
if [ -z "${CACHE_LIBDIR}" ]; then
  echo "[openssl4] ERROR: cached runtime libraries not found under ${CACHE_DIR}" >&2
  exit 1
fi

sudo mkdir -p "${PREFIX}/lib64"
sudo cp -a "${CACHE_DIR}/${CACHE_LIBDIR}/libcrypto.so"* "${PREFIX}/lib64/"
sudo cp -a "${CACHE_DIR}/${CACHE_LIBDIR}/libssl.so"* "${PREFIX}/lib64/"
test -f "${PREFIX}/lib64/libcrypto.so.4"
test -f "${PREFIX}/lib64/libssl.so.4"
echo "[openssl4] installed runtime to ${PREFIX}/lib64"
