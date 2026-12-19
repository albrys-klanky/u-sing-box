#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${1:-${REPO_ROOT}/u-sing-box}"

case "$OUT" in
  /*) ;;
  *) OUT="$(pwd)/${OUT}" ;;
esac

TAGS="$(tr -d '\n' < "${REPO_ROOT}/release/DEFAULT_BUILD_TAGS_OTHERS"),with_awg"
BASE_LDFLAGS="$(tr -d '\n' < "${REPO_ROOT}/release/LDFLAGS")"
# Deprecated fallback: SING_BOX_AWG_VERSION is kept for pre-rename callers; prefer U_SING_BOX_VERSION.
VERSION="${U_SING_BOX_VERSION:-${SING_BOX_AWG_VERSION:-1.14.9-u-sing-box}}"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "${REPO_ROOT}" build \
  -trimpath \
  -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=${VERSION}' ${BASE_LDFLAGS}" \
  -tags "${TAGS}" \
  -o "${OUT}" \
  ./cmd/sing-box

chmod +x "${OUT}"
echo "Built: ${OUT}"
"${OUT}" version
