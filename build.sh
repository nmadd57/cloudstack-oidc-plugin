#!/usr/bin/env bash
#
# Builds the plugin jar against the CloudStack management server's bundled
# fat jar, which is the only place the API classes are published (CloudStack
# is not on Maven Central). The fat jar is pulled from the same apt repo the
# container image uses, so the plugin always compiles against the exact
# classes it will run alongside.
set -euo pipefail

CS_SUITE="${CS_SUITE:-noble}"
CS_VERSION="${CS_VERSION:-4.22}"
REPO_BASE="https://download.cloudstack.org/ubuntu/dists/${CS_SUITE}/${CS_VERSION}/pool"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "==> Locating latest cloudstack-management package for ${CS_SUITE}/${CS_VERSION}"
DEB_NAME="$(curl -fsSL "${REPO_BASE}/" \
    | grep -o 'cloudstack-management_[0-9][0-9.]*_all\.deb' \
    | sort -u -V | tail -n1)"

if [ -z "${DEB_NAME}" ]; then
    echo "Could not find a cloudstack-management package under ${REPO_BASE}" >&2
    exit 1
fi
echo "    using ${DEB_NAME}"

echo "==> Downloading ${DEB_NAME}"
curl -fsSL "${REPO_BASE}/${DEB_NAME}" -o "${WORK_DIR}/cloudstack-management.deb"

echo "==> Extracting management package"
dpkg-deb -x "${WORK_DIR}/cloudstack-management.deb" "${WORK_DIR}/extracted"

CS_JAR="$(find "${WORK_DIR}/extracted" -maxdepth 6 -name 'cloudstack-[0-9]*.jar' | head -n1)"
if [ -z "${CS_JAR}" ]; then
    echo "Could not find the CloudStack management jar inside the package" >&2
    exit 1
fi
echo "    compiling against ${CS_JAR}"

CLASSES_DIR="${WORK_DIR}/classes"
mkdir -p "${CLASSES_DIR}"

echo "==> Compiling"
find "${ROOT_DIR}/src/main/java" -name '*.java' > "${WORK_DIR}/sources.txt"
javac --release 11 -nowarn \
    -cp "${CS_JAR}" \
    -d "${CLASSES_DIR}" \
    @"${WORK_DIR}/sources.txt"

cp -r "${ROOT_DIR}/src/main/resources/." "${CLASSES_DIR}/"

OUT_DIR="${ROOT_DIR}/dist"
mkdir -p "${OUT_DIR}"
OUT_JAR="${OUT_DIR}/cloudstack-oidc-plugin.jar"

echo "==> Packaging ${OUT_JAR}"
jar --create --file "${OUT_JAR}" -C "${CLASSES_DIR}" .

echo "==> Done: ${OUT_JAR}"
