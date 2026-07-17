#!/usr/bin/env bash
set -euo pipefail

PROJECT="$(cd "$(dirname "$0")/../.." && pwd)"
OUTPUT="$PROJECT/release/installers/linux"
VERSION="$(sed -n 's/^__version__ = "\([^"]*\)"/\1/p' "$PROJECT/src/rmqtt_tls_manager/__init__.py")"
STAGE="$OUTPUT/tls-certificate-manager-$VERSION-linux-x86_64"
LEGACY_STAGE="$OUTPUT/rmqtt-tls-manager-$VERSION-linux-x86_64"
ARCHIVE="$OUTPUT/tls-certificate-manager-v$VERSION.tar.gz"
STANDALONE="$OUTPUT/tls-certificate-manager-linux-x86_64"
SOURCE_ARCHIVE="$OUTPUT/tls-certificate-manager-v$VERSION-source.tar.gz"
mkdir -p "$OUTPUT"
rm -rf "$STAGE"
rm -rf "$LEGACY_STAGE"
mkdir -p "$STAGE/packaging/dist" "$STAGE/packaging/icons" "$STAGE/docs"

PATH="$PROJECT/.venv/bin:$PATH" bash "$PROJECT/packaging/build_pyinstaller.sh"
install -m 0600 "$PROJECT/packaging/dist/rmqtt-tls-manager" "$STAGE/packaging/dist/tls-certificate-manager"
install -m 0644 "$PROJECT/packaging/icons/rmqtt-tls-manager.png" "$STAGE/packaging/icons/"
install -m 0644 "$PROJECT/packaging/icons/rmqtt-tls-manager-256.png" "$STAGE/packaging/icons/"
install -m 0644 "$PROJECT/packaging/rmqtt-tls-manager.desktop" "$STAGE/packaging/tls-certificate-manager.desktop"
install -m 0755 "$PROJECT/packaging/linux/install.sh" "$PROJECT/packaging/linux/uninstall.sh" "$STAGE/"
install -m 0644 \
  "$PROJECT/packaging/linux/RELEASE_README.md" \
  "$PROJECT/LICENSE" \
  "$STAGE/"
mv "$STAGE/RELEASE_README.md" "$STAGE/README.md"
install -m 0644 \
  "$PROJECT/docs/INSTALLATION_GUIDE.md" \
  "$PROJECT/docs/USER_GUIDE.md" \
  "$PROJECT/docs/PKI_OPERATIONS.md" \
  "$PROJECT/docs/CERTIFICATE_INSPECTOR_GUIDE.md" \
  "$PROJECT/docs/SECURITY.md" \
  "$PROJECT/docs/ARCHITECTURE.md" \
  "$PROJECT/docs/DEVELOPMENT.md" \
  "$PROJECT/docs/TROUBLESHOOTING.md" \
  "$PROJECT/docs/CHANGELOG.md" \
  "$STAGE/docs/"
if [[ -d "$PROJECT/docs/assets" ]]; then
  cp -a "$PROJECT/docs/assets" "$STAGE/docs/"
fi
install -m 0755 \
  "$PROJECT/packaging/linux/Install TLS Certificate Manager.desktop" \
  "$PROJECT/packaging/linux/Uninstall TLS Certificate Manager.desktop" \
  "$STAGE/"
tar -C "$OUTPUT" -czf "$ARCHIVE" \
  "$(basename "$STAGE")"
install -m 0755 "$PROJECT/packaging/dist/rmqtt-tls-manager" "$STANDALONE"

tar -C "$PROJECT" -czf "$SOURCE_ARCHIVE" \
  --exclude='.git' --exclude='.venv' --exclude='.pytest_cache' --exclude='.ruff_cache' \
  --exclude='packaging/build' --exclude='packaging/dist' --exclude='release' .

(
  cd "$OUTPUT"
  sha256sum "$(basename "$STANDALONE")" "$(basename "$ARCHIVE")" \
    "$(basename "$SOURCE_ARCHIVE")" > SHA256SUMS.txt
)
rm -rf "$STAGE"
rm -f "$OUTPUT/TLS-Certificate-Manager-linux-x86_64.tar.gz" \
  "$OUTPUT/RMQTT-TLS-Certificate-Manager-linux-x86_64.tar.gz"
echo "Standalone executable: $STANDALONE"
echo "Linux installer archive: $ARCHIVE"
echo "Source archive: $SOURCE_ARCHIVE"
echo "Checksums: $OUTPUT/SHA256SUMS.txt"
