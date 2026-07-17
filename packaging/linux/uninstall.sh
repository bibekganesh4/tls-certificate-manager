#!/usr/bin/env bash
set -euo pipefail

APP_NAME="TLS Certificate Manager"
APP_ID="rmqtt-tls-manager"
PUBLIC_EXECUTABLE="tls-certificate-manager"
BIN_FILE="$HOME/.local/bin/$PUBLIC_EXECUTABLE"
LEGACY_BIN_FILE="$HOME/.local/bin/$APP_ID"
PRIVATE_INSTALL_DIR="$HOME/.local/lib/$APP_ID"
DESKTOP_FILE="$HOME/.local/share/applications/$APP_ID.desktop"
ICON_FILE="$HOME/.local/share/icons/hicolor/1024x1024/apps/$APP_ID.png"
ICON_PNG_FILE="$HOME/.local/share/icons/hicolor/256x256/apps/$APP_ID.png"
LEGACY_ICON_FILE="$HOME/.local/share/icons/hicolor/scalable/apps/$APP_ID.svg"
DATA_DIR="$HOME/.local/share/$APP_ID"
CONFIG_DIR="$HOME/.config/$APP_ID"

is_gui() { command -v zenity >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; }

if is_gui; then
    zenity --question --title="$APP_NAME Uninstaller" --width=450 \
        --text="Uninstall $APP_NAME for the current user?\n\nThe protected certificate vault is preserved unless you explicitly choose Remove data." || exit 0
    purge=false
    if zenity --question --title="Remove application data?" --width=450 \
        --ok-label="Remove data" --cancel-label="Keep data" \
        --text="Also permanently remove the master-password verifier, settings, history, logs, and protected certificate vault?"; then
        purge=true
    fi
else
    read -r -p "Uninstall $APP_NAME for the current user? [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || exit 0
    read -r -p "Also permanently remove settings, history, logs, and the protected certificate vault? [y/N] " purge_answer
    [[ "$purge_answer" =~ ^[Yy]$ ]] && purge=true || purge=false
fi

rm -f "$BIN_FILE" "$LEGACY_BIN_FILE" "$DESKTOP_FILE" "$ICON_FILE" "$ICON_PNG_FILE" "$LEGACY_ICON_FILE"
rm -rf "$PRIVATE_INSTALL_DIR"
if [[ "$purge" == true ]]; then
    rm -rf "$DATA_DIR" "$CONFIG_DIR"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

message="$APP_NAME was uninstalled successfully."
[[ "$purge" == false ]] && message+="\n\nAuthentication settings and the protected certificate vault were preserved."
if is_gui; then
    zenity --info --title="$APP_NAME Uninstaller" --width=430 --text="$message"
else
    printf '%b\n' "$message"
fi
