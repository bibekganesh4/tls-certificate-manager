#!/usr/bin/env bash
set -euo pipefail

APP_NAME="TLS Certificate Manager"
APP_ID="rmqtt-tls-manager"
PUBLIC_EXECUTABLE="tls-certificate-manager"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_BINARY="$ROOT_DIR/packaging/dist/$PUBLIC_EXECUTABLE"
SOURCE_DESKTOP="$ROOT_DIR/packaging/tls-certificate-manager.desktop"
SOURCE_ICON="$ROOT_DIR/packaging/icons/rmqtt-tls-manager.png"
SOURCE_ICON_PNG="$ROOT_DIR/packaging/icons/rmqtt-tls-manager-256.png"
APP_DIR="$HOME/.local/share/$APP_ID"
PRIVATE_INSTALL_DIR="$HOME/.local/lib/$APP_ID"
INSTALLED_BINARY="$PRIVATE_INSTALL_DIR/$PUBLIC_EXECUTABLE"
DESKTOP_DIR="$HOME/.local/share/applications"
ICON_ROOT="$HOME/.local/share/icons/hicolor"
ICON_DIR="$ICON_ROOT/1024x1024/apps"
ICON_256_DIR="$ICON_ROOT/256x256/apps"

dialog_info() {
    if command -v zenity >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        zenity --info --title="$APP_NAME Installer" --width=430 --text="$(printf '%b' "$1")"
    else
        printf '%b\n' "$1"
    fi
}

dialog_error() {
    if command -v zenity >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        zenity --error --title="$APP_NAME Installer" --width=460 --text="$(printf '%b' "$1")"
    else
        printf 'ERROR: %b\n' "$1" >&2
    fi
}

confirm() {
    if command -v zenity >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        zenity --question --title="$APP_NAME Installer" --width=430 --text="$(printf '%b' "$1")"
    else
        read -r -p "$1 [y/N] " answer
        [[ "$answer" =~ ^[Yy]$ ]]
    fi
}

check_runtime_prerequisites() {
    local packages=(openssl libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-render-util0 libxcb-image0 libxkbcommon-x11-0 libegl1)
    local missing=()
    if command -v dpkg-query >/dev/null 2>&1; then
        for package in "${packages[@]}"; do
            dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q "install ok installed" || missing+=("$package")
        done
    elif ! command -v openssl >/dev/null 2>&1; then
        missing+=("openssl")
    fi
    [[ ${#missing[@]} -eq 0 ]] && return 0
    dialog_error "Required Ubuntu runtime components are missing:\n\n${missing[*]}\n\nThe per-user installer does not request administrator privileges or modify system packages. Install the listed packages through your trusted system administrator or Ubuntu package manager, then run this installer again."
    return 1
}

if [[ ! -f "$SOURCE_BINARY" ]]; then
    dialog_error "The packaged executable is missing:\n$SOURCE_BINARY\n\nBuild the distributable before sharing this installer."
    exit 1
fi

if ! check_runtime_prerequisites; then
    dialog_error "Installation stopped because required runtime components are unavailable. No application files were installed."
    exit 1
fi

confirm "Install $APP_NAME for the current user?\n\nNo root access is needed for application files. Existing application files will be updated." || exit 0

mkdir -p "$PRIVATE_INSTALL_DIR" "$APP_DIR" "$DESKTOP_DIR" "$ICON_DIR" "$ICON_256_DIR"
chmod 0700 "$PRIVATE_INSTALL_DIR" "$APP_DIR"
install -m 0700 "$SOURCE_BINARY" "$INSTALLED_BINARY"
rm -f "$HOME/.local/bin/$APP_ID" "$HOME/.local/bin/$PUBLIC_EXECUTABLE"
install -m 0644 "$SOURCE_ICON" "$ICON_DIR/$APP_ID.png"
if [[ -f "$SOURCE_ICON_PNG" ]]; then
    install -m 0644 "$SOURCE_ICON_PNG" "$ICON_256_DIR/$APP_ID.png"
fi

desktop_tmp="$(mktemp)"
trap 'rm -f "$desktop_tmp"' EXIT
sed "s|^Exec=.*|Exec=$INSTALLED_BINARY|; s|^Icon=.*|Icon=$APP_ID|" "$SOURCE_DESKTOP" > "$desktop_tmp"
install -m 0644 "$desktop_tmp" "$DESKTOP_DIR/$APP_ID.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

dialog_info "$APP_NAME was installed successfully.\n\nOpen it from the application menu. On first launch, create the master password that protects application access.\n\nOpenSSL: $(openssl version)"
