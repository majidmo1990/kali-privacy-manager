#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
HELPER_SOURCE="$SCRIPT_DIR/kpm-mac-rollback"
DNS_HELPER_SOURCE="$SCRIPT_DIR/kpm-dns-rollback"
DNS_SERVICE_SOURCE="$SCRIPT_DIR/kpm-dns-recovery.service"
MAC_SERVICE_SOURCE="$SCRIPT_DIR/kpm-mac-recovery.service"
STATE_DIR="/var/lib/kpm"
STATE_FILE="$STATE_DIR/mac-transaction.json"
DNS_STATE_FILE="$STATE_DIR/dns-transaction.json"
DEST_DIR="/usr/local/libexec/kpm"
DEST_FILE="$DEST_DIR/mac-rollback"
DNS_DEST_FILE="$DEST_DIR/dns-rollback"
SERVICE_DIR="/etc/systemd/system"
DNS_SERVICE_FILE="$SERVICE_DIR/kpm-dns-recovery.service"
MAC_SERVICE_FILE="$SERVICE_DIR/kpm-mac-recovery.service"

fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

check_parent_chain() {
    local path="$1"
    local metadata owner mode

    path="$(dirname -- "$path")"

    while [[ "$path" != "/" ]]; do
        [[ ! -L "$path" ]] || fail "Parent directory is a symlink: $path"

        if [[ -e "$path" ]]; then
            [[ -d "$path" ]] || fail "Parent path is not a directory: $path"

            metadata="$(stat -c '%u:%a' "$path")"
            owner="${metadata%%:*}"
            mode="${metadata#*:}"

            [[ "$owner" == "0" ]] ||
                fail "Parent directory is not root-owned: $path"

            if (( (8#$mode & 0022) != 0 && (8#$mode & 01000) == 0 )); then
                fail "Parent directory is writable by other users: $path"
            fi
        fi

        path="$(dirname -- "$path")"
    done
}

if [[ "$EUID" -ne 0 ]]; then
    fail "Run this installer with sudo."
fi

for source_file in "$HELPER_SOURCE" "$DNS_HELPER_SOURCE" "$DNS_SERVICE_SOURCE" "$MAC_SERVICE_SOURCE"; do
    [[ -f "$source_file" && ! -L "$source_file" ]] ||
        fail "Required installer source is missing or unsafe: $source_file"
done

for binary in \
    /usr/bin/systemd-run \
    /usr/bin/systemctl \
    /usr/bin/nmcli \
    /usr/bin/ip \
    /usr/bin/resolvectl
do
    [[ -x "$binary" ]] || fail "Required binary missing: $binary"
done

# Validate existing parent directories.
check_parent_chain "$STATE_DIR"
check_parent_chain "$DEST_DIR"
check_parent_chain "$SERVICE_DIR/kpm-dns-recovery.service"
check_parent_chain "$SERVICE_DIR/kpm-mac-recovery.service"

# Validate or create the protected state directory.
if [[ -L "$STATE_DIR" ]]; then
    fail "State directory must not be a symlink."
elif [[ -e "$STATE_DIR" ]]; then
    [[ -d "$STATE_DIR" ]] || fail "State path is not a directory."

    metadata="$(stat -c '%u:%g:%a' "$STATE_DIR")"
    [[ "$metadata" == "0:0:700" ]] ||
        fail "Unsafe state directory permissions: $metadata"
else
    install -d -o root -g root -m 700 "$STATE_DIR"
fi

# Never replace the helper while a transaction is pending.
if [[ -e "$STATE_FILE" || -L "$STATE_FILE" || -e "$DNS_STATE_FILE" || -L "$DNS_STATE_FILE" ]]; then
    fail "A MAC or DNS transaction state exists. Resolve it before installation."
fi

# Validate destination before installing.
if [[ -L "$DEST_DIR" ]]; then
    fail "Installation directory must not be a symlink."
elif [[ -e "$DEST_DIR" && ! -d "$DEST_DIR" ]]; then
    fail "Installation path is not a directory."
fi

install -d -o root -g root -m 755 "$DEST_DIR"

for destination in "$DEST_FILE" "$DNS_DEST_FILE" "$DNS_SERVICE_FILE" "$MAC_SERVICE_FILE"; do
    if [[ -L "$destination" ]]; then
        fail "Existing installation target is a symlink: $destination"
    elif [[ -e "$destination" && ! -f "$destination" ]]; then
        fail "Existing installation target is not a regular file: $destination"
    fi
done

tmp_mac="$(mktemp "$DEST_DIR/.mac-rollback.XXXXXX")"
tmp_dns="$(mktemp "$DEST_DIR/.dns-rollback.XXXXXX")"
tmp_service="$(mktemp "$SERVICE_DIR/.kpm-dns-recovery.XXXXXX")"
tmp_mac_service="$(mktemp "$SERVICE_DIR/.kpm-mac-recovery.XXXXXX")"
trap 'rm -f -- "${tmp_mac:-}" "${tmp_dns:-}" "${tmp_service:-}" "${tmp_mac_service:-}"' EXIT

install -o root -g root -m 755 "$HELPER_SOURCE" "$tmp_mac"
install -o root -g root -m 755 "$DNS_HELPER_SOURCE" "$tmp_dns"
install -o root -g root -m 644 "$DNS_SERVICE_SOURCE" "$tmp_service"
install -o root -g root -m 644 "$MAC_SERVICE_SOURCE" "$tmp_mac_service"

mv -f -- "$tmp_mac" "$DEST_FILE"
tmp_mac=""
mv -f -- "$tmp_dns" "$DNS_DEST_FILE"
tmp_dns=""
mv -f -- "$tmp_service" "$DNS_SERVICE_FILE"
tmp_service=""
mv -f -- "$tmp_mac_service" "$MAC_SERVICE_FILE"
tmp_mac_service=""

systemctl daemon-reload
systemctl enable kpm-dns-recovery.service kpm-mac-recovery.service

echo "[OK] MAC helper: $DEST_FILE"
echo "[OK] DNS helper: $DNS_DEST_FILE"
echo "[OK] DNS recovery service installed and enabled."
echo "[OK] MAC recovery service installed and enabled."
echo "[OK] State directory: $STATE_DIR (root:root, 700)"
