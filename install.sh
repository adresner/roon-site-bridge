#!/bin/sh
# Roon Site Bridge: install or update the HUB (the box on the same network as your Roon Core).
# On Linux without systemd, offers to download the binary and example config to the current directory.
#
#   curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#   wget -qO-  https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo RSB_WEB_PORT=8090 sh
#
# Run it again any time to update. To uninstall: ... | sudo sh -s uninstall
# Agents (the boxes at your other sites) are NOT installed with this: add the site in the hub's
# web admin and it gives you a one-line command for that box.
set -eu

REPO=adresner/roon-site-bridge
DIR=${RSB_DIR:-/opt/roon-site-bridge}
VERSION=${RSB_VERSION:-latest}   # e.g. RSB_VERSION=0.9.4 for a specific release
WEB_PORT=${RSB_WEB_PORT:-8080}   # e.g. RSB_WEB_PORT=8090 for the hub web admin
UNIT=/etc/systemd/system/roon-site-bridge.service

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }
die()  { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

[ "$(uname -s)" = Linux ] || die "the hub runs on Linux only (a Raspberry Pi, a Linux VM or container, a Linux PC)"

if command -v sha256sum >/dev/null 2>&1; then
  check_sha() { sha256sum -c - >/dev/null; }
elif command -v shasum >/dev/null 2>&1; then
  check_sha() { shasum -a 256 -c - >/dev/null; }
else
  die "needs sha256sum or shasum"
fi

if command -v curl >/dev/null 2>&1; then fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then fetch() { wget -q "$1" -O "$2"; }
else die "needs curl or wget. Install one first: apt install curl"; fi

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    armv7*|armv8l) ARCH=armv7 ;;
    *) die "unsupported CPU $(uname -m): builds exist for x86_64, arm64 and armv7" ;;
  esac
}

download_binary() {
  NAME="roon-site-bridge-linux-$ARCH.tar.gz"
  if [ "$VERSION" = latest ]; then BASE="https://github.com/$REPO/releases/latest/download"
  else BASE="https://github.com/$REPO/releases/download/v${VERSION#v}"; fi
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  say "Downloading $NAME ($VERSION)"
  fetch "$BASE/$NAME" "$T/$NAME" || die "download failed: $BASE/$NAME (does this box have internet access?)"
  fetch "$BASE/SHA256SUMS" "$T/SHA256SUMS" || die "download failed: SHA256SUMS"
  (cd "$T" && grep " $NAME\$" SHA256SUMS | check_sha) || die "checksum mismatch: the download is damaged, try again"
  tar -xzf "$T/$NAME" -C "$T" roon-site-bridge
  "$T/roon-site-bridge" version >/dev/null || die "the downloaded program doesn't run on this box"
  NEW=$("$T/roon-site-bridge" version)
}

ask_yes_no() {
  prompt="$1"
  if [ -n "${RSB_MANUAL_DOWNLOAD:-}" ]; then
    case "$RSB_MANUAL_DOWNLOAD" in
      1|y|Y|yes|YES|Yes) return 0 ;;
      *) return 1 ;;
    esac
  fi
  if (exec </dev/tty) 2>/dev/null; then
    printf '%s [y/N]: ' "$prompt" >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
  elif [ -t 0 ]; then
    printf '%s [y/N]: ' "$prompt"
    IFS= read -r ans || ans=""
  else
    warn "non-interactive shell (no /dev/tty); cannot prompt. Re-run interactively or set RSB_MANUAL_DOWNLOAD=1 to download to $PWD."
    return 2
  fi
  case "$ans" in
    y|Y|yes|YES|Yes) return 0 ;;
    *) return 1 ;;
  esac
}

manual_linux_install() {
  TARGET_DIR=$PWD
  warn "systemd is not available on this Linux machine; automatic service installation is not supported."
  ans_rc=0
  ask_yes_no "Download roon-site-bridge and example config (hub.example.json) to $TARGET_DIR?" || ans_rc=$?
  if [ "$ans_rc" = 2 ]; then
    exit 1
  elif [ "$ans_rc" != 0 ]; then
    say "Cancelled. Nothing was downloaded."
    exit 0
  fi

  [ -w "$TARGET_DIR" ] || die "current directory ($TARGET_DIR) is not writable; cd to a writable directory and try again"
  detect_arch
  download_binary

  HAD_PREV_BIN=0
  if [ -f "$TARGET_DIR/roon-site-bridge" ]; then
    OLD=$("$TARGET_DIR/roon-site-bridge" version 2>/dev/null || echo unknown)
    say "Updating v$OLD -> v$NEW in $TARGET_DIR (previous version kept as roon-site-bridge.prev)"
    cp "$TARGET_DIR/roon-site-bridge" "$TARGET_DIR/roon-site-bridge.prev"
    HAD_PREV_BIN=1
  else
    say "Saving roon-site-bridge v$NEW to $TARGET_DIR/roon-site-bridge"
  fi
  mv "$T/roon-site-bridge" "$TARGET_DIR/roon-site-bridge.new"
  chmod +x "$TARGET_DIR/roon-site-bridge.new"
  mv "$TARGET_DIR/roon-site-bridge.new" "$TARGET_DIR/roon-site-bridge"

  CFG_REF=main
  if [ "$VERSION" != latest ]; then CFG_REF="v${VERSION#v}"; fi
  CFG_OK=0
  say "Downloading hub.example.json to $TARGET_DIR/hub.example.json"
  if fetch "https://raw.githubusercontent.com/$REPO/$CFG_REF/examples/hub.example.json" "$T/hub.example.json"; then
    CFG_OK=1
  elif [ "$CFG_REF" != main ] && fetch "https://raw.githubusercontent.com/$REPO/main/examples/hub.example.json" "$T/hub.example.json"; then
    CFG_OK=1
  fi
  if [ "$CFG_OK" = 1 ]; then
    mv "$T/hub.example.json" "$TARGET_DIR/hub.example.json"
  else
    warn "couldn't download hub.example.json; you can still generate config.json automatically with 'init' below."
  fi

  if ! command -v nft >/dev/null 2>&1; then
    warn "nft (nftables) is missing; install it if you need remote AirPlay support."
  fi

  MYIP=""
  if command -v ip >/dev/null 2>&1; then
    IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    if [ -n "${IFACE:-}" ]; then
      MYIP=$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')
    fi
  fi
  DISPLAY_IP=${MYIP:-"<HUB-IP>"}
  CHECK_PORT="${WEB_PORT##*:}"
  if [ "$(id -u)" = 0 ]; then SUDO=""
  else SUDO="sudo "; fi
  if [ -n "${RSB_WEB_PORT:-}" ]; then PORT_ENV="RSB_WEB_PORT=$RSB_WEB_PORT "
  else PORT_ENV=""; fi

  echo
  say "Downloaded files:"
  echo "   - Binary:         $TARGET_DIR/roon-site-bridge (v$NEW)"
  if [ "$HAD_PREV_BIN" = 1 ]; then
    echo "   - Backup binary:  $TARGET_DIR/roon-site-bridge.prev"
  fi
  if [ "$CFG_OK" = 1 ]; then
    echo "   - Example config: $TARGET_DIR/hub.example.json"
  fi
  echo
  say "Next steps to initialize and start the hub manually:"
  echo
  if [ -f "$TARGET_DIR/config.json" ]; then
    echo "   1. Existing $TARGET_DIR/config.json found (kept untouched)."
    echo "      To re-initialize from scratch, remove or rename it first, then run:"
    echo "        ${SUDO}${PORT_ENV}./roon-site-bridge init -config ./config.json"
  else
    echo "   1. Initialize ./config.json (auto-detects your LAN interface & Roon Core,"
    echo "      writes ./config.json, and prints the initial web admin password — write it down!):"
    echo "        ${SUDO}${PORT_ENV}./roon-site-bridge init -config ./config.json"
    echo "      (Add '-interface <iface>' if your LAN interface is not detected automatically."
    echo "       You can also edit ./config.json manually; see ./hub.example.json for reference.)"
  fi
  echo
  echo "   2. Start the hub (requires root / CAP_NET_RAW):"
  if [ -f "$TARGET_DIR/config.json" ] && [ -n "$PORT_ENV" ]; then
    RUN_PREFIX="${SUDO}${PORT_ENV}"
  else
    RUN_PREFIX="${SUDO}"
  fi
  echo "      Foreground (recommended first to verify):"
  echo "        ${RUN_PREFIX}./roon-site-bridge -config ./config.json"
  echo "      Background:"
  echo "        ${RUN_PREFIX}nohup ./roon-site-bridge -config ./config.json > ./roon-site-bridge.log 2>&1 &"
  echo
  echo "   3. Check status & open the web admin:"
  echo "        ./roon-site-bridge status"
  if [ "$CHECK_PORT" != off ] && [ "$CHECK_PORT" != OFF ]; then
    echo "        http://$DISPLAY_IP:$CHECK_PORT"
  fi
  echo
  echo "   4. Auto-start on reboot:"
  echo "      Add the start command to your system's startup script"
  echo "      (e.g. OpenRC, /etc/rc.local, QNAP autorun.sh, or cron @reboot)."
  echo
}

# --- non-systemd Linux fallback ----------------------------------------------------------
if [ "${1:-}" != uninstall ] && [ -z "${RSB_NO_SYSTEMD:-}" ] && ! has_systemd; then
  manual_linux_install
  exit 0
fi

[ "$(id -u)" = 0 ] || die "this needs root. Put sudo before sh at the end of the command: ... | sudo sh"

# --- uninstall ---------------------------------------------------------------------------
if [ "${1:-}" = uninstall ]; then
  say "Stopping and removing Roon Site Bridge"
  if has_systemd; then
    systemctl disable --now roon-site-bridge 2>/dev/null || true
  fi
  if [ -x "$DIR/roon-site-bridge" ] && [ -f "$DIR/config.json" ] && grep -q '"role": *"hub"' "$DIR/config.json"; then
    "$DIR/roon-site-bridge" standin-clear -config "$DIR/config.json" || true
  fi
  SAVED_CFG=""
  if [ -f "$DIR/config.json" ]; then
    cp "$DIR/config.json" /root/roon-site-bridge-config.json
    SAVED_CFG=/root/roon-site-bridge-config.json
  fi
  REMOVED_SVC=""
  if [ -f "$UNIT" ]; then REMOVED_SVC="$UNIT"; fi
  rm -f "$UNIT"
  if has_systemd; then systemctl daemon-reload; fi
  REMOVED_DIR=""
  if [ -d "$DIR" ]; then REMOVED_DIR="$DIR"; fi
  rm -rf "$DIR"
  echo
  say "Uninstalled."
  if [ -n "$REMOVED_DIR" ] || [ -n "$REMOVED_SVC" ]; then
    echo "   Removed:"
    if [ -n "$REMOVED_DIR" ]; then echo "   - $REMOVED_DIR (binary, config, backups)"; fi
    if [ -n "$REMOVED_SVC" ]; then echo "   - $REMOVED_SVC (service file)"; fi
  fi
  if [ -n "$SAVED_CFG" ]; then
    echo "   Saved config backup:"
    echo "   - $SAVED_CFG"
  fi
  echo
  exit 0
fi

# --- checks ------------------------------------------------------------------------------
if [ -f "$DIR/config.json" ] && grep -q '"role": *"agent"' "$DIR/config.json"; then
  die "this box is an AGENT. Agents are installed and updated from the hub's web admin (Sites page), not with this script."
fi

detect_arch

IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$IFACE" ] || die "this box has no network route to the internet/LAN (no default route)"
MYIP=$(ip -4 -o addr show dev "$IFACE" | awk '{split($4,a,"/"); print a[1]; exit}')

# The hub needs nftables for remote AirPlay. Install it if the box can.
if ! command -v nft >/dev/null; then
  if command -v apt-get >/dev/null; then
    say "Installing nftables (needed for remote AirPlay)"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null || warn "couldn't install nftables; remote AirPlay won't work until you do (apt install nftables)"
  else
    warn "nft (nftables) is missing; install it for remote AirPlay to work"
  fi
fi

# --- download ----------------------------------------------------------------------------
download_binary

mkdir -p "$DIR"
HAD_PREV_BIN=0
if [ -f "$DIR/roon-site-bridge" ]; then
  OLD=$("$DIR/roon-site-bridge" version 2>/dev/null || echo unknown)
  say "Updating v$OLD -> v$NEW (previous version kept as roon-site-bridge.prev)"
  cp "$DIR/roon-site-bridge" "$DIR/roon-site-bridge.prev"
  HAD_PREV_BIN=1
else
  say "Installing v$NEW in $DIR"
fi
mv "$T/roon-site-bridge" "$DIR/roon-site-bridge.new"
mv "$DIR/roon-site-bridge.new" "$DIR/roon-site-bridge"

# --- first-time setup --------------------------------------------------------------------
PASSWORD=""
CHECK_PORT="${WEB_PORT##*:}"
if [ ! -f "$DIR/config.json" ]; then
  if [ "$WEB_PORT" != off ] && [ "$WEB_PORT" != OFF ]; then
    if command -v ss >/dev/null && ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$CHECK_PORT\$"; then
      warn "something on this box already uses port $CHECK_PORT; the web admin needs it. Stop that service, or re-run with RSB_WEB_PORT=8090 (or change web_listen in $DIR/config.json)."
    fi
  fi
  say "First-time setup: looking for your Roon Core on this network"
  PASSWORD=$(RSB_INSTALLER=1 RSB_WEB_PORT="${RSB_WEB_PORT:-}" "$DIR/roon-site-bridge" init -config "$DIR/config.json") || die "setup failed (see the message above)"
  printf '%s\n' "$PASSWORD" > /root/.rsb-admin-initial-password
  chmod 600 /root/.rsb-admin-initial-password
fi

# --- service -----------------------------------------------------------------------------
INSTALLED_SVC=""
if [ -z "${RSB_NO_SYSTEMD:-}" ]; then
  INSTALLED_SVC="$UNIT"
  cat > "$UNIT" <<UNITEOF
[Unit]
Description=Roon Site Bridge
Documentation=https://github.com/$REPO
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$DIR/roon-site-bridge -config $DIR/config.json
Restart=always
RestartSec=3
User=root

[Install]
WantedBy=multi-user.target
UNITEOF
  systemctl daemon-reload
  systemctl enable roon-site-bridge >/dev/null 2>&1
  systemctl restart roon-site-bridge
  sleep 3
  systemctl is-active --quiet roon-site-bridge || { journalctl -u roon-site-bridge -n 20 --no-pager; die "the service didn't start (log above)"; }
fi

DISPLAY_PORT="$CHECK_PORT"
if [ -z "${RSB_WEB_PORT:-}" ] && [ -f "$DIR/config.json" ]; then
  CFG_WEB=$(sed -n 's/.*"web_listen"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DIR/config.json" | head -n 1)
  if [ -n "$CFG_WEB" ]; then
    DISPLAY_PORT="${CFG_WEB##*:}"
  fi
fi

echo
say "Roon Site Bridge v$NEW is running."
echo
say "Installed files:"
echo "   - Binary:           $DIR/roon-site-bridge"
if [ "$HAD_PREV_BIN" = 1 ]; then
  echo "   - Backup binary:    $DIR/roon-site-bridge.prev"
fi
echo "   - Config:           $DIR/config.json"
if [ -n "$PASSWORD" ]; then
  echo "   - Initial password: /root/.rsb-admin-initial-password"
fi
if [ -n "$INSTALLED_SVC" ]; then
  echo "   - Service:          $INSTALLED_SVC"
fi
echo "   - Logs:             journalctl -u roon-site-bridge"
echo
if [ "$DISPLAY_PORT" != off ] && [ "$DISPLAY_PORT" != OFF ]; then
  echo "   Open the web admin:  http://$MYIP:$DISPLAY_PORT"
fi
if [ -n "$PASSWORD" ]; then
  echo "   Password:            $PASSWORD"
  echo
  echo "   Write the password down now (it's also in /root/.rsb-admin-initial-password)."
  echo "   You can change it in the web admin under Settings."
fi
echo
