#!/bin/sh
# Roon Site Bridge: install or update the HUB (the box on the same network as your Roon Core).
#
#   curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#   wget -qO-  https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#
# Run it again any time to update. To uninstall: ... | sudo sh -s uninstall
# Agents (the boxes at your other sites) are NOT installed with this: add the site in the hub's
# web admin and it gives you a one-line command for that box.
set -eu

REPO=adresner/roon-site-bridge
DIR=${RSB_DIR:-/opt/roon-site-bridge}
VERSION=${RSB_VERSION:-latest}   # e.g. RSB_VERSION=0.9.2 for a specific release
UNIT=/etc/systemd/system/roon-site-bridge.service

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }
die()  { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "this needs root. Put sudo before sh at the end of the command: ... | sudo sh"
[ "$(uname -s)" = Linux ] || die "the hub runs on Linux only (a Raspberry Pi, a Linux VM or container, a Linux PC)"
command -v systemctl >/dev/null || die "this installer needs systemd (Debian, Ubuntu, Raspberry Pi OS and most others have it)"

if command -v curl >/dev/null; then fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null; then fetch() { wget -q "$1" -O "$2"; }
else die "needs curl or wget. Install one first: apt install curl"; fi

# --- uninstall ---------------------------------------------------------------------------
if [ "${1:-}" = uninstall ]; then
  say "Stopping and removing Roon Site Bridge"
  systemctl disable --now roon-site-bridge 2>/dev/null || true
  if [ -x "$DIR/roon-site-bridge" ] && [ -f "$DIR/config.json" ] && grep -q '"role": *"hub"' "$DIR/config.json"; then
    "$DIR/roon-site-bridge" standin-clear -config "$DIR/config.json" || true
  fi
  if [ -f "$DIR/config.json" ]; then
    cp "$DIR/config.json" /root/roon-site-bridge-config.json
    say "Your config (sites, keys, devices) is saved in /root/roon-site-bridge-config.json"
  fi
  rm -f "$UNIT"; systemctl daemon-reload
  rm -rf "$DIR"
  say "Uninstalled."
  exit 0
fi

# --- checks ------------------------------------------------------------------------------
if [ -f "$DIR/config.json" ] && grep -q '"role": *"agent"' "$DIR/config.json"; then
  die "this box is an AGENT. Agents are installed and updated from the hub's web admin (Sites page), not with this script."
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7*|armv8l) ARCH=armv7 ;;
  *) die "unsupported CPU $(uname -m): builds exist for x86_64, arm64 and armv7" ;;
esac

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
NAME="roon-site-bridge-linux-$ARCH.tar.gz"
if [ "$VERSION" = latest ]; then BASE="https://github.com/$REPO/releases/latest/download"
else BASE="https://github.com/$REPO/releases/download/v${VERSION#v}"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
say "Downloading $NAME ($VERSION)"
fetch "$BASE/$NAME" "$T/$NAME" || die "download failed: $BASE/$NAME (does this box have internet access?)"
fetch "$BASE/SHA256SUMS" "$T/SHA256SUMS" || die "download failed: SHA256SUMS"
(cd "$T" && grep " $NAME\$" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum mismatch: the download is damaged, try again"
tar -xzf "$T/$NAME" -C "$T" roon-site-bridge
"$T/roon-site-bridge" version >/dev/null || die "the downloaded program doesn't run on this box"
NEW=$("$T/roon-site-bridge" version)

mkdir -p "$DIR"
if [ -f "$DIR/roon-site-bridge" ]; then
  OLD=$("$DIR/roon-site-bridge" version 2>/dev/null || echo unknown)
  say "Updating v$OLD -> v$NEW (previous version kept as roon-site-bridge.prev)"
  cp "$DIR/roon-site-bridge" "$DIR/roon-site-bridge.prev"
else
  say "Installing v$NEW in $DIR"
fi
mv "$T/roon-site-bridge" "$DIR/roon-site-bridge.new"
mv "$DIR/roon-site-bridge.new" "$DIR/roon-site-bridge"

# --- first-time setup --------------------------------------------------------------------
PASSWORD=""
if [ ! -f "$DIR/config.json" ]; then
  if command -v ss >/dev/null && ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '[:.]8080$'; then
    warn "something on this box already uses port 8080; the web admin needs it. Stop that service, or change web_listen in $DIR/config.json."
  fi
  say "First-time setup: looking for your Roon Core on this network"
  PASSWORD=$(RSB_INSTALLER=1 "$DIR/roon-site-bridge" init -config "$DIR/config.json") || die "setup failed (see the message above)"
  printf '%s\n' "$PASSWORD" > /root/.rsb-admin-initial-password
  chmod 600 /root/.rsb-admin-initial-password
fi

# --- service -----------------------------------------------------------------------------
if [ -z "${RSB_NO_SYSTEMD:-}" ]; then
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

echo
say "Roon Site Bridge v$NEW is running."
echo
echo "   Open the web admin:  http://$MYIP:8080"
if [ -n "$PASSWORD" ]; then
  echo "   Password:            $PASSWORD"
  echo
  echo "   Write the password down now (it's also in /root/.rsb-admin-initial-password)."
  echo "   You can change it in the web admin under Settings."
fi
echo
