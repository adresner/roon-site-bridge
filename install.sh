#!/bin/sh
# Roon Site Bridge: install or update the HUB (the machine on the same network as your Roon Core).
# Supports Linux (systemd) and macOS (launchd, Apple Silicon and Intel).
#
#   curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#   wget -qO-  https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
#
# Run it again any time to update. To uninstall: ... | sudo sh -s uninstall
# Agents (the machines at your other sites) are NOT installed with this: add the site in the hub's
# web admin and it gives you a one-line command for that machine.
set -eu

REPO=adresner/roon-site-bridge
DIR=${RSB_DIR:-/opt/roon-site-bridge}
VERSION=${RSB_VERSION:-latest}   # e.g. RSB_VERSION=0.9.4 for a specific release
UNIT=/etc/systemd/system/roon-site-bridge.service
PLIST=/Library/LaunchDaemons/com.roon-site-bridge.plist
LAUNCHD_LABEL=com.roon-site-bridge

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }
die()  { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "this needs root. Put sudo before sh at the end of the command: ... | sudo sh"

case "$(uname -s)" in
  Linux)
    OS=linux
    ROOT_HOME=/root
    command -v systemctl >/dev/null || die "this installer needs systemd (Debian, Ubuntu, Raspberry Pi OS and most others have it)"
    check_sha() { sha256sum -c - >/dev/null; }
    ;;
  Darwin)
    OS=darwin
    ROOT_HOME=/var/root
    check_sha() { shasum -a 256 -c - >/dev/null; }
    ;;
  *)
    die "unsupported OS $(uname -s): the hub runs on Linux (systemd) or macOS (launchd)"
    ;;
esac

if command -v curl >/dev/null; then fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null; then fetch() { wget -q "$1" -O "$2"; }
else die "needs curl or wget"; fi

# --- uninstall ---------------------------------------------------------------------------
if [ "${1:-}" = uninstall ]; then
  say "Stopping and removing Roon Site Bridge"
  if [ "$OS" = linux ]; then
    systemctl disable --now roon-site-bridge 2>/dev/null || true
  else
    launchctl bootout "system/$LAUNCHD_LABEL" 2>/dev/null || true
  fi
  if [ -x "$DIR/roon-site-bridge" ] && [ -f "$DIR/config.json" ] && grep -q '"role": *"hub"' "$DIR/config.json"; then
    "$DIR/roon-site-bridge" standin-clear -config "$DIR/config.json" || true
  fi
  if [ -f "$DIR/config.json" ]; then
    cp "$DIR/config.json" "$ROOT_HOME/roon-site-bridge-config.json"
    say "Your config (sites, keys, devices) is saved in $ROOT_HOME/roon-site-bridge-config.json"
  fi
  if [ "$OS" = linux ]; then
    rm -f "$UNIT"; systemctl daemon-reload
  else
    rm -f "$PLIST"
  fi
  rm -rf "$DIR"
  say "Uninstalled."
  exit 0
fi

# --- checks ------------------------------------------------------------------------------
if [ -f "$DIR/config.json" ] && grep -q '"role": *"agent"' "$DIR/config.json"; then
  die "this machine is an AGENT. Agents are installed and updated from the hub's web admin (Sites page), not with this script."
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7*|armv8l)
    [ "$OS" = linux ] || die "unsupported CPU $(uname -m) on $OS"
    ARCH=armv7 ;;
  *) die "unsupported CPU $(uname -m): builds exist for x86_64, arm64 and Linux armv7" ;;
esac

if [ "$OS" = linux ]; then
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
else
  IFACE=$(/sbin/route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
  [ -n "$IFACE" ] || die "this Mac has no network route to the internet/LAN (no default route)"
  MYIP=$(/usr/sbin/ipconfig getifaddr "$IFACE" 2>/dev/null || /sbin/ifconfig "$IFACE" | awk '/inet /{print $2; exit}')
  [ -n "$MYIP" ] || die "interface $IFACE has no IPv4 address"
fi

# --- download ----------------------------------------------------------------------------
NAME="roon-site-bridge-$OS-$ARCH.tar.gz"
if [ "$VERSION" = latest ]; then BASE="https://github.com/$REPO/releases/latest/download"
else BASE="https://github.com/$REPO/releases/download/v${VERSION#v}"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
say "Downloading $NAME ($VERSION)"
fetch "$BASE/$NAME" "$T/$NAME" || die "download failed: $BASE/$NAME (does this machine have internet access?)"
fetch "$BASE/SHA256SUMS" "$T/SHA256SUMS" || die "download failed: SHA256SUMS"
(cd "$T" && grep " $NAME\$" SHA256SUMS | check_sha) || die "checksum mismatch: the download is damaged, try again"
tar -xzf "$T/$NAME" -C "$T" roon-site-bridge
"$T/roon-site-bridge" version >/dev/null || die "the downloaded program doesn't run on this machine"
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
  if [ "$OS" = linux ]; then
    if command -v ss >/dev/null && ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '[:.]8080$'; then
      warn "something on this box already uses port 8080; the web admin needs it. Stop that service, or change web_listen in $DIR/config.json."
    fi
  else
    if command -v lsof >/dev/null && lsof -nP -iTCP:8080 -sTCP:LISTEN >/dev/null 2>&1; then
      warn "something on this Mac already uses port 8080; the web admin needs it. Stop that service, or change web_listen in $DIR/config.json."
    fi
  fi
  say "First-time setup: looking for your Roon Core on this network"
  PASSWORD=$(RSB_INSTALLER=1 "$DIR/roon-site-bridge" init -config "$DIR/config.json") || die "setup failed (see the message above)"
  printf '%s\n' "$PASSWORD" > "$ROOT_HOME/.rsb-admin-initial-password"
  chmod 600 "$ROOT_HOME/.rsb-admin-initial-password"
fi

# --- service -----------------------------------------------------------------------------
if [ -z "${RSB_NO_SYSTEMD:-}" ] && [ -z "${RSB_NO_SERVICE:-}" ]; then
  if [ "$OS" = linux ]; then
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
  else
    cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$LAUNCHD_LABEL</string>
	<key>ProgramArguments</key>
	<array>
		<string>$DIR/roon-site-bridge</string>
		<string>-config</string>
		<string>$DIR/config.json</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>3</integer>
	<key>StandardOutPath</key>
	<string>/var/log/roon-site-bridge.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/roon-site-bridge.log</string>
</dict>
</plist>
PLISTEOF
    chown root:wheel "$PLIST"
    chmod 644 "$PLIST"
    launchctl bootout "system/$LAUNCHD_LABEL" 2>/dev/null || true
    launchctl bootstrap system "$PLIST"
    launchctl kickstart -k "system/$LAUNCHD_LABEL"
    sleep 3
    launchctl print "system/$LAUNCHD_LABEL" 2>/dev/null | grep -q "state = running" || { tail -n 20 /var/log/roon-site-bridge.log 2>/dev/null || true; die "the service didn't start (log above)"; }
  fi
fi

echo
say "Roon Site Bridge v$NEW is running."
echo
echo "   Open the web admin:  http://$MYIP:8080"
if [ -n "$PASSWORD" ]; then
  echo "   Password:            $PASSWORD"
  echo
  echo "   Write the password down now (it's also in $ROOT_HOME/.rsb-admin-initial-password)."
  echo "   You can change it in the web admin under Settings."
fi
echo
