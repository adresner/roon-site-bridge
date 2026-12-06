# Roon Site Bridge

Use **one Roon Core from several sites** (home, office, holiday house…) linked by a
site-to-site VPN, and **share only the devices you pick**. All sites work at the same time.
Nothing is broadcast onto a remote network, so a speaker at one site never shows up in another
site's Apple Music or Home app.

- **Roon Ready** devices and Roon Bridge (e.g. a streamer at the office)
- **AirPlay** speakers, including **Sonos at other sites** (see *Sonos* below)
- **Roon apps** (Mac, iPhone) at remote sites that need to find the Core
- Web admin for picking devices, adding sites (with a one-line agent install) and health checks

> Not affiliated with Roon Labs. "Roon" is a trademark of Roon Labs LLC.

## How it works

```
 Core's site                                   Remote site (one agent per site)
 Roon Core ◄── hub (Linux box, same LAN) ◄═══ VPN, UDP 9005 ═══► agent (Linux box) ──► picked devices
```

Roon finds devices by local broadcast and multicast, which never cross a VPN. The **agent** listens
on its site's network and passes on discovery **only for the devices you share**. The **hub** hands
that discovery to the **Core alone**. After discovery, audio flows directly between the Core and the
device over your VPN, as normal routed traffic. The bridge only carries discovery, a few packets a minute.

## Requirements

- A site-to-site VPN or routed WAN that lets the Core reach the remote devices by IP. Test it:
  `ping` a remote speaker from the Core's network.
- **Different subnets at each site** (for example 10.1.0.0/24 and 10.3.0.0/24). Overlapping subnets can't be routed.
- An always-on **Linux** box for the hub, **on the Core's network**, and one at each remote site
  (LXC, VM, Raspberry Pi, NAS with Docker in host networking…). It must run as root: the hub sends
  raw packets, and the agent binds discovery ports.
- UDP **9005** allowed between the hub and the agents over the VPN.
- Clocks within 2 minutes of each other (use NTP).

## Install the hub (on the Core's network)

Download the build for your box from [Releases](https://github.com/adresner/roon-site-bridge/releases)
(`linux-amd64` for most PCs, VMs and LXCs; `linux-arm64` for a Raspberry Pi 4/5 on a 64-bit OS;
`linux-armv7` for 32-bit Raspberry Pi OS), and check it against `SHA256SUMS`. Or build it yourself
(Go, see `go.mod`): `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o roon-site-bridge .`

```sh
tar -xzf roon-site-bridge-*-linux-amd64.tar.gz
sudo mkdir -p /opt/roon-site-bridge && sudo cp roon-site-bridge /opt/roon-site-bridge/
sudo /opt/roon-site-bridge/roon-site-bridge init       # finds your Core, prints the admin password
sudo cp roon-site-bridge.service /etc/systemd/system/
sudo systemctl enable --now roon-site-bridge
```

Open **http://HUB-IP:8080** and sign in with the printed password. Change it under **Settings**.

## Add a remote site

1. **Sites → Add a site:** give it a name and the IP of the Linux box that will run the agent there.
2. On that box, run the one-line command the page shows (`curl … | sudo sh`, or the `wget` version).
   It downloads the agent from the hub, writes its config with the site's key, and installs the
   service. Run the same command again later to update the agent.
3. The site turns **online** on the Overview page within about 10 seconds.

**Updates:** update the hub, and each agent updates itself within a few minutes. It downloads the
new version from the hub in the background (compressed), checks its SHA-256 and that it runs,
keeps the old one as `roon-site-bridge.prev`, and restarts. You can turn this off under
**Settings → Agents update themselves**, and re-run the install command by hand instead.

## Share devices

On **Overview**, each site lists:

- **Shared with the Core:** your devices, their current IP (the bridge follows each device by MAC, so
  DHCP changes don't matter), and when each was last heard. Click a protocol to switch it on or off.
  **Pause** stops sharing a device without removing it.
- **Seen on the network, not shared:** Roon, AirPlay and Sonos devices the agent hears, with names
  where they announce one. Click **Share…**.

Then enable the device in Roon (**Settings → Audio**).

| Protocol | Use it for |
|---|---|
| **Roon Ready** | Roon Ready streamers, Roon Bridge, and **Roon apps** on Macs and phones (so they can find the Core). iPhones: set *Private Wi‑Fi Address* to *Fixed* or *Off* for that network. |
| **AirPlay** | AirPlay speakers, including Sonos at remote sites. For a Sonos stereo pair, share the speaker that announces AirPlay. |
| **Sonos** | Native Sonos, **only useful on the Core's own network** (see below). |

### AirPlay needs stand-in addresses

Roon sends AirPlay audio to the address an announcement *comes from*, and it only trusts senders on
its own network. So each remote AirPlay device gets a **stand-in**: a spare IP on the Core's network
that the hub holds and forwards (NAT) to the real device. Set a range of spare addresses outside
your DHCP pool under **Settings → Stand-in addresses** (e.g. `10.1.0.240-10.1.0.249`). The bridge
assigns them automatically. Without stand-ins, remote AirPlay devices show up in Roon but play silence.
If you enabled a remote AirPlay device in Roon before setting up stand-ins, restart Roon Server
once, so it forgets the old address.

The hub needs `nft` (nftables) and `ip` (iproute2), and must be allowed to change its own network
settings (root, or `NET_ADMIN` in a container). It forwards only stand-in traffic.

### Sonos

Roon's native Sonos support only accepts speakers on the Core's own subnet. We checked: Roon reads
the remote speaker's group layout, then drops players with off-network addresses. **Use AirPlay for
Sonos at other sites.** It works well, and Roon even recognises models like the Five.

### Squeezebox

Not bridged (yet). Squeezebox players and squeezelite can be pointed at the Core directly, and then
work over the VPN without the bridge: e.g. `squeezelite -s CORE-IP`, or set the server address in
piCorePlayer or the player's settings. If you have players that can't be set by hand and would test
built-in support, open an issue.

## Roon extension (optional)

The hub is also a Roon extension. In Roon, open **Settings → Extensions** and click **Enable** next to
**Roon Site Bridge**, once. The Overview page then shows every Roon zone: its state, what's playing,
and Play/Pause. Zones on remote devices are tagged with their site. Roon's Extensions page shows a
status line such as "2 of 2 sites online · 6 devices shared". The approval is remembered
(`roon_tokens` in the config).

## Health checks

The Overview page lists problems it can detect, each with a fix: a Core that isn't on the hub's
network, an agent that's offline or never installed, outdated agents, overlapping subnets, agent
clock drift, key mismatches, and shared devices that can't be found.

## Security

- Hub ↔ agent packets are signed per site (HMAC-SHA256) and time-stamped.
- The web admin is password-protected (PBKDF2). Forms are CSRF-protected. Sign-ins last 30 days;
  changing the password signs everyone out.
- It's plain HTTP: keep the web admin on your LAN/VPN. Never expose it to the internet.
- The agent install command contains that site's key; treat it like a password. **Sites → New key**
  invalidates it.

## Troubleshooting

1. **Overview → Needs attention** first.
2. **Roon's own log** says why it ignores a device. On the Core:
   `RoonServer/Logs/RoonServer_log.txt`, then grep `mdns/discovery`, `airplay`, `sonos`, `autodetect`.
3. `roon-site-bridge status` on the hub; `journalctl -u roon-site-bridge` on any box.
4. **Settings → Advanced → Debug logging** logs every forwarded packet.

Roon Ready devices and connected apps are quiet once connected. Zero traffic is normal while idle.

## Rollback and uninstall

Each update keeps the previous binary as `roon-site-bridge.prev`, and every config change keeps a copy
in `config-backups/`. Stand-in forwarding is kept while the hub restarts, so updates don't interrupt
AirPlay. To uninstall the hub: `systemctl disable --now roon-site-bridge`, then
`roon-site-bridge standin-clear`, then remove `/opt/roon-site-bridge`. On an agent, the first step is enough.

## License

MIT. See [LICENSE](LICENSE). Design notes and protocol findings: [DESIGN.md](DESIGN.md).
