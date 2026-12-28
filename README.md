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

- A **routed** site-to-site VPN: the Core's network can `ping` the remote devices, and back, with
  real addresses (no NAT). WireGuard, UniFi Site Magic, IPsec and OpenVPN usually do this;
  Tailscale subnet routers need `--snat-subnet-routes=false`.
- **Different subnets at each site** (e.g. 192.168.1.x and 192.168.2.x).
- An always-on **Linux** box with systemd **on the Core's network** (the hub), and one at **each
  remote site** (an agent): a Raspberry Pi, a Debian/Ubuntu VM, or a Proxmox container
  (unprivileged works). amd64, arm64 and armv7 are supported, and they can be mixed.
- UDP **9005** open between the hub and the agents over the VPN.
- Clocks within 2 minutes of each other (NTP; Raspberry Pi OS, Debian and Ubuntu do this by default).

## Quick start

**New to this? Follow the [step-by-step setup guide](docs/SETUP.md).** It assumes no Linux experience.

1. On the hub box (on the Core's network):
   ```sh
   curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
   ```
   (No curl: `wget -qO- … | sudo sh`. Already root: leave out `sudo`.) It installs the latest release,
   finds your Core, and prints the web admin address and password. On Linux machines without systemd,
   the script asks whether to download `roon-site-bridge` and `hub.example.json` into the current
   directory and prints instructions to initialize and start the hub manually.
2. Open **http://HUB-IP:8080** (change the port with `RSB_WEB_PORT=8090`, e.g. `... | sudo RSB_WEB_PORT=8090 sh` or at runtime `RSB_WEB_PORT=8090 roon-site-bridge`). Under **Settings**, check the Core, and for remote AirPlay set
   **stand-in addresses** (see below).
3. **Sites → Add a site:** a name, and the agent box's IP. Run the one-line command it shows on that box.
4. **Overview:** click **Share…** on the devices you want, then enable them in Roon (**Settings → Audio**).

**Updates:** re-run the hub command. Agents update themselves within a few minutes: from the hub,
or from GitHub Releases if they run on a different CPU (e.g. a Pi agent with a PC hub). You can turn
that off under **Settings → Agents update themselves**.

Prefer to build it yourself? `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o roon-site-bridge .`,
copy it to `/opt/roon-site-bridge/`, run `roon-site-bridge init`, and install `roon-site-bridge.service`.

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

## Managing the service (hub & agent)

Both the hub and agents run under the same systemd service name (`roon-site-bridge`). Omit `sudo` if you are already root.

**Linux (systemd):**
```sh
sudo systemctl start roon-site-bridge                   # start
sudo systemctl stop roon-site-bridge                    # stop
sudo systemctl restart roon-site-bridge                 # restart
sudo systemctl status roon-site-bridge                  # service status
sudo journalctl -u roon-site-bridge -n 100 --no-pager   # last 100 log lines
sudo journalctl -u roon-site-bridge -f                  # follow live logs
```

**Hub runtime status** (sites, shared devices, last heard — hub only):
```sh
sudo /opt/roon-site-bridge/roon-site-bridge status
```

*(On Linux machines without systemd where you run the binary manually: start with `sudo nohup ./roon-site-bridge -config ./config.json > ./roon-site-bridge.log 2>&1 &`, stop with `sudo pkill roon-site-bridge`, check with `ps aux | grep roon-site-bridge` / `./roon-site-bridge status`, and view logs with `tail -f ./roon-site-bridge.log`.)*

## Troubleshooting

See the [setup guide's troubleshooting table](docs/SETUP.md#troubleshooting). In short:

1. **Overview → Needs attention** first.
2. **Roon's own log** says why it ignores a device. On the Core:
   `RoonServer/Logs/RoonServer_log.txt`, then grep `mdns/discovery`, `airplay`, `sonos`, `autodetect`.
3. Check status and logs using the service commands above.
4. **Settings → Advanced → Debug logging** logs every forwarded packet.

Roon Ready devices and connected apps are quiet once connected. Zero traffic is normal while idle.

## Rollback and uninstall

Each update keeps the previous binary as `roon-site-bridge.prev`, and every config change keeps a copy
in `config-backups/`. Stand-in forwarding is kept while the hub restarts, so updates don't interrupt
AirPlay. To uninstall (hub or agent): `curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh -s uninstall`.
It keeps a copy of the config in `/root/roon-site-bridge-config.json`.

## License

MIT. See [LICENSE](LICENSE). Design notes and protocol findings: [DESIGN.md](DESIGN.md).
