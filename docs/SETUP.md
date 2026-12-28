# Setup guide

This guide takes you from nothing to Roon playing at your other sites, one step at a time. You'll
copy and paste a few commands; every one is shown in full, along with what you should see.

**Time:** about 30 minutes for the first two sites, once the VPN works.

- [Words used in this guide](#words-used-in-this-guide)
- [Step 1: Check your network](#step-1-check-your-network)
- [Step 2: Get a small Linux box for each site](#step-2-get-a-small-linux-box-for-each-site)
- [Step 3: Log in to a box](#step-3-log-in-to-a-box)
- [Step 4: Install the hub](#step-4-install-the-hub)
- [Step 5: First look at the web admin](#step-5-first-look-at-the-web-admin)
- [Step 6: Add a remote site](#step-6-add-a-remote-site)
- [Step 7: Share devices](#step-7-share-devices)
- [Step 8: Turn them on in Roon](#step-8-turn-them-on-in-roon)
- [Updating, uninstalling](#updating)
- [Troubleshooting](#troubleshooting)
- [Reporting a problem](#reporting-a-problem)

## Words used in this guide

| Word | Meaning |
|---|---|
| **Core** | The computer running Roon Server (ROCK, Nucleus, a PC, a Mac, a NAS…). You have one. |
| **Core's site** | The location where the Core is. |
| **Remote site** | Every other location: the office, the holiday house… |
| **Hub** | A small Linux box at the **Core's site**, on the same network as the Core. |
| **Agent** | A small Linux box at **each remote site**. |
| **Terminal** | A window where you type commands. On a Mac: the **Terminal** app (press ⌘-Space, type *Terminal*). On Windows: **PowerShell** (Start menu, type *PowerShell*). |
| **IP address** | A device's address on the network, like `192.168.1.50`. |

## Step 1: Check your network

The bridge doesn't create the connection between your sites; your **VPN** does. Check these three
things first. If one fails, fix your VPN before going further.

### 1a. Each site has a different network

Find the IP address of one device at each site: your router's app or web page lists them. Compare
the first three numbers.

| Core's site | Remote site | OK? |
|---|---|---|
| 192.168.**1**.x | 192.168.**2**.x | ✅ different |
| 192.168.1.x | 192.168.1.x | ❌ same: change one site's network in its router first |

### 1b. The Core's site can reach the remote site

On a computer **at the Core's site**, open a Terminal and type `ping` followed by the IP address of a
device **at the remote site** (a speaker, a streamer, anything that's on):

```
ping 192.168.2.50
```

✅ Good: lines like `64 bytes from 192.168.2.50: icmp_seq=1 ttl=63 time=24.1 ms` keep appearing.
Press **Ctrl-C** to stop.

❌ Bad: `Request timeout`, `Destination host unreachable`, or nothing at all. The VPN doesn't route
between the sites yet. Fix that first; nothing below can work without it.

### 1c. The remote site can reach the Core

Do the same the other way round: from a computer **at the remote site**, `ping` your Core's IP
address. It must also work.

> **Your VPN must route, not hide addresses.** Devices must see each other's real IP addresses.
> Most site-to-site VPNs (WireGuard, UniFi Site Magic, IPsec, OpenVPN) do this out of the box.
> Tailscale subnet routers hide addresses by default; turn that off with `--snat-subnet-routes=false`.

## Step 2: Get a small Linux box for each site

You need one always-on Linux box at the **Core's site** (the hub) and one at **each remote site**
(an agent). They do very little work; the smallest option is plenty. Pick whichever is easiest:

**Option A: Raspberry Pi** (any Pi 3, 4 or 5, wired to the network)

1. On your computer, install **Raspberry Pi Imager** from raspberrypi.com/software.
2. Choose your Pi model, then **Raspberry Pi OS Lite (64-bit)** (under *Raspberry Pi OS (other)*).
3. When asked about settings, click **Edit settings**: set a username and password (write them
   down), and on the **Services** tab tick **Enable SSH** with password authentication.
4. Write the card, put it in the Pi, plug in **Ethernet** and power.

**Option B: a container or VM** (if you run Proxmox, Unraid, Synology VMM, ESXi…)

- **Proxmox:** create a container (LXC) from the **Debian 12** template. Unprivileged is fine.
  1 CPU, 256 MB RAM and 2 GB disk is plenty. Network: a bridge on the site's LAN, with DHCP.
- **Other:** a small **Debian** or **Ubuntu** VM, bridged to the site's LAN, not behind NAT.

**Option C: any old PC** with Debian or Ubuntu Server.

**For every box: give it a fixed IP address.** In your router, find the box in the list of
connected devices and choose *reserve IP* / *fixed IP* / *DHCP reservation*. Write down each box's
address; you'll need them.

> The hub must be on the **same network as the Core**. It can't run on the Core itself if that's a
> ROCK or Nucleus, which is why it's a separate box.

## Step 3: Log in to a box

You'll type commands on the Linux boxes from your own computer, using SSH.

1. Open a **Terminal** on your Mac or PC (see [Words](#words-used-in-this-guide)).
2. Type `ssh`, your box's username, `@`, and its IP address, then press **Enter**:
   ```
   ssh pi@192.168.1.20
   ```
   For a Proxmox container the username is `root`: `ssh root@192.168.1.20`.
3. The first time, it asks *Are you sure you want to continue connecting?* Type `yes` and press **Enter**.
4. Type the box's password. **Nothing appears on screen while you type the password**; that's
   normal. Press **Enter**.
5. You're in when you see a prompt like `pi@raspberrypi:~ $` or `root@hub:~#`.

To paste a command: Mac: **⌘-V**. Windows PowerShell: **right-click** or **Ctrl-V**. Then press **Enter**.
Type `exit` to log out.

(Proxmox users can also use the container's **Console** in the Proxmox web UI instead.)

## Step 4: Install the hub

Log in to the box **at the Core's site** (step 3) and paste this one command:

```
curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh
```

It downloads the latest release, checks it, finds your Roon Core, and starts the service. You'll see:

```
==> Downloading roon-site-bridge-linux-arm64.tar.gz (latest)
==> Installing v0.9.2 in /opt/roon-site-bridge
==> First-time setup: looking for your Roon Core on this network
Hub interface eth0 (192.168.1.20, network 192.168.1.0/24). Looking for Roon Cores…
  found MyCore at 192.168.1.10 (Roon 2.0)
==> Roon Site Bridge v0.9.2 is running.

   Open the web admin:  http://192.168.1.20:8080
   Password:            kq7m-x2fp-9hvd
```

**Write the password down.**

| If you see | Do this |
|---|---|
| `sudo: command not found` | You're already root (normal in Proxmox containers). Paste the command again **without** `sudo` at the end: `… \| sh` |
| `curl: command not found` | Use this instead: `wget -qO- https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh \| sudo sh` |
| `no Core answered` | The box isn't on the same network as the Core, or Roon Server isn't running. You can set the Core's IP later in the web admin. |
| `something already uses port 8080` | Another program on this box uses port 8080. Re-run with a different port, e.g. `… \| sudo RSB_WEB_PORT=8090 sh`, or set `RSB_WEB_PORT=8090` / `web_listen` in `config.json`. |
| `systemd is not available on this Linux machine` | Your Linux device (e.g. QNAP NAS, Alpine, OpenWrt, or container) does not run systemd. Answer `y` when prompted to download `roon-site-bridge` and `hub.example.json` to the current directory, then follow the printed steps to run `init` and start the hub manually. |

## Step 5: First look at the web admin

On any computer at the Core's site (or over the VPN), open a web browser and go to the address the
installer printed, e.g. `http://192.168.1.20:8080`. Sign in with the password.

Go to **Settings**:

1. **Roon Core:** check the Core's IP address is filled in. If not, click **Detect Cores**, or type it.
2. **Stand-in addresses for remote AirPlay:** only needed if you'll share **AirPlay** speakers
   (including **Sonos**) at remote sites. Roon needs a spare address on its own network for each of
   them. To choose the range:
   - In your router's settings, find the **DHCP range** (e.g. *192.168.1.100 – 192.168.1.200*).
   - Pick 10 addresses **above** it that nothing uses, e.g. `192.168.1.240-192.168.1.249`.
   - Check nothing answers: `ping 192.168.1.240` should **fail**.
3. Click **Save & restart hub**.
4. Under **Change admin password**, set a password you'll remember.

## Step 6: Add a remote site

1. In the web admin, go to **Sites → Add a site**.
2. **Site name:** anything, e.g. `Office`. **Agent address:** the fixed IP of the agent box at
   that site (from step 2). Click **Add site**.
3. The site opens with a box titled **Install or update the agent**, containing a long command.
   Click it and copy **all** of it (it's one line).
4. Log in to the **agent box at that site** (step 3), paste the command and press **Enter**.
5. You should see `==> Done: agent v0.9.2 for site Office is running.` The same `sudo` and
   `curl` fixes as in step 4 apply.
6. Back in the web admin, **Overview** shows the site as **online** within about 10 seconds.

Repeat for each remote site.

> **The command contains that site's secret key.** Don't post it anywhere. If it leaks, click
> **Sites → New key…** and reinstall the agent.

## Step 7: Share devices

On **Overview**, each site has two lists:

- **Seen on the network, not shared:** Roon, AirPlay and Sonos devices the agent hears at that site.
- **Shared with the Core:** devices the Core can see.

To share a device, click **Share…** next to it. Give it a name, tick the protocol(s), and click
**Share with Core**:

| Tick | For |
|---|---|
| **Roon Ready** | Roon Ready streamers and DACs, Roon Bridge, and **Roon apps** on Macs, PCs, phones and tablets (so they can find the Core). |
| **AirPlay** | AirPlay speakers, **including Sonos** at remote sites. Needs stand-in addresses (step 5). For a Sonos stereo pair, share the speaker that's listed with AirPlay. |
| **Sonos** | Native Sonos only works on the Core's own network. For Sonos at other sites, use AirPlay. |

**My device isn't in the list.**

- **Roon Ready devices** only announce themselves while looking for a Core. Turn the device off and
  on again, and it appears within a minute.
- **A Roon app:** open it; while it shows *looking for your Roon Core*, it appears in the list.
- **iPhone and iPad:** on the device, open **Settings → Wi‑Fi → ⓘ** next to the network, and set
  **Private Wi‑Fi Address** to **Off** (or **Fixed**). Otherwise its address keeps changing.
- **Or add it by hand:** click **+ Add a device by MAC**. Find the device's MAC address (looks like
  `a4:83:e7:12:34:56`) in your router's list of connected devices.

## Step 8: Turn them on in Roon

In the Roon app: **Settings → Audio**. Shared devices appear under their usual sections (Roon Ready,
AirPlay…). Click **Enable** next to each and give it a name.

Roon apps at remote sites now find the Core by themselves.

**Optional:** in Roon, **Settings → Extensions**, click **Enable** next to **Roon Site Bridge**. The
web admin's Overview then shows your zones, what's playing, and Play/Pause.

## Updating

- **Hub:** log in to the hub and run the same command as in step 4. It keeps your settings.
- **Agents** update themselves within a few minutes of the hub being updated.

Everything keeps the previous version as `roon-site-bridge.prev`, and every settings change keeps a
copy in `/opt/roon-site-bridge/config-backups/`.

## Uninstalling

On the hub, and on each agent:

```
curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh -s uninstall
```

It stops the service and removes everything. A copy of your settings is kept at
`/root/roon-site-bridge-config.json`.

## Troubleshooting

**Start with Overview → Needs attention** in the web admin. It checks for most problems and says what to do.

| Problem | Likely cause and fix |
|---|---|
| Site stays **not installed** or **offline** | The agent can't reach the hub over the VPN. On the agent box, run `ping` with the hub's IP. Check UDP port **9005** isn't blocked by a firewall between the sites. Check the **Agent address** under Sites matches the agent box's IP. |
| Device is **shared**, but its address says **not found** | The agent hasn't heard from it. Check it's on and on the same network as the agent. Restart the device. |
| Device is shared but **not in Roon → Settings → Audio** | Re-check step 1b (the Core must reach the device). Restart the device. For AirPlay, check stand-in addresses are set (step 5). |
| **AirPlay** device plays **silence** | Stand-in addresses are missing, or Roon remembered the old address: restart Roon Server once (or reboot the Core). |
| A device **drops out** after a while | Usually Wi‑Fi or the VPN. Wired is more reliable. Check whether it happens at a particular time (VPN rekeying, router reboot). |
| Can't open the web admin | Use the hub's IP and port 8080: `http://HUB-IP:8080`. On the hub, run `systemctl status roon-site-bridge`. |
| Forgot the admin password | On the hub: `sudo /opt/roon-site-bridge/roon-site-bridge passwd -random`. It prints a new one. |

**Managing hub & agent (start, stop, restart, status, logs)** — drop `sudo` if you're root:

```sh
# Linux (systemd) — works for both hub and agent
sudo systemctl start roon-site-bridge                   # start
sudo systemctl stop roon-site-bridge                    # stop
sudo systemctl restart roon-site-bridge                 # restart
sudo systemctl status roon-site-bridge                  # service status
sudo journalctl -u roon-site-bridge -n 100 --no-pager   # last 100 log lines
sudo journalctl -u roon-site-bridge -f                  # follow live logs

# Linux without systemd (manual run in current directory)
sudo nohup ./roon-site-bridge -config ./config.json > ./roon-site-bridge.log 2>&1 &  # start in background
sudo pkill roon-site-bridge                                                          # stop
ps aux | grep roon-site-bridge                                                       # check process
tail -f ./roon-site-bridge.log                                                       # follow live logs

# Hub runtime status (sites, shared devices, last heard — hub only)
sudo /opt/roon-site-bridge/roon-site-bridge status
```

**Roon's own log** says why it ignores a device. Look for lines with the device's IP or name in
`RoonServer/Logs/RoonServer_log.txt`:

| Core | Log folder |
|---|---|
| ROCK / Nucleus | network share `\\ROCK\Data\RoonServer\Logs` (use your Core's name) |
| Windows | `%LOCALAPPDATA%\RoonServer\Logs` |
| macOS | `~/Library/RoonServer/Logs` |
| Linux | `/var/roon/RoonServer/Logs` |

## Reporting a problem

Open an issue on GitHub: <https://github.com/adresner/roon-site-bridge/issues/new/choose>. The form
asks for what's needed: your setup, the output of `roon-site-bridge status`, and logs. Issues are the
only place problems are looked at, and there's no one-on-one setup help, so please give as much
detail as you can.
