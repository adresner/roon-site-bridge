# Troubleshooting & Q&A

This document covers common issues and solutions when running Roon Site Bridge over **Tailscale**, co-hosting the **Hub and Roon Server on the same Linux / QNAP QTS NAS**, and connecting **remote clients over peer-to-peer VPNs**.

## Contents

- [1. Hub & Roon Server Co-hosted on Linux / NAS with Tailscale](#1-hub--roon-server-co-hosted-on-linux--nas-with-tailscale)
  - [Q1: The Hub shows `Delivered to Core` increasing, why does Roon still not list the remote audio device?](#q1-the-hub-shows-delivered-to-core-increasing-why-does-roon-still-not-list-the-remote-audio-device)
  - [Q2: What is the full checklist for troubleshooting a co-hosted Linux / NAS Hub?](#q2-what-is-the-full-checklist-for-troubleshooting-a-co-hosted-linux--nas-hub)
- [2. Remote Clients over Tailscale / Peer-to-Peer VPN](#2-remote-clients-over-tailscale--peer-to-peer-vpn)
  - [Q3: My phone is on Tailscale and on the same remote LAN as my agent — why does Roon show the agent host's audio but not my phone's?](#q3-my-phone-is-on-tailscale-and-on-the-same-remote-lan-as-my-agent--why-does-roon-show-the-agent-hosts-audio-but-not-my-phones)
  - [Q4: What should I check when running the Agent and Roon / RAATServer on the same host?](#q4-what-should-i-check-when-running-the-agent-and-roon--raatserver-on-the-same-host)
  - [Q5: The site is `online` and `Core → site` increases, but `site → Core` stays `0` and the device shows `not on network` — why?](#q5-the-site-is-online-and-core--site-increases-but-site--core-stays-0-and-the-device-shows-not-on-network--why)

---

## 1. Hub & Roon Server Co-hosted on Linux / NAS with Tailscale

### Q1: The Hub shows `Delivered to Core` increasing, why does Roon still not list the remote audio device?

#### Typical Setup & Symptoms

- **Hub + Roon Server** run on the same Linux / QNAP QTS NAS (e.g., LAN IP `192.168.22.249`, Tailscale IP `100.64.0.2`, with Roon Server running on the host or in a `network_mode: host` container).
- **Agent + Roon / RAATServer** run on a remote machine (e.g., Tailscale IP `100.64.0.3`).

Everything looks healthy, yet the remote audio device never appears under **Settings → Audio** in Roon:

1. The Hub web UI shows `Core → site`, `site → Core`, and `Delivered to Core` increasing, and Recent activity logs Roon Ready discovery forwarded to the Core.
2. Linux reverse-path filtering is disabled:
   ```sh
   sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.lo.rp_filter
   # net.ipv4.conf.all.rp_filter = 0
   # net.ipv4.conf.lo.rp_filter = 0
   ```
3. The NAS can reach the remote `RAATServer` on TCP port `9200`:
   ```sh
   curl -v --connect-timeout 3 telnet://100.64.0.3:9200
   # * Connected to 100.64.0.3 (100.64.0.3) port 9200
   ```
4. `RoonServer_log.txt` on the NAS shows the remote Roon client connecting and triggering a refresh, but **never logs receiving a discovery reply from `100.64.0.3`** (no `[raatserver] GOT SERVER` entry):
   ```text
   Info: [remoting/serverconnectionv2] Client connected: 100.64.0.3:52850
   Trace: [raatserver] [sood] Refreshing device list
   Warn: [servicemanager] failed to query for services 'com.roonlabs.raatserver.tcp' in domains 'addr:__ADDR__': Result[Status=NetworkError]
   ```

#### Root Cause

On Linux, **Tailscale** installs an anti-spoofing chain named `ts-input` in `iptables` (`INPUT`), which contains two key rules:

- Allow only the host's own Tailscale IP (e.g., `100.64.0.2/32`) arriving on `lo`;
- **Drop all packets sourced from `100.64.0.0/10` arriving on any interface other than `tailscale0`** (`! -i tailscale0 -s 100.64.0.0/10 -j DROP`).

When the Hub and Roon Server share the same NAS:

1. The Hub uses a raw socket to spoof the remote endpoint's source IP: `src=100.64.0.3 → dst=192.168.22.249`.
2. Because the destination IP is local, Linux delivers the packet through **`lo` (loopback)**.
3. Entering `INPUT` on `lo`, the packet matches `! -i tailscale0 -s 100.64.0.0/10 -j DROP` in `ts-input` and is silently dropped by the kernel.
4. Because `sendto()` on the raw socket still succeeds, the Hub increments `Delivered to Core`, while Roon Server never receives a single reply.

#### Verification

Inspect the `ts-input` packet counters on the NAS; you will see the `pkts` counter rising on the `DROP ... !tailscale0 ... 100.64.0.0/10` rule:

```sh
sudo iptables -L ts-input -n -v
```

#### Solution

Insert a rule at the top of `INPUT` allowing `100.64.0.0/10` traffic arriving on `lo`:

```sh
sudo iptables -I INPUT 1 -i lo -s 100.64.0.0/10 -j ACCEPT
```

Notes:
- **Security:** Scoped to `-i lo`, so it only permits local loopback delivery and does not accept spoofed packets from external interfaces.
- **Stability:** Placed before the `-j ts-input` jump in `INPUT`, so Tailscale will not wipe it out when refreshing `ts-input`.
- **Effect:** After adding the rule, restart the remote Roon app (or open **Settings → Audio** and wait a few seconds for the next SOOD refresh); the audio device will appear immediately.
- **Persistence:** `iptables` rules do not survive a reboot. Add the command to a startup script (such as `autorun.sh` on QNAP QTS, or `systemd` / `iptables-persistent` on Linux).

---

### Q2: What is the full checklist for troubleshooting a co-hosted Linux / NAS Hub?

If the Hub shows `Delivered to Core > 0` but Roon does not display the remote audio device, check these four items in order:

1. **Check Linux `rp_filter` (reverse-path filtering)**
   ```sh
   sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.lo.rp_filter
   ```
   If either is `1`, Linux drops spoofed raw packets delivered via `lo`. Relax it with:
   ```sh
   sudo sysctl -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.lo.rp_filter=0
   ```

2. **Check Tailscale's `ts-input` chain (required when endpoints use `100.64.0.0/10`)**
   ```sh
   sudo iptables -L INPUT -n -v
   sudo iptables -L ts-input -n -v
   ```
   If `!tailscale0` drops `100.64.0.0/10`, run:
   ```sh
   sudo iptables -I INPUT 1 -i lo -s 100.64.0.0/10 -j ACCEPT
   ```

3. **Verify TCP connectivity from the NAS to the remote `RAATServer` port `9200`**
   ```sh
   curl -v --connect-timeout 3 telnet://<remote-ip>:9200
   ```
   If this times out or is refused, check VPN routes/ACLs and the remote host's firewall.

4. **Check `RoonServer_log.txt`**
   ```sh
   grep -iE "<remote-ip>|raatserver|GOT SERVER" /path/to/RoonServer/Logs/RoonServer_log.txt | tail -n 30
   ```
   Once discovery replies reach Roon Server, `[raatserver] GOT SERVER` and the subsequent audio connection logs will appear.

---

## 2. Remote Clients over Tailscale / Peer-to-Peer VPN

### Q3: My phone is on Tailscale and on the same remote LAN as my agent — why does Roon show the agent host's audio but not my phone's?

#### Cause

- The Agent listens on its local LAN interface (e.g., `192.168.1.0/24`). When it hears the phone's SOOD discovery packet, it forwards the phone's **LAN IP** (e.g., `192.168.1.8`) to the Hub by default.
- Unless the remote LAN subnet (`192.168.1.0/24`) is advertised as a Tailscale subnet route to the Core's site, Roon Server cannot route back to `192.168.1.8` — it can only reach the phone via its **Tailscale IP** (e.g., `100.64.0.5`).

#### Option A (Recommended, no subnet routing needed): Route via the device's Tailscale IP (`VPN / reachable IP`)

1. **Fix the phone's Wi-Fi MAC address**
   - iOS/Android enable randomized MAC addresses (*Private Wi-Fi Address*) by default. When the MAC rotates, the device has to be re-shared.
   - On iPhone, go to **Settings → Wi-Fi → ⓘ** next to the current network → **Private Wi-Fi Address**, and set it to **Fixed** or **Off**.

2. **Set `VPN / reachable IP` (`advertise_ip`) in the Hub Web UI**
   - On the Hub **Overview** page, click **Edit** next to the device.
   - Enter the device's Tailscale IP (e.g., `100.64.0.5`) in **VPN / reachable IP (optional)** and click **Save** (pushed live to the Agent, no Hub restart required).
   - Confirm that **Overview** displays `via 100.64.0.5` under Address, and **Recent activity** logs the device forwarding discovery using `100.64.0.5`.

3. **Enable the audio device in Roon**
   - Open the **Roon app in the foreground** on the phone, then go to **Settings → Audio** and enable the endpoint.
   - *(Note: If the Hub and Roon Server share a Linux/NAS host running Tailscale, make sure you have already applied the `lo` `iptables` rule from [Q1](#q1-the-hub-shows-delivered-to-core-increasing-why-does-roon-still-not-list-the-remote-audio-device).)*

#### Option B (Best if you also have streamers/speakers that cannot run Tailscale): Advertise a Tailscale Subnet Route

If your remote LAN (`192.168.1.0/24`) also has Roon Ready streamers or AirPlay speakers that cannot run Tailscale directly, advertise `192.168.1.0/24` from an always-on node on that LAN (`--advertise-routes=192.168.1.0/24`), approve it in the Tailscale admin console, and enable `tailscale set --accept-routes` on the Core's host/router so it can reach `192.168.1.x` directly.

---

### Q4: What should I check when running the Agent and Roon / RAATServer on the same host?

1. **Host firewall**
   - Allow incoming connections to **Roon** / **RAATServer** (TCP port `9200` and audio stream ports) from the Core over the VPN.
2. **Automatic local VPN IP detection**
   - On startup, the Agent automatically detects the local IP used to reach the Hub (e.g., Tailscale `100.64.0.3`) and associates it with the host's hardware MAC address. You do not need to manually fill in `VPN / reachable IP` for the host running the Agent itself.

---

### Q5: The site is `online` and `Core → site` increases, but `site → Core` stays `0` and the device shows `not on network` — why?

#### Symptoms

- On the Hub **Overview** page, the remote site is `online` with fresh heartbeats, `Core → site` keeps increasing, but `site → Core` stays `0`, and the shared device shows **Address: `not on network`** / **Last heard: `not yet`**.
- Checking the Agent log shows the Agent is pointed at the Hub's **LAN IP** (e.g., `hub 192.168.22.249:9005`), and never prints `allowed: ...` or `found at ...`.

#### Root Cause

**Asymmetric VPN/Tailscale source IP:**

1. By default (when `hub_address` is empty), the Hub gives agents its LAN IP (e.g., `192.168.22.249:9005`).
2. The Agent sends heartbeats from its Tailscale IP (`100.64.0.3`) to `192.168.22.249:9005`. The Hub receives them and marks the site **`online`**.
3. When the Hub sends config (`TypeConfig`) and discovery packets (`TypeDiscovery`) back to `100.64.0.3:9005`, the Hub host routes the UDP packet out through `tailscale0` with its **Tailscale IP (`100.64.0.2`)** as the source IP instead of `192.168.22.249`.
4. The Agent only accepts tunnel packets from its configured `hub` IP (`192.168.22.249`), so it drops every reply from `100.64.0.2` and never receives the shared device list.

#### Solution

1. In the Hub Web UI, go to **Settings**, set **Hub address** (`hub_address`) to the Hub's Tailscale IP (e.g., `100.64.0.2`), and click **Save & restart hub**.
2. Update the Agent's config using either method:
   - Re-run the site's one-line install command from **Sites** on the Agent machine; or
   - Edit `/opt/roon-site-bridge/config.json` on the Agent to set `"hub": "100.64.0.2:9005"` and restart the Agent (`sudo systemctl restart roon-site-bridge`).
3. Verify the Agent log now shows `allowed: ...` and `found at <agent-ip>`, and **Overview** displays the device's IP with `site → Core` incrementing.
