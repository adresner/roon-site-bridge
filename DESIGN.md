# Roon Site Bridge: design notes

**Goal:** use one Roon Core from any number of sites over an existing site-to-site VPN.
Each site shares **only the endpoints you pick** in a web interface. All sites are live
at the same time, with no flipping, and nothing is broadcast onto a remote LAN.

Status: the core method was **proven on real hardware on 2026-12-05** (see "Proof").
Working name: *Roon Site Bridge*.

---

## 1. Problem

Roon finds devices with link-local broadcast/multicast (RAAT/SOOD on UDP 9003, AirPlay via
mDNS on 5353, Sonos via SSDP on 1900). Those packets never cross a router or VPN, so a
Core in site A can't see endpoints in site B.

Existing approaches and why they fall short:

| Approach | Problem |
|---|---|
| L2 stretch (VXLAN, GRETAP, bridged VPN) | Floods *everything* between sites. Every AirPlay/Sonos/TV at one site shows up at the others. Needs MTU tuning, and causes gateway hairpinning for local traffic. |
| Broadcast relay (e.g. RoonBroadcastRelay) | Re-broadcasts discovery onto each LAN, so remote devices appear in every local app (Apple Music, Home…). Protocols are all-or-nothing. Pairs with only one peer. Needs source spoofing on both sides. |
| mDNS reflector (Avahi, UniFi) | No RAAT/SOOD or SSDP. Same over-sharing problem. |

## 2. Key idea: listen widely, forward narrowly

- Each site agent **passively listens** to all local discovery traffic, so it can *show* you
  what's there.
- It **forwards only for allow-listed devices**, and delivers by **unicast to that device**.
  It never re-broadcasts onto the LAN.
- At the Core's site, the hub delivers remote replies **only to the Core**.

Result: the Core sees exactly the endpoints you ticked, and no other app at any site sees anything new.

## 3. Proof (2026-12-05, Home Core ↔ Office Holo Red)

Using RoonBroadcastRelay's `UnicastTargets` with an empty `LocalInterfaces` on the Office side:

- **Core → endpoint:** the Core's SOOD query, captured at Home and tunneled to Office, was
  unicast only to the Red (`Raat UNICAST -> 10.2.0.121:9003`, ×11).
- **Endpoint → Core:** the Red replied (×38) to the relay. The reply was tunneled to Home and re-injected for the Core.
- The Red rebooted and came back on a **new IP**. Roon re-discovered it on its own and
  connected directly (RAAT audio is routed unicast over the VPN).
- **Zero** broadcast/multicast packets were injected on the Office LAN. Home AirPlay devices
  disappeared from Apple Music at Office.

Lesson learned the same day: an IP-based allow-list breaks when DHCP moves a device, so
**track devices by MAC address**.

## 4. Architecture

```
            Home (Core site)                              Remote site (N of these)
 ┌──────────────────────────────────┐            ┌──────────────────────────────────┐
 │ Roon Core 10.1.0.15              │            │ Endpoints (Red, Sonos, …)        │
 │      ▲ unicast (src = endpoint)  │            │      ▲ unicast (src = agent)     │
 │ ┌────┴─────────────────────────┐ │  UDP data  │ ┌────┴─────────────────────────┐ │
 │ │ HUB                          │◄├────────────┤►│ AGENT                        │ │
 │ │ - captures Core discovery    │ │ (HMAC'd)   │ │ - passive LAN listener       │ │
 │ │ - delivers replies to Core   │ │            │ │ - inventory (MAC/IP/name)    │ │
 │ │ - web UI + config store      │◄├────────────┤►│ - unicast to allowed devices │ │
 │ └──────────────────────────────┘ │  control   │ └──────────────────────────────┘ │
 └──────────────────────────────────┘ (HTTPS/WS) └──────────────────────────────────┘
                          over the existing site-to-site VPN
```

One binary, two roles: `bridge hub` and `bridge agent`.

### Hub (runs on the Core's LAN)
- Captures discovery traffic sent **by the Core** (and optionally by local controllers) on 9003 / 5353 / 1900.
- Forwards each packet only to agents that have an allowed endpoint for that protocol.
- Receives endpoint replies from agents and sends them **unicast to the Core, spoofing the
  endpoint's IP as the source**, so the Core connects straight to the endpoint. This uses
  CAP_NET_RAW. It's a same-L2 delivery, so no rp_filter changes are needed on routers.
- Hosts the web UI, the config store (SQLite) and the agent registry.

### Agent (one per remote site)
- Joins the discovery multicast groups and **listens only** (it never re-broadcasts).
- Builds an **inventory** of each device: MAC (from the neighbor table / ARP), current IP,
  friendly name (from SOOD properties, the mDNS instance name, or the SSDP `friendlyName`),
  and protocols seen.
- For allowed devices:
  - delivers hub-forwarded queries **unicast to the device**, using its current IP (resolved from MAC);
  - captures the device's replies and announcements and sends them to the hub.
- No spoofing and no special privileges beyond binding UDP ports (SO_REUSEPORT so it can
  share 5353 with Avahi/mDNSResponder).
- Reports health: heartbeat, VPN round-trip time, packet counters.

### Optional: remote controllers
A Roon app on a remote-site Mac or phone needs to find the Core when it launches. Mark the
device as a **controller** in the UI. Its SOOD query then goes to the hub, which unicasts it to
the Core with the controller's IP as the source, and the Core replies directly (routed).
(Seen at Office: the Roon app on the Office Mac reconnected after a restart even without this,
probably because it remembers the last Core address. So this may only be needed for new or
reset controllers. Keep it as an option.)

## 5. Protocol handling

| Protocol | Roon use | Core → endpoint | Endpoint → Core | Notes |
|---|---|---|---|---|
| **RAAT / SOOD** (UDP 9003, 239.255.90.90) | Roon Ready devices, Roon Bridge, controllers | Query unicast to the device from the agent | Reply → agent → hub → Core (spoofed source) | **Proven.** |
| **AirPlay** (mDNS 5353, 224.0.0.251) | AirPlay zones (incl. Sonos at other sites) | The Core asks every ~30 s from an ephemeral port. The hub strips known answers and forwards the question only. The agent re-asks the LAN group from its own port 5353, so devices answer with normal multicast responses (full TTLs) | Allowed devices' responses and announcements → hub → **Core:5353** (spoofed source) | **Plays since v0.7.0 (stand-ins).** From Roon's logs: v0.4.4 announcing from the hub's IP got devices *listed*, but Roon then opened the event channel and sent the audio to the announcement's sender (the hub), so the result was silence. Fix: per-device stand-in IP on the Core's LAN. The hub holds it, announces from it (A rewritten), and nftables DNAT/SNAT goes to the device, plus reverse DNAT for connections the device opens to 'the sender'. After the change Roon needed one restart to drop cached addresses. Measured 2026-12-05: Den Dining Room Five and Living Room Arc both play. About 10 'receiver lost 1 packet' reports a second come from about 2% loss on Cabin Wi‑Fi (the wired agent sees 0%); AirPlay resends cover it. Earlier: **v0.4.4.** What Roon needs, learned from its logs: (1) responses on 5353; (2) addressed to the mDNS group (multicast IP); we send that in an Ethernet frame for the Core's MAC only, so nobody else on the LAN gets it; (3) **sent from an on-link address**. With the remote device's IP as sender, Roon logs `dropping sighting … SRV target X.local has no resolved address`. The hub therefore sends from its own LAN IP; the A record inside still points at the remote device. IPv6 (AAAA) records are also stripped, since remote IPv6 isn't reachable over an IPv4 VPN. (The old broadcast relay hit the same drop for remote AirPlay devices.) The agent lists AirPlay devices by name in "seen, not shared". A Sonos stereo pair announces AirPlay from one speaker only. Watch out for a router's mDNS reflector (e.g. UniFi at .1), which answers for devices on other VLANs: never share the router. |
| **Sonos** (SSDP 1900, 239.255.255.250) | Native Roon Sonos integration (better control than AirPlay) | M-SEARCH unicast to the Sonos device | Unicast reply → hub → Core | Control (port 1400) and Sonos fetching audio from the Core are routed TCP and need no help. **Implemented in v0.2.0.** Each Core M-SEARCH gets its own agent socket, so replies go back to the Core's source port. **Native Sonos from another site does NOT work (2026-12-05), and it's Roon, not the network.** A probe gave the Core a Sonos answer pointing at a logging relay. Roon fetched the device description and called ZoneGroupTopology#GetZoneGroupState, then stopped. It never logged a `[sonos] device constructor`, which local speakers get. The group layout lists the players at their real off-site IPs, so Roon evidently keeps only players on its own network. Making it work would need a full Sonos proxy: a stand-in Core-LAN IP per speaker, plus rewriting of all control/topology/event XML. That's fragile, so we don't do it. **Use AirPlay for remote Sonos.** v0.4.5 hands SSDP to the Core from the hub's own address (harmless; Roon ignored off-link senders entirely before). **v0.2.1:** Sonos firmware 98.x ignores an M-SEARCH sent to its own address and answers only one sent to the SSDP group, so the agent re-asks the group (TTL 1) and forwards only answers from allowed speakers. A search advertises nothing, so this does not over-share. Seen in Cabin: the Arc answers unicast M-SEARCH, while the Fives only send NOTIFY announcements, which are also forwarded. Bonded speakers (e.g. a Sub) can share their main speaker's MAC, so an endpoint can resolve to several IPs. |
| Squeezebox (3483) | Squeezelite endpoints | — | — | Later / on request. |

Audio itself (RAAT streams, AirPlay, Sonos HTTP) is always **routed unicast**. The bridge
only carries discovery, so endpoints must be routable from the Core (they are, over Site Magic).

## 6. Web interface

1. **Sites:** each agent with online/offline status, last heartbeat, VPN round-trip time and version.
2. **Discovered devices** (per site): name, MAC, IP, vendor and protocol badges (RAAT / AirPlay /
   Sonos), and a **Share with Core** switch per protocol. Filter by "Roon-capable only".
3. **Shared endpoints:** everything currently allowed, each with last-seen time, current IP (it
   updates automatically when the IP changes) and packet counters. Each can be paused or removed.
4. **Activity:** a live feed of forwarded discovery ("Core queried → Red replied 42 ms"). It
   replaces tcpdump for troubleshooting.
5. **Settings:** Core IP(s), agent pairing tokens, admin password.

Auth: a single admin login. By default it listens only on LAN/VPN addresses.

## 7. Security
- **Data plane:** UDP with a small header (site id, protocol, original source/destination) plus
  an **HMAC per packet** using a per-agent key. (The broadcast relay accepts any sender on its
  tunnel port; this closes that gap.)
- **Control plane:** HTTPS/WebSocket from agent to hub. The agent pairs with a one-time token shown in the UI.
- Only discovery ports are ever forwarded, and only for allowed MACs.

## 8. Implementation plan

- **Language:** Go. It builds a single static binary for amd64/arm64, so no runtime is needed,
  which keeps community installs easy. The web UI is embedded (server-rendered + htmx; no build chain).
- **Packaging:** systemd unit, Docker image, and a Proxmox LXC one-liner script.

| Phase | Scope | Replaces |
|---|---|---|
| **P1** | Hub + agent data plane, **RAAT only**, allow-list in a config file (by MAC), HMAC tunnel | `roonflip` + RoonBroadcastRelay. Office and Cabin live at once. |
| **P2** ✅ v0.3.0 | Web admin in the hub (sites, shared devices, "seen, not shared" with one-click Share, add by MAC, edit/remove live without restart, activity feed, password). No agent changes needed. | Hand-edited config |
| **P3** ✅ | Sonos/SSDP (v0.2), AirPlay/mDNS (v0.4.0) | — |
| **P2b** ✅ v0.6 | Settings page (Core IPs with SOOD auto-detect, interface, hub address, delivery, debug), Sites page (add/edit/remove, key rotation, one-line agent install/update served by the hub with a per-site token), health checks, `init` for first-time hub setup, README | — |
| **P4** | Release builds (amd64/arm64) + GitHub, Docker image, Roon community post | — |

Rollout: run P1 at **Office first** (the existing relay config is the fallback), then Cabin,
then retire the old relays.

## 9. Platforms (not just Proxmox)

Go cross-compiles one codebase to Linux, Windows and macOS (amd64/arm64).

| Platform | Agent | Hub | Notes |
|---|---|---|---|
| Linux (LXC, VM, Raspberry Pi, any always-on box) | ✅ | ✅ | Reference platform. Hub needs CAP_NET_RAW for the spoofed delivery to the Core. |
| Docker (Synology/QNAP/Unraid NAS) | ✅ | ✅ | Must use `network_mode: host`. |
| macOS (menu-bar app) | ✅ | ⚠️ | Agent needs no privileges. Hub raw-socket spoofing needs a root helper. macOS "Local Network" permission prompt. Signing and notarization needed to avoid Gatekeeper warnings. |
| Windows (tray app / service) | ✅ | ❌ (spoof mode) | Windows blocks sending raw packets with a spoofed source address (the reason RoonBroadcastRelay has no Windows build). A hub there needs a **no-spoof mode** (below). Firewall prompt for UDP. |

**No-spoof hub mode (to research):** deliver endpoint replies to the Core from the hub's own
IP. Whether that works depends on whether the Core connects to the packet's source address or to an
address carried inside the SOOD reply. If it works, the hub runs everywhere, including Windows.
Test early in P1, because it decides the platform story.

**Always-on requirement:** an agent only works while its machine is awake. A Mac or PC agent
needs sleep disabled and ideally a wired connection. A $35 Raspberry Pi is the recommended
"set and forget" option for users without servers.

## 10. Open questions
- [ ] Final name and license (MIT suggested).
- [ ] Should the hub run on the existing `hub-box` LXC? (It's on the Core's LAN, so yes is likely.)
- [ ] Cabin inventory: which 1–2 endpoints, and their protocol (RAAT / AirPlay / Sonos)?
      Scan for Sonos once the K17 is on.
- [ ] Do multiple Cores (or a Core move) need support? Assume one Core for v1.
- [ ] Does Roon's SOOD reply carry anything tied to the IP it was sent to? It doesn't matter for P1
      (proven to work), but check this before simplifying the hub's spoofing.
