# Changelog

All notable changes to LinkTest. The version number is defined once, in
`linktest.py` (`VERSION`), and read by the UI and `build.py`.

## 0.21.0 - 2026-12-08

- **Keep LinkTest on this PC** (Settings, under "This PC"; Windows): copies
  the program to one fixed place for your Windows account
  (`%LOCALAPPDATA%\Programs\LinkTest`), adds it to the Start menu (a Desktop
  shortcut is optional) and to Windows' Installed apps list, then restarts
  from there. No administrator rights. It is for people who lose the
  downloaded file or end up with several copies; the single exe still works
  exactly as before for anyone who does not use it.
- Once LinkTest is kept on a PC, opening any other copy of it opens the
  kept one instead. If the other copy is newer, the kept one is updated
  from it first. Either way LinkTest shows where the extra file is and
  asks whether to delete it (it never deletes without asking). Starting a
  copy with `--portable` runs that copy regardless.
- Removing it: **Remove LinkTest from this PC** in Settings, or Windows'
  Installed apps list. Settings and saved results are kept unless you tick
  the box to delete them too.
- LinkTest does not yet offer this by itself the first time it is opened;
  that stays off until the Windows parts (shortcuts, Installed apps entry,
  removal) have been confirmed on real PCs. Those parts are untested on
  Windows in this release; the hand-over between copies was exercised on
  Linux.

## 0.20.2 - 2026-12-08

- Removed the SNMP device viewer ("Look inside a switch or router") from
  the Toolbox. SNMPathy is the tool for looking at devices over SNMP; the
  viewer here only spoke SNMP v2c and would have reported v3 devices as not
  answering. The network scan still asks routers over SNMP for the hardware
  addresses of devices on other networks.

## 0.20.1 - 2026-12-08

- Port checker: a **Both** choice next to TCP and UDP checks every port
  over both at once and lists them as 443/tcp and 443/udp. The choice is
  remembered.
- UDP ports are now checked side by side: a list of silent UDP ports takes
  one timeout in total instead of one each (30 ports: 1.5 s, was 45 s), and
  the old silent limit of 20 UDP ports per check is gone (100, like TCP).

## 0.20.0 - 2026-12-06

The last two tools from the list, both in the Toolbox.

- **Which switch port am I plugged into?** Listens for the announcement
  managed switches send on every cable (LLDP, or CDP on Cisco) and shows the
  switch's name, the port, the VLAN (and voice VLAN), the switch's address
  and model. It stops as soon as it hears one (up to 70 seconds). Needs a
  wired connection; on Windows it needs the free Npcap driver, because the
  built-in capture cannot see these frames. Packet capture also recognises
  LLDP / CDP frames now.
- **What is using the network?** Lists every program with a network
  connection, who it is talking to and which ports it is waiting on.
  "Measure traffic" records for 10 to 60 seconds and adds each program's
  download and upload rate (uses the packet recorder, so Windows may ask for
  permission). Windows and Linux.

## 0.19.0 - 2026-12-06

Three more tools in the Toolbox.

- **Is this link good enough for calls?** Sends a steady stream of small
  pings like a voice call and reports lost packets, delay, jitter, the
  longest gap and answers that arrived out of order, with a call-quality
  score (out of 4.5) and a plain verdict.
- **Largest packet that fits (MTU)**: finds the biggest packet that reaches
  another device without being split, says what that size usually means
  (PPPoE, VPN, WireGuard, jumbo frames…), names the router that reports the
  limit, and warns about "black holes" where big packets silently vanish.
- **Look inside a switch or router** (SNMP v2c): device name, description,
  location, uptime, and every port with link state, speed, current traffic,
  totals and error / drop counts; optional refresh every 5 seconds.

## 0.18.0 - 2026-12-06

Four more tools.

- **What changed since the last scan** (Scan tab): every finished scan is
  remembered per range and compared with the previous one: new devices,
  devices that stopped answering, an address that now belongs to a
  different device (changed hardware address), changed names, and ports that
  opened or closed. Earlier changes stay listed.
- **Wake a computer** (Toolbox, and a Wake button on each scanned device
  with a known hardware address): sends the Wake-on-LAN signal on every
  network this computer is on, remembers computers by name, and can target
  another network's broadcast address.
- **Who hands out addresses here?** (Toolbox): asks for a DHCP offer and
  lists every server that answers, with the address, router, name servers
  and lease it would give. Two servers on one network is flagged as a likely
  rogue. Nothing on the computer is changed.
- **Repeat the internet speed test** by itself every 15 minutes to once a
  day while LinkTest is open (also in the tray); the chart then shows how
  the speed moves over the day.

## 0.17.0 - 2026-12-06

Two new tabs, **Internet** and **Toolbox**, with six new tools.

- **Internet speed test** (Internet tab): download, upload, delay and jitter
  of this computer's internet connection, measured against Cloudflare. No
  second computer needed. Plain-language verdict, and every result is kept
  with a chart and CSV export.
- **This connection** (Internet tab): public address, internet provider,
  adapter, address, router, name servers, DHCP server and lease (Windows),
  the first hops to the internet and a check for double NAT / carrier NAT,
  with "Copy as text" for a support ticket.
- **Port checker** (Toolbox): is a TCP or UDP port open on a host? One
  port, a list or a range, with what each result means (open, closed, no
  answer).
- **Certificate checker** (Toolbox): who a site's certificate was issued to
  and by, when it expires, and whether this computer trusts it and why not.
  The ping monitor's https checks now also warn when a certificate has 30
  days or less left.
- **Subnet calculator** (Toolbox): network, mask, usable range and
  broadcast for an address and prefix or mask, and whether a second address
  is on the same network.
- **Who owns this address or domain** (Toolbox): owner, range, registration
  dates and abuse contact from the public registries (RDAP, the successor
  to whois).

The internet speed test, public address and owner lookup need internet
access (speed.cloudflare.com and rdap.org); everything else stays local.

## 0.16.3 - 2026-12-06

Housekeeping after a code review; nothing changes in how the tools work.

- The server's two long request handlers became one small function per
  route with a route table (`routes.py`), so new tools can add their own
  routes. Checked by recording every route's answer before and after.
- Automated checks: API tests (`tests/`), a lint pass and a syntax check now
  run on GitHub before a release is built; a push that breaks LinkTest no
  longer reaches anyone.
- Packet capture keeps the newest 30 recordings; older ones are removed when
  a new recording starts (files you opened from elsewhere are never
  deleted). The captures folder could grow without limit before.
- While LinkTest is minimized or in the tray the page stops polling for
  things nobody is looking at (the ping monitor keeps checking every 5
  seconds so its outage sound still works).
- Removed unused code and the build machine's folder paths that were still
  recorded inside the exe for the old updater. Stale notes in the docs fixed.
- The release build can sign the exe when a code-signing certificate is
  added to the repository's secrets (WINDOWS_CERT_PFX_B64 and
  WINDOWS_CERT_PASSWORD); without one it is published unsigned as before.

## 0.16.2 - 2026-12-06

- **Security fix.** While LinkTest was running, a web page open in any
  browser on the same PC could send it commands: change its settings
  (including the iperf3 program path, which made LinkTest run a file of the
  page's choosing), start scans or tests, and read results. LinkTest's local
  server now refuses every request that does not come from its own page:
  the Host must be this PC, and a foreign Origin or a cross-site request is
  rejected. Nothing changes in normal use.

## 0.16.1 - 2026-12-03

- Every GitHub release now also has **LinkTest-win64.zip** (LinkTest.exe
  inside) for installing by hand: Chrome often blocks downloading a bare
  .exe, a zip gets through. The release text says to use it. The in-app
  update keeps downloading the exe directly (no browser involved).

## 0.16.0 - 2026-12-02

- **Start with Windows**: in the tray icon's menu (checked when on) and in
  Settings → Window. LinkTest then starts when you sign in, straight into
  the tray without a window (it opens the window if there is no tray).
  Stored as a per-user Run entry (no admin rights); it follows LinkTest.exe
  if you move it. Linux: an autostart entry, Settings only.
- **Close to tray** in the tray icon's menu too (checked when on): the same
  switch as "Keep running in the tray when the window is closed" in
  Settings, and the two stay in step.
- `LinkTest --tray` starts in the tray without a window.

## 0.15.1 - 2026-12-02

- After an update, LinkTest tells Windows that LinkTest.exe changed, so
  Explorer and the taskbar show the new icon instead of the one they had
  cached for that file (0.15.0 changed the icon inside the exe, but Windows
  kept showing the old blue one). On a PC still showing the old icon,
  `ie4uinit.exe -show` refreshes Windows' icon cache.

## 0.15.0 - 2026-12-02

- **New look: amber.** The icon (window, taskbar, tray, the exe itself) is
  now an ASI-amber square with a dark line instead of blue, and the app
  matches: amber buttons and active tab with dark text on them, and a darker
  amber for links and highlighted text so it stays readable on white
  (brighter amber in dark mode). Warnings moved from amber to orange, and the
  speed test's second direction from orange to blue, so neither is mistaken
  for the accent.

## 0.14.4 - 2026-11-17

- Updates are always the ready-made download from GitHub. The Settings
  option to rebuild from the source folder is gone, and so is the
  pull-and-rebuild updater behind it (updater.py, its progress window and
  the "Update LinkTest.cmd" next to local builds). Running from source
  (python linktest.py) no longer updates itself; use git pull.

## 0.14.3 - 2026-11-17

- Settings → Updates has a "See all releases" link to the GitHub releases
  page (opens in the browser). Released to try the first download update on
  the PC that builds LinkTest.

## 0.14.2 - 2026-11-17

- Every built copy now updates by downloading the ready-made GitHub release,
  including the one on the PC that builds LinkTest (it used to pull and
  rebuild there, which takes longer and needs the build tools). Rebuilding
  from the source folder is still there as an option in Settings → Updates
  ("Build updates from my source folder instead of downloading them"),
  shown only on a PC that has that folder.

## 0.14.1 - 2026-11-17

- Settings → Updates says where this copy gets its updates from: the
  ready-made GitHub releases, or (on the PC that builds LinkTest) its source
  folder. Released to try the new in-app update from 0.14.0.

## 0.14.0 - 2026-11-17

- **Updates for everyone, not only the PC that builds LinkTest.** Copies
  handed to other people said "this copy of LinkTest was not built with the
  updater": the updater pulled and rebuilt from the source folder recorded
  in the exe, which only exists on the developer's PC. Now GitHub builds
  every new version on main and publishes it as a release
  (LinkTest-win64.exe, its SHA-256 and the changes), and a copy without its
  source folder downloads that, checks it, swaps itself and restarts. The
  Update now button and Settings show the download progress. No Python or
  git needed. The developer's own copy still pulls and rebuilds as before.
- The update prompt and Settings list every change since the version you
  have, also when several versions were skipped.
- Copies of 0.13.x that came from someone else cannot update to this one by
  themselves; download LinkTest-win64.exe from the latest GitHub release once.

## 0.13.4 - 2026-11-13

- Switching tabs no longer shifts the page sideways. Short tabs (Ping
  monitor, DNS lookup, an empty Packet capture) had no scrollbar, so the page
  was centred 7 px further right than on the long ones. The scrollbar's room
  is now always kept (`scrollbar-gutter: stable`).

## 0.13.3 - 2026-11-13

- **Right-click in a text field** now offers Cut, Copy, Paste and Select all
  (and Copy on any selected text). The native window turns its built-in menu
  off outside debug mode, so there was no way to paste with the mouse. Paste
  reads the system clipboard through LinkTest (no browser permission prompt);
  only LinkTest's own page can ask for it.
- **Enter in a field presses its button** everywhere: speed test (every
  option field → Start, never Stop), scan (range, ports, timeouts, SNMP →
  Scan), IP lookup, ARP delete / add, ping monitor → Watch, DNS name → Look
  up, DNS server → Add, packet capture name / filters → Start recording,
  iperf3 path → Use this file. Before, only a few fields did.

## 0.13.2 - 2026-11-13

- **Settings** button (a cog, next to "?" at the top right): the Updates and
  Window options moved there from About, which now only explains the tools.

## 0.13.1 - 2026-11-13

- A maximized window comes back maximized from the tray (after minimize or
  close to tray). It used to come back as a normal window, and that was then
  saved, so the next launch was not maximized either.
- Position is no longer saved while the window is minimized (Windows parks
  minimized windows at -32000,-32000).

## 0.13.0 - 2026-11-13

- **Update now** button in the header, next to the version number, pulsing
  brighter/darker (like KASTR) whenever an update is waiting; one click
  updates (it turns into "Updating…"). While running, LinkTest now checks
  GitHub every 30 minutes (was twice a day) so the button shows up soon after
  something is pushed.
- Clicking the version number checks for updates straight away and shows
  the result at the top of What's new, with Check for updates and Update now.
- The header no longer adds "· update" to the version pill; the button
  replaces it.
- The update progress window closes by itself 5 seconds after a successful
  update (with a countdown); after a failure it stays open with the details.

## 0.12.2 - 2026-11-13

- About → Updates also says when this copy of LinkTest was built (next to
  its build number). Released to try the in-app update from 0.12.1.

## 0.12.1 - 2026-11-13

- build.py (Windows) stops straight away with a clear message when
  LinkTest.exe is still running, instead of failing at the end of the
  PyInstaller run with "PermissionError: Access is denied". Since 0.12.0
  minimizing hides LinkTest in the tray, so it is easy to think it is closed.
  The message says to quit it from the tray icon or with
  `taskkill /IM LinkTest.exe /F`. (The in-app update closes it by itself.)

## 0.12.0 - 2026-11-13

- **Update LinkTest from GitHub** (like SNMPathy): About → Updates (and the
  tray menu) checks GitHub, lists what changed, and **Update LinkTest** pulls
  the latest code into the source folder the executable was built from,
  rebuilds it with the same Python, replaces the executable and restarts it.
  A progress window shows each step with the full log under Show details; a
  failed build leaves the previous version running, and the update confirms
  the new LinkTest really started (its output goes to dist/update-start.log). It refuses (changing
  nothing) when the source folder has local edits or its own commits, and
  installs the build packages when requirements.txt changed. LinkTest checks
  twice a day and shows "v… · update" in the header when there is something
  new. When LinkTest starts and finds an update it asks **Update now** or
  **Skip for now** (once per start, in one window; skipping asks again next
  start). About can turn the checks off. `python updater.py --check` reports from a
  terminal; `Update LinkTest.cmd` next to the build runs it in a console.
- **System tray**: minimizing hides LinkTest to the tray; click the icon to
  bring it back. On Windows the icon's menu has Open, Update and Quit. About →
  Window can make closing the window keep LinkTest running in the tray too
  (the ping monitor keeps watching), and has a Quit button. Starting LinkTest
  again while it sits in the tray brings the window back. Linux uses the X11
  tray (no menu there); with no tray, minimize and close work as before.
- Builds record their commit, branch, source folder and build Python
  (`build_info.json` inside the executable, `build.json` next to it).
- New build packages: pystray and Pillow (`pip install -r requirements.txt`;
  the first update installs them itself).

## 0.11.2 - 2026-11-13

- Ping monitor: a middle hop whose loss does not carry on to the hops after
  it is marked **"limits its replies"**, and its loss figure is greyed with
  an explanation on hover. Routers answer route probes ("time exceeded") at
  low priority and cap how many they send, so such a hop can show 30% loss
  on the route while pinging it directly shows none, and traffic through it
  reaches the destination without loss. A hop is marked once it has at least
  10 probes, 3% loss or more, and the hops further on lose at most half as
  much (and at least 2 points less). Loss that does continue to the
  destination stays red.

## 0.11.1 - 2026-10-09

- Scan network: NetBIOS is now asked for every address still without a MAC,
  wherever it is. 0.11.0 skipped addresses it believed were on this PC's own
  network (from the adapter's subnet mask), which went wrong when a VPN or a
  wide mask covered the scanned range.
- Each device says why it has no MAC: "no MAC in its NetBIOS reply" (Samba,
  NAS boxes and Linux report 00:00:00:00:00:00) or "no NetBIOS reply" (not
  running it, or blocked between networks). Names are labelled "NetBIOS name"
  or "DNS name", so a name no longer suggests the device answered NetBIOS.
  The note after the scan counts each outcome and suggests checking one
  address with `nbtstat -A`. The CSV mac_source column carries the reason.

## 0.11.0 - 2026-10-08

- Scan network: **hardware (MAC) addresses for devices on other networks.**
  ARP only works inside your own network, so a scan of a subnet behind a
  router used to show no MACs at all. After the scan LinkTest now asks:
  - the device itself over **NetBIOS** (Windows PCs, NAS boxes): it reports
    its adapter address and its name, even across routers. This is how Angry
    IP Scanner and Advanced IP Scanner get remote MACs, needs no setup, and
    is sent to every address in the remote range, so a PC that ignores pings
    but answers NetBIOS is found too ("no ping; answered NetBIOS");
  - optionally the **router** of that network over **SNMP**, for devices
    that do not speak NetBIOS (printers, phones, Linux) (read-only community,
    "public" by default, set under Advanced options together with the router
    addresses; otherwise your gateway and the .1 / .254 of each scanned
    network are tried): its ARP table gives every recently active device's
    MAC, including devices that ignore pings ("no ping; in the router's
    address table"), plus the router's own interface MACs.
  Each MAC says where it came from (from the device / from router x.x.x.x),
  the CSV has a mac_source column, and a note explains any device still
  without a MAC and what to set. The ARP card's IP lookup uses the same
  fallbacks. Option "Find hardware addresses on other networks" (on).

## 0.10.0 - 2026-09-25

- Packet capture: **Connections & findings**, a Zeek-style analysis of any
  recording or opened .pcap / .pcapng (Wireshark files included). LinkTest
  reads the capture the way the Zeek network monitor does and writes the same
  logs: conn (one line per connection with Zeek's states SF/S0/REJ/RSTO…,
  history letters, bytes, packets, missed bytes, service found from the
  content, MAC, VLAN, Community ID), dns, http, ssl (with JA3, JA3S and JA4),
  x509, files (type, size, MD5/SHA1/SHA256), quic (server name read by
  decrypting the Initial packet), ssh (algorithms, host key, login guess),
  dhcp, ftp, ntp, software, known_hosts, known_services, notice and weird.
  Checked against Zeek's own test captures and expected output.
- "What stands out" explains findings in plain language: connections that
  keep failing (refused or unanswered), heavy retransmission, full receive
  buffers, DNS servers that fail or do not answer, many non-existent names,
  expired / not-yet-valid / self-signed / name-mismatched certificates, weak
  keys, old TLS and SSH versions, weak ciphers, passwords sent in the clear
  (HTTP Basic, FTP, POP3, IMAP, SMTP), several DHCP servers, IP address
  conflicts, port and address scans, SSH/FTP password guessing, traceroutes.
- Overview of sites and services contacted, names looked up, failed
  connections and connection outcomes; every log browsable with search,
  sorting and all Zeek fields; click a line for every field explained,
  "Everything about this connection" (the uid across all logs) and "Show its
  packets" (the packet list filtered to that one connection, time window
  included; "Show only this conversation" uses the same exact filter now).
- Save the logs as Zeek TSV (zeek-cut, Splunk / Elastic add-ons, RITA) or JSON
  lines in a .zip, or one log at a time. Command line:
  `LinkTest --zeek-logs capture.pcapng [--out DIR] [--json] [--zip FILE]`.
- A long findings list shows the first six, with "Show N more".
- Fix (Linux / macOS): a window restored onto a monitor that is no longer
  connected is pulled back onto a live screen again (the check always failed
  with "'list' object is not callable" because `webview.screens` is a proxy).
- The packet viewer now also reads Linux "cooked" captures (SLL / SLL2, what
  capturing on "any" produces), stacked VLAN tags, PPPoE and MPLS.

## 0.9.0 - 2026-09-22

- Ping monitor: **service checks** like Uptime Robot. Besides pinging, a
  watched item can be a **web page** (type or paste an https://… address:
  LinkTest fetches it and counts 2xx/3xx as up, showing the HTTP status and
  time to first byte; certificate problems count as down) or a **port**
  (host:port, or pick Port and give the number: a TCP connection each
  interval). Auto mode picks the check from what you typed. Service checks
  default to every 30 seconds, show uptime % instead of loss, say why they
  are down (HTTP 503, refused, timed out…), and get the same red card,
  sound, history, route table and CSV as pings.

## 0.8.4 - 2026-09-15

- Scan network: the ARP card now shows duplicate hardware addresses the same
  way the Devices table does: amber rows with a "⚠ also …" badge and a
  warning block directly above the table (it used to be a plain grey list
  above the Commands block, easy to miss). An address seen with two
  different MACs is badged "⚠ two MACs".

## 0.8.3 - 2026-09-15

- Scan network: the three cards (settings, Devices, ARP) collapse with a
  chevron or by clicking their title; the state is remembered, and a
  collapsed settings card shows the range, port count and last result in
  its header.
- Scan network: a hardware (MAC) address that answers for several addresses
  is highlighted (amber row, "⚠ also …" badge) with a warning explaining
  that it is usually a router or a multi-address device, and otherwise an
  IP conflict or spoofing. The CSV and the finish message mention it too.
- Scan network: port presets Basic (9 ports), Standard (the usual 28) and
  Thorough (every well-known port 1–1024 plus common extras, about 1,100).
  Thorough warns that it takes several minutes; the scanner probes in
  batches and lowers its concurrency so the machine never has more than
  about 2,000 half-open connections. The estimate is shown when you start.

## 0.8.2 - 2026-09-15

- Scan network: detects ports that the network itself answers for every
  address (typically a gateway intercepting DNS on port 53) by probing
  three canary addresses before the scan and checking the results
  afterwards. Addresses whose only sign of life is such a port are treated
  as empty and hidden by "Only devices that answered"; on real devices the
  port is shown crossed out, and a note under the progress bar explains
  what was detected. A refused connection now counts as proof of life, so
  devices that drop pings but have no open ports are still found.

## 0.8.1 - 2026-09-14

- Fix: starting a packet capture that needs the administrator prompt
  (built-in raw-socket capture, or Npcap in admin-only mode) failed with
  "Filter problem: Expecting property name enclosed in double quotes".
  PowerShell was re-joining the helper's arguments without quotes, which
  shredded the filter and any adapter name with spaces. The helper is now
  started with one pre-quoted command line, the filter travels base64-encoded
  on every platform, and the helper command line is kept with the capture
  for troubleshooting.

## 0.8.0 - 2026-09-11

- **macOS build.** `python build.py` on a Mac now produces `LinkTest.app`
  (and a zip for sharing) with the Cocoa/WKWebView window; `fetch-helpers.py
  mac` compiles iperf3 from the pinned source tarball with the Xcode command
  line tools so nothing depends on Homebrew. `build-mac.sh` does the whole
  thing; `MACOS.md` explains it step by step, including the first-launch
  Gatekeeper step and the permissions macOS asks for.
- macOS support in every tool: ping/route via the system `ping`, interfaces
  and gateway via `ifconfig`/`route`/`networksetup`, ARP via `arp -an` with
  `sudo arp` commands through the standard password dialog, packet capture
  with the system libpcap (password dialog or Wireshark's ChmodBPF), Wi‑Fi
  scanning via CoreWLAN (falls back to `system_profiler`), Wireshark in
  /Applications. The firewall button is hidden on macOS because the system
  asks on its own the first time LinkTest listens.
- `tools/pack_source.py` zips the source tree for moving it to another
  machine. Not yet run on real Mac hardware: see the checklist in MACOS.md.

## 0.7.4 - 2026-09-11

- Scan network: the ARP card gains **Commands**: Show table (`arp -a`),
  Show neighbours (`netsh interface ip show neighbors`), Clear cache
  (`arp -d *`), Delete entry (`arp -d <ip>`) and Add static entry
  (`arp -s <ip> <mac>`), with the exact command line shown and copyable next
  to each button and the output displayed below. Admin actions use the
  Windows administrator prompt; Linux runs the `ip neigh` equivalents.
- Wi‑Fi: a filter bar (name contains, hide weaker than −60/−70/−80 dBm, hide
  hidden networks, only networks overlapping mine, show quiet networks,
  Clear filters). Filters apply to the table, the channel charts and the
  legend chips together, the count reads "12 of 37 shown", and they are
  remembered between sessions.
- Wi‑Fi: Signal over time now sits above the Networks table, is nearly twice
  as tall with a gridline every 10 dBm, and has Plot all shown / Clear plots;
  click a name in its legend to stop plotting it.

## 0.7.3 - 2026-09-11

- Wi‑Fi "Channels in use": every network keeps one colour for the whole
  session (chart, table swatch, legend chips, detail card and signal-history
  lines), instead of colours reshuffling after each scan.
- Hovering a shape brings it to the front, fades the others and shows a
  tooltip (name, channel, width, signal, security, maker) so you know what a
  click will open; the matching table row lights up. Hovering a table row or
  a legend chip highlights the shape the same way.
- Each band chart is taller and has a row of colour chips listing its
  networks strongest-first; click a chip to open the details. Labels on very
  narrow shapes are hidden until hovered, so dense 2.4 GHz overlaps stay
  readable.

## 0.7.2 - 2026-09-11

- Speed test: when a public server is busy or refuses the connection,
  LinkTest now keeps trying by itself every 3 seconds, rotating through the
  server's port range, for up to 2 minutes. The live panel shows each
  attempt; Stop gives up at any time.
- The window reopens at the size and position it had when you closed it
  (and maximised if it was maximised). A position on a monitor that is no
  longer connected is pulled back onto the main screen.

## 0.7.1 - 2026-09-11

- Speed test: the public server list is USA only (Hurricane Electric,
  Clouvider ×3, Leaseweb ×9), and every entry was tested with the bundled
  iperf3 before being listed. `tools/check_public_servers.py` re-tests the
  list. Picking or testing a public server no longer adds it to the Recent
  chips, which stay reserved for your own targets.

## 0.7.0 - 2026-09-11

- Scan network: **ARP / MAC tools** card. Lists every hardware (MAC) address
  this computer knows (address, MAC, maker, factory vs private/randomised,
  dynamic/static entry, which connection, seen in the last scan), refreshed
  after each scan; filter and CSV. **Look up** a MAC (any separator) to get
  its maker, address type and the IPs it currently answers for, or an IP to
  ping it once and report its MAC, maker, name and connection. Warns when one
  MAC answers for several IPs or one IP has been seen with two MACs. Device
  rows gain an **ARP** button.
- Scan network: pick one of this computer's networks from a list and press
  **Use this network** to fill the range (large networks are narrowed to the
  /24 around your address).
- Speed test: a **public test servers** list (USA, Europe, Asia) fills the
  address and port with one click, with a hint about the port range each
  server accepts. Recent servers stay as chips.
- Wi‑Fi: the redundant "Scan now" button is gone; one Stop scanning / Start
  scanning button remains.

## 0.6.1 - 2026-09-10

- Wi‑Fi: Stop scanning / Start scanning button (results stay on screen while
  stopped; Scan now does a single scan).
- Wi‑Fi: click a shape in "Channels in use" to open a detail card for that
  network: signal, channel and occupied frequencies, width, security,
  standard, how busy it reports itself, last heard, and which other networks
  overlap it with a plain-language reading. Plot its signal from there.

## 0.6.0 - 2026-09-10

New **Wi‑Fi** tab (WiFi Explorer style).

- Lists every network your adapter can hear: name, signal (bars, dBm and a
  word), channel and band, channel width, security (WPA2/WPA3/Open…), Wi‑Fi
  standard, maker, how busy the access point reports itself, and when it was
  last heard. Your connected network is highlighted with its link speed.
- **Channels in use** chart per band: one shape per network spanning the
  channel width it occupies, as tall as its signal, so overlaps are obvious.
  A hint names the quietest channel on each band and says what your own
  network overlaps.
- **Signal over time** for the networks you tick (5 min to 1 h), band filter,
  sorting, "show networks that went quiet", Scan now, CSV export.
- Scanning runs only while the tab is open (it briefly takes the radio off
  channel). Windows uses the native WLAN API without administrator rights or
  Location permission; Linux uses NetworkManager (nmcli) or iw.
- Fix: the iperf3 badge no longer reappears on other tabs.

## 0.5.0 - 2026-09-10

New **Packet capture** tab (Wireshark-style recording, made friendly).

- Record the traffic on a network connection for 30 s, 1, 5 or 15 minutes or
  until you stop it, with a size cap. Choose what to record: everything, web,
  DNS, pings, TCP, UDP or ARP, optionally limited to one address and/or port.
- Live view while recording: packets, data, rate, a progress bar, a protocol
  breakdown and the latest packets described in plain language.
- Viewer for any recording: summary tiles, protocol bar, busiest addresses
  (click to filter), filters by type / address / port / word, 500-row pages,
  click a packet for a plain-language breakdown of each layer plus the raw
  bytes, "Show only this conversation", export the list as CSV, save a copy
  of the .pcapng, open it in Wireshark when installed. Opens .pcap/.pcapng
  files made elsewhere too.
- Engines: Npcap on Windows when Wireshark/Npcap is installed (no prompt);
  otherwise Windows' built-in raw capture (asks for administrator permission
  once per recording, IPv4 only); on Linux AF_PACKET through a password
  prompt. The recording itself runs in a small helper process.
- Header shows the version; click it for these release notes. The iperf3
  badge only appears on the Speed test tab. The About dialog now explains
  each tool.

## 0.4.1 - 2026-09-10

- Ping monitor cards can be rearranged: drag the ⋮⋮ handle, or use the
  ⤒ ▲ ▼ ⤓ buttons to move a card to the top, up, down or to the bottom. The
  order is remembered.

## 0.4.0 - 2026-09-10

Ping monitor works like PingPlotter.

- Each watched address now shows its **route**: one row per hop with address,
  name, average / minimum / current reply time, loss and a small recent-samples
  graph, refreshed continuously alongside the end-to-end chart. The last row is
  the destination and always matches the big chart. Silent hops are dimmed,
  hops that stopped answering are greyed, routers that answer from several
  addresses (load balancing) are marked instead of counted as changes, and
  real route changes are counted and announced. Route on/off per address.
- **Collapsible cards**: click a card header (or its chevron) to collapse it to
  one line with the current reply time, loss and hop count; state is remembered.
  Collapse all / Expand all buttons.
- The separate "Trace the route" section and the scan-row Trace button are
  gone; watching an address covers it.
- Hop probing is designed to stay light: rounds are skipped rather than
  queued when the machine is busy, hops that never answer are probed less
  often, and the route is re-checked every 5 minutes and when an outage starts.
- CSV export of a watched address now ends with a snapshot of its route.
- Speed test: the last five servers you tested against appear as clickable chips under the address field (and as suggestions while typing); the last one used is pre-filled.

## 0.3.0 - 2026-09-10

LinkTest becomes a network toolbox. Four tabs: Speed test, Scan network,
Ping monitor, DNS lookup.

- **Scan network**: finds the devices on your network (own subnet filled in;
  ranges/CIDR accepted, up to 4096 addresses) and checks an editable list of
  common ports. Shows address, name, maker (bundled MAC vendor table), MAC,
  ping time and open ports with service names; devices seen only via ARP are
  included. Progress, cancel with partial results, sort, "only answering"
  filter, CSV export, and one-click hand-off to Watch / Trace / DNS.
- **Ping monitor**: watch many addresses continuously (interval per address,
  default 1 s) with a live reply-time chart, average/best/worst/jitter/loss,
  outage detection (3 misses) with a red card and a short sound (mutable),
  time windows 5 min to 24 h, rename/pause/reset/remove, CSV export. History
  is written to daily files per address and kept 30 days; targets and today's
  samples come back after a restart. Laptop sleep shows as a gap, not an
  outage.
- **Traceroute**: hop-by-hop route with names and three timings per hop,
  streamed live.
- **DNS lookup**: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, CAA, PTR or all
  common records; reverse lookups for addresses; ask this computer's server,
  Cloudflare, Google, Quad9 or your own, side by side with differences
  highlighted; shows cache time, response time and whether TCP was needed.
- All of it works without administrator rights and without external tools:
  Windows uses the IP Helper API, Linux uses unprivileged ICMP sockets (or the
  system `ping` if the kernel refuses), DNS is a built-in client.
- New documents: `ARCHITECTURE.md` and `REQUIREMENTS.md`. `fetch-iperf3.py`
  became `fetch-helpers.py` and also fetches the vendor table.

## 0.2.1 - 2026-09-08

- Past tests can be given a name: open a test, type a name, Save name. The
  name shows in the Past tests list and is used in export filenames.

## 0.2.0 - 2026-09-08

Self-contained and offline.

- iperf3 3.21 is bundled inside the executable (Windows: ar51an build with the
  Cygwin runtime; Linux: userdocs static build). The runtime download flow and
  every network call other than the test itself are gone.
- The UI opens in its own native window (pywebview: WebView2 on Windows, Qt on
  Linux) instead of launching Edge/Chrome. The app exits when the last window
  closes; launching it again while it runs opens a second window on the same
  instance.
- Save as CSV / Save full report use a native Save dialog.
- Firewall helper on Linux too: ufw or firewalld via a polkit prompt, with the
  exact `sudo` commands shown when no prompt is possible. Windows keeps the
  administrator-prompt flow.
- Single-file builds for Windows x64 (`dist/win64/LinkTest.exe`) and Linux
  x86_64 (`dist/linux-x86_64/LinkTest`); `build.py --wsl` builds the Linux
  binary from Windows through WSL. `fetch-iperf3.py` pins the bundled
  binaries by SHA-256.
- Parser: an empty `end` event after an iperf3 error no longer overwrites the
  error verdict. Heartbeat watchdog only applies to `--browser` mode and never
  closes the app while a test or listener is running.

## 0.1.0 - 2026-09-08

Initial version.

- Client and server modes with plain-language labels and quick-pick presets.
- Full iperf3 option coverage under Advanced, plus free-text extra arguments.
- Live speed, per-interval chart (bidirectional aware), running stats.
- Plain-English verdict with link-speed comparison, retransmit/loss/jitter
  assessment and steadiness note.
- Local history with re-run, CSV export, full JSON report export.
- One-click iperf3 download on Windows; use-existing-binary option.
- Windows Firewall helper for server mode.
- App-window launcher (Edge/Chrome) with automatic shutdown when closed;
  PyInstaller build script.
