<p align="center">
  <img src="../static/trashpanda_logo.png" alt="TrashPandaPaws" width="200">
</p>

<h1 align="center">TrashPandaPaws C2 — Demo Tour</h1>

<p align="center">
  Comprehensive walkthrough of the Raccoon C2 team server — from beacon generation
  to post-exploitation, Malleable C2 profiles, and live agent management.
</p>

---

## The whole thing, in four figures

All four were captured from a running stack by `tools/capture_figures.sh`:
a C2 with a real beacon checked in from the capture host, the real agent
service, the real safety tiers and the real expected-value gate. Nothing is
mocked up and nothing is a drawing. The campaigns in the second, third and
fourth are ones that actually ran -- their `approvals` rows read
`exploit_known_poc / refused / operator`, and the knock card on screen shows
the arithmetic that produced that number.

Every feature of the team server, one screen at a time:

![C2 tour](screenshots/c2_tour.gif)

And the Automated Attack mode, from the empty form to a refused knock:

![An agent campaign](screenshots/agent_run.gif)

Then reading that campaign back: its path, its findings with a triage, what
the model cost -- and the same three views over a run the service has
already let go of:

![Reading a campaign back](screenshots/agent_views.gif)

And the goals: written before the campaign exists, quoted to it as *yours*
rather than as permission, and read back afterwards with the tasks the
orchestrator dispatched for each — kept apart from the rows you cited,
because one is its account of its own work and the other is your word:

![The goals reaching the campaign](screenshots/agent_goals.gif)

They loop, so they start again on their own. The sections below are the same
screens, still, with the detail the captions cannot carry.

Twenty-six of the 43 stills come out of `tools/capture_figures.sh stills`,
which walks `tools/storyboards/c2_tour.json`, three more out of
`tools/capture_figures.sh views`, which walks
`tools/storyboards/agent_views.json` against a campaign it starts itself,
and one out of `tools/capture_figures.sh graph`, which draws that
campaign's own rows with `tools/campaign_graph.py`. Those thirty are
re-shot whenever the interface changes and are never older than the code.
The other thirteen — `02b`, `02c`, `03`,
`14_profile_verification`, `21`, `30` through `35` and `37` — were taken by
hand, for screens no storyboard reaches (a GitHub Gist delivery, a Mermaid
diagram, the agent drawer mid-campaign, the operator-shell window). They
still show the interface as it looked **before** the 2026-12-01 re-skin:
emoji where the page now draws its own icons, and opaque panels where it is
now glass over the wallpaper. Nothing they say about *behaviour* has
changed, but they do not show the current drawing, and a storyboard step
for each is what would fix it.

---

## Table of Contents

1. [Operator Dashboard](#1-operator-dashboard)
2. [Beacon Generator](#2-beacon-generator)
3. [Agent Interaction & Terminal](#3-agent-interaction--terminal)
4. [File Browser](#4-file-browser)
5. [Process Viewer & AV/EDR Detection](#5-process-viewer--avedr-detection)
6. [Network Analysis (Netstat)](#6-network-analysis-netstat)
7. [Pivot Map](#7-pivot-map)
8. [Malleable C2 Profile Editor](#8-malleable-c2-profile-editor)
9. [Profile Library](#9-profile-library)
10. [Burp Suite Import](#10-burp-suite-import)
11. [Beacon Config & Dynamic Reconfiguration](#11-beacon-config--dynamic-reconfiguration)
12. [Profile Verification](#12-profile-verification)
13. [Impacket & NetExec Integration](#13-impacket--netexec-integration)
14. [Responder & RelayKing](#14-responder--relayking)
15. [SMBLoot (Pure-Python SMB2 Browser)](#15-smbloot-pure-python-smb2-browser)
16. [Loot Vault](#16-loot-vault)
17. [Server Log & Notifications](#17-server-log--notifications)
18. [Full Attack Flow](#18-full-attack-flow)
19. [The Listener Console](#19-the-listener-console)
20. [The Tunnel Console](#20-the-tunnel-console)
21. [Command Reference](#21-command-reference)
22. [Automated Attack — configuring a campaign](#22-automated-attack--configuring-a-campaign)
23. [Automated Attack — watching one run](#23-automated-attack--watching-one-run)
24. [Automated Attack — the approval gate](#24-automated-attack--the-approval-gate)
25. [Automated Attack — the deliverable](#25-automated-attack--the-deliverable)
26. [Automated Attack — reading a campaign back](#26-automated-attack--reading-a-campaign-back)
27. [The gsocket carrier panel](#27-the-gsocket-carrier-panel)

---

## 1. Operator Dashboard

The GUI is served on its own socket, `http://127.0.0.1:8444` by default, and
only on loopback; the beacon socket (`0.0.0.0:8443`) answers beacons and
nothing else. From another machine, forward it first:
`ssh -L 8444:127.0.0.1:8444 <user>@<c2-host>`, then open `http://localhost:8444`.

The page asks for the operator token first. The `Token:` line the server
prints at startup names the file it is kept in (`operator-token` in the data
directory, readable by its owner only); it does not print the token. It is kept in the tab's `sessionStorage`, sent as a header
and never put in a URL; a rejected token is dropped and asked for again.

The main view after login. All connected agents are listed in the left sidebar with real-time status indicators, while the right side provides the command terminal and side panels.

![Dashboard](screenshots/01_dashboard.png)

### Header Bar

The top bar shows the Raccoon C2 logo with a green server status dot, plus quick-access buttons for Beacon Generator, Listeners, Tunnel, Operator Shell, Loot Vault, Server Log, Notifications, and Server Settings. Everything is one click away.

The **Listeners** button (the antenna icon) opens the listener console — a view beside the terminal rather than a dialog over it. Beside it, the header carries one pill per listener with its health dot, and the next due check-in across the fleet. See [section 19](#19-the-listener-console) and [`docs/LISTENERS.md`](LISTENERS.md).

The **Tunnel** button (the plug icon) opens the tunnel console the same way, with one pill of its own left of the listeners': the tunnel server's health, its port and the endpoint count. See [section 20](#20-the-tunnel-console) and [`docs/TUNNEL.md`](TUNNEL.md).

The **Tunnel** panel (the plug icon) holds two objects and keeps them visually apart, because their buttons do not mean the same thing. The tunnel **server** is a supervised process: it takes the endpoints' connections and opens one loopback SOCKS port for each, and stopping it is immediate and drops every endpoint at once — the panel says so, with the count, before it acts. An **endpoint** is one agent's own tunnel, so starting or stopping one queues a task that takes effect at that agent's next check-in; until the agent confirms, the row's button reads `pending until ~HH:MM`. Each row carries the fixed SOCKS port and its RFC 1929 credential, the sessions and bytes each way, whether the tunnel is linked to a fleet agent or unlinked, the crypto path — a tunnel on the pure-Python cipher moves roughly 50–200 KB/s, which is otherwise diagnosed as a network fault — and the reason the endpoint refused to start, if it did.

The **Operator Shell** panel (`>_`) is one terminal onto the operator's own hardware implant, and it is deliberately not a per-agent feature: lateral movement keeps the task-based `shell` command, and this exists for the device that carries the arsenal. It opens nothing on its own. Pressing **Open a shell** raises the channel with a `tunnel start` task, so the view then shows the expected check-in **as a number** — a spinner would invite someone to help it along, and the beacon's interval is never changed to make the wait shorter. When the channel comes up the terminal attaches by itself, and the strip above it carries the host, the user the shell runs as, a `root` marker only when that is what the endpoint reported, the geometry that was actually sent, whether the session is being recorded, and the channel's state. It is a **card in the content column** rather than a modal — the agent list stays visible beside it, though an agent clicked while the card is open draws its console behind the card, so park it with `_` to read that console — and its header carries `_` and `✕`. `✕` ends the session and queues the shutdown, so the strip reads **closing** — not closed — until the agent confirms it at its next check-in; once it has, the card says how long the session lasted and, when it was recorded, where its transcript is. `_` minimises it instead: the card is hidden, a small entry appears under the agent list, and the shell keeps running behind it — holding a worker thread on the team server, the connection to the shell port, a pty on the device and one of that port's four session slots — until it is restored or ended. A reload no longer ends the session, and the card comes back the way it was left, open or parked; what it attaches to is a **new shell**, because the team server's connection to the shell port *is* the shell, so the previous one's directory, variables and processes are gone and the terminal says so in its opening lines. The shell is the endpoint user's own login shell where that is bash or zsh, so their prompt and colours apply, and the terminal's first line says whether history is **off** or only **not guaranteed off** (with the endpoint's reason beside it, where it gave one), and nothing about history when the team server has no row for the channel to read it from. A closed tab does not end it at once either: the claim goes silent, and the channel is retired up to 240 seconds plus one check-in later. A channel this page can see but is not holding — in a second tab, raised from the tunnel panel, or after a reload that could not pick the session back up — offers **Attach** and **End the session** rather than a terminal nobody can type into. The build must carry a tunnel (the generator's "Carry a tunnel" checkbox); without one the view names that as the reason instead of waiting. The terminal's geometry is fixed when the session opens, because the wire sends it once and cannot renegotiate it; it is measured from the room the card has, and a session that attached while the card was hidden keeps the 120×40 fallback and says so. See [`docs/TUNNEL.md`](TUNNEL.md).

### Agent Sidebar (left)

Each agent appears as a card color-coded by status: **green** (online), **yellow** (stale), **red** (offline). Cards display the agent name, `user@hostname`, architecture, and last-seen timestamp. The sidebar auto-refreshes every 3 seconds, so new check-ins appear in real time.

### Agent Header (when selected)

Clicking an agent reveals a detailed header strip:

| Element | What it shows |
|---------|---------------|
| **Name + Arch** | Agent name with architecture tag (e.g. `aarch64`) and OS tag |
| **Identity** | `user@host` with PID and uptime counter |
| **Proxy Status** | Green tag if the agent is routing through a SOCKS proxy |
| **C2 Profile** | Purple tag when a Malleable C2 profile is active, gray for default |

### Action Bar: four groups, sixteen actions

The sixteen things that can be done to the selected host sit in four
group menus rather than in one wrapping row of flat buttons. Every entry
says what it does under its own label and carries a keyboard shortcut
that works; the shortcuts are `Alt` chords, so nothing changes about
typing a command. The agent layer's **Automated Attack** button keeps the
right-hand end of the same bar.

A chord does nothing when no agent is selected, and the page cancels the
browser's own default for it. What it cannot cancel is a chord the browser
never delivers: on Windows and Linux, `Alt` plus a letter is how both
Firefox and Chrome reach their own menu bar, and `Alt+D` is the address
bar in Firefox. Where the browser keeps the chord, the menu entry is still
one click away — the shortcut is an accelerator, never the only route.

| Group | Entry | What it does | Key |
|-------|-------|--------------|-----|
| **Files** | Browse host | Walk the filesystem, download, send to loot | `Alt+F` |
| | Upload a file | Push a file from this machine onto the host | `Alt+U` |
| | Download a path | Pull a file off the host by its path | `Alt+D` |
| **Recon** | whoami | The user the beacon process runs as | `Alt+W` |
| | id | Groups and privileges behind that user | `Alt+I` |
| | sysinfo | Kernel, architecture and release | `Alt+S` |
| | Processes | The process list, security tooling flagged | `Alt+P` |
| | AV / EDR | Which endpoint defences are present | `Alt+E` |
| | Netstat | Connections and listening ports, assessed | `Alt+N` |
| **Lateral** | Pivot map | Beacons, routes and discovered hosts as a graph | `Alt+M` |
| | Impacket | secretsdump, psexec, wmiexec and the rest | `Alt+K` |
| | RDP / VNC | Open a desktop session on a discovered host | `Alt+R` |
| **Beacon** | Beacon config | Sleep, jitter, profile and persistence | `Alt+B` |
| | Loot vault | Everything collected, per beacon | `Alt+L` |
| | Agent log | This beacon's own task log, newest last | `Alt+G` |
| | Command reference | Every beacon verb, with its syntax | `Alt+H` |

---

## 2. Beacon Generator

Generate fully configured, multi-layer obfuscated beacon payloads with encryption, evasion, and C2 profile injection.

![Beacon Generator](screenshots/02_beacon_generator.png)

### Configuration Options

| Option | Description |
|--------|-------------|
| **Transport Protocols** | HTTPS, DNS, SMB, QUIC — mix and match with automatic fallback |
| **Encryption Key** | AES-GCM 256-bit (auto-generated or custom, Base64-encoded) |
| **Beacon Interval** | Check-in frequency in seconds |
| **Jitter** | Randomization percentage (0–100%) |
| **Obfuscation Layers** | Slider from 1 to 6 layers of nested zlib + base64 encoding |
| **Delivery Method** | Inline (copy-paste) or GitHub Gist (auto-delete on first connect) |

### Anti-Analysis Features (baked into every beacon)

Every generated beacon includes built-in evasion that activates before the main loop starts. The beacon checks for sandbox indicators such as VM artifacts and debugger presence, randomizes its own process name, and applies connection jitter with randomized sleep intervals. No operator configuration required — these are always on.

### Transport Protocols

The beacon supports four transport channels that can be enabled independently and combined for resilient C2 communication. Each channel is implemented in pure Python stdlib — no external dependencies.

| Protocol | Port | When to use |
|----------|------|-------------|
| **HTTPS** | 443/8443 | Default. Blends into normal web traffic. Supports Malleable C2 profiles for deep traffic shaping. |
| **DNS** | 53 | Egress-restricted networks. Data exfil over TXT records. Slow but hard to block. |
| **SMB** | 445 | Internal pivoting. Named-pipe communication between beacons or to an internal C2 relay. |
| **QUIC** | 4433 | UDP-based, fragmented datagrams. Bypasses proxies and deep packet inspection that only inspect TCP. |

### Protocol-Specific Configuration

| Protocol | Parameters |
|----------|------------|
| HTTPS | Callback URL (e.g. `https://c2.example.com:8443/api/v1/beacon`) |
| DNS | Domain (`c2.example.com`), Resolver IP (`8.8.8.8`) |
| SMB | Pipe Name (`msrpc_6e2f`), Server IP (parent beacon or C2 relay) |
| QUIC | Server address + port (`c2.example.com:4433`) |

### Channel Fallback & Prioritization

When multiple protocols are enabled, the beacon tries them in the order they were selected. If the primary channel fails, it falls through to the next available one. This happens on every beacon cycle — a channel that was down can be picked up again on the next iteration.

```mermaid
flowchart LR
    BEACON["🦝 Beacon<br/>wakes up"] --> HTTPS{"HTTPS<br/>enabled?"}
    HTTPS -- yes --> TRY_H["POST to<br/>callback URL"]
    TRY_H -- "✔ 200 OK" --> EXEC["Process<br/>tasking"]
    TRY_H -- "✘ timeout" --> DNS

    HTTPS -- no --> DNS{"DNS<br/>enabled?"}
    DNS -- yes --> TRY_D["TXT query to<br/>c2.example.com"]
    TRY_D -- "✔ response" --> EXEC
    TRY_D -- "✘ no answer" --> SMB

    DNS -- no --> SMB{"SMB<br/>enabled?"}
    SMB -- yes --> TRY_S["Open named pipe<br/>on relay host"]
    TRY_S -- "✔ data" --> EXEC
    TRY_S -- "✘ refused" --> QUIC

    SMB -- no --> QUIC{"QUIC<br/>enabled?"}
    QUIC -- yes --> TRY_Q["UDP datagrams<br/>to C2"]
    TRY_Q -- "✔ response" --> EXEC
    TRY_Q -- "✘ no reply" --> FAIL["💤 backoff sleep<br/>+ retry next cycle"]

    QUIC -- no --> FAIL

    style BEACON fill:#c44,stroke:#333,color:#fff
    style EXEC fill:#4a9,stroke:#333,color:#fff
    style FAIL fill:#555,stroke:#333,color:#fff
```

### Example: Mixed-Protocol Scenarios

**Scenario 1 — Internet-facing host (HTTPS + DNS fallback):**

```mermaid
sequenceDiagram
    participant B as 🦝 Beacon
    participant FW as 🔥 Firewall
    participant C2 as 🎯 Team Server

    B->>FW: HTTPS POST /api/v1/beacon
    FW->>C2: ✔ allowed (port 443)
    C2-->>B: tasking (encrypted)
    Note over B: Normal operation via HTTPS

    B->>FW: HTTPS POST /api/v1/beacon
    FW--xB: ✘ blocked (proxy down)
    B->>FW: DNS TXT beacon-id.b.c2.example.com
    FW->>C2: ✔ DNS allowed (port 53)
    C2-->>B: tasking via TXT record
    Note over B: Automatic DNS fallback
```

**Scenario 2 — Internal pivot (SMB between beacons):**

In this setup, only the border beacon has internet access. Interior beacons communicate via SMB named pipes through the compromised network, forming a chain back to the team server.

```mermaid
flowchart LR
    C2["🎯 Team Server<br/>(internet)"] <-->|"HTTPS"| B1["🦝 Beacon 1<br/>DMZ host<br/>(HTTPS + SMB listener)"]
    B1 <-->|"SMB pipe:<br/>msrpc_6e2f"| B2["🦝 Beacon 2<br/>internal host<br/>(SMB only)"]
    B2 <-->|"SMB pipe:<br/>msrpc_6e2f"| B3["🦝 Beacon 3<br/>DC / file server<br/>(SMB only)"]

    style C2 fill:#4a9,stroke:#333,color:#fff
    style B1 fill:#c44,stroke:#333,color:#fff
    style B2 fill:#c44,stroke:#333,color:#fff
    style B3 fill:#c44,stroke:#333,color:#fff
```

**Scenario 3 — Maximum resilience (all four channels):**

Enable all protocols for high-value targets. The beacon cycles through every available channel before sleeping, maximizing the chance of getting tasking through even aggressive network controls.

```mermaid
flowchart TD
    B["🦝 Beacon<br/>all 4 protocols enabled"]
    H["HTTPS<br/>Primary — fast, profiled"]
    D["DNS<br/>Fallback 1 — slow, stealthy"]
    S["SMB<br/>Fallback 2 — internal pivot"]
    Q["QUIC<br/>Fallback 3 — UDP bypass"]
    OK["✔ Got tasking"]
    SLEEP["💤 All failed<br/>backoff + retry"]

    B --> H
    H -->|success| OK
    H -->|fail| D
    D -->|success| OK
    D -->|fail| S
    S -->|success| OK
    S -->|fail| Q
    Q -->|success| OK
    Q -->|fail| SLEEP

    style B fill:#c44,stroke:#333,color:#fff
    style H fill:#47a,stroke:#333,color:#fff
    style D fill:#47a,stroke:#333,color:#fff
    style S fill:#47a,stroke:#333,color:#fff
    style Q fill:#47a,stroke:#333,color:#fff
    style OK fill:#4a9,stroke:#333,color:#fff
    style SLEEP fill:#555,stroke:#333,color:#fff
```

### Protocol Implementation Details

**HTTPS** — Standard `urllib` POST with AES-GCM encrypted JSON body. Supports proxy auto-detection (PAC files, environment variables, manual config). When a Malleable C2 Profile is active, the beacon uses profile-defined URIs, headers, and User-Agent strings to mimic legitimate web traffic (e.g. Azure CDN, Slack API).

**DNS** — Raw DNS queries via `socket` (no `dnspython` needed). The agent ID is Base32-encoded into the subdomain (`<id>.b.c2.example.com`). The team server responds with AES-GCM encrypted TXT records. Bandwidth is limited (~200 bytes per query), so DNS is best suited as a keep-alive or fallback channel.

**SMB** — Full SMB2 protocol stack implemented in pure Python (`socket` + `struct`). The beacon negotiates SMB 2.0/2.1, performs anonymous session setup, connects to `IPC$`, and opens a named pipe (default: `msrpc_6e2f`). Data is exchanged via pipe read/write operations. The pipe name is configurable to blend in with legitimate RPC traffic.

**QUIC** — Lightweight UDP-based transport with QUIC-style framing. Payloads are AES-GCM encrypted, fragmented into 1200-byte datagrams with stream IDs for reassembly. Useful in environments where TCP inspection is heavy but UDP is less scrutinized.

### Pipeline Flow Diagram

The generator includes a collapsible visual pipeline showing how profiles integrate:

![Pipeline Flow](screenshots/03_pipeline_flow.png)

```mermaid
graph TD
    BG["🚀 Beacon Generator<br/>Protocols, key, interval, jitter, obfuscation"]
    PE["🛡 C2 Profile Editor<br/>Syntax highlighting, linter, tutorial"]
    TPL["📄 Template<br/>Azure / CDN preset"]
    BURP["🔍 Burp Import<br/>Paste raw HTTP"]
    MAN["✏ Manual Edit<br/>Write profile"]
    LINT["⚡ Lint & Validate<br/>Syntax, braces, transforms"]
    GEN["🎯 Generate Payload<br/>Multi-layer obfuscation"]
    INL["📋 Inline<br/>curl │ python3"]
    GIST["🔗 GitHub Gist<br/>Private, auto-delete"]

    BG --> PE
    PE --> TPL & BURP & MAN
    TPL & BURP & MAN --> LINT
    LINT --> GEN
    GEN --> INL & GIST

    style BG fill:#c44,stroke:#333,color:#fff
    style PE fill:#47a,stroke:#333,color:#fff
    style LINT fill:#fa0,stroke:#333,color:#000
    style GEN fill:#4a9,stroke:#333,color:#fff
    style INL fill:#4a9,stroke:#333,color:#fff
    style GIST fill:#4a9,stroke:#333,color:#fff
```

### Deobfuscation Chain Viewer

Shows the exact decode pipeline needed to reconstruct the beacon from the obfuscated payload, with platform-specific tabs for Linux, macOS, and Windows. Each tab displays the shell one-liner that reverses the encoding layers.

### GitHub Gist Delivery

![Gist Delivery](screenshots/02b_beacon_gist.png)

The Gist delivery method creates a private GitHub Gist via the `gh` CLI, producing a clean one-liner curl command for target deployment. When the beacon connects for the first time, it automatically deletes the Gist from GitHub, eliminating the payload from the internet.

![Gist Payload](screenshots/02c_gist_payload.png)

---

## 3. Agent Interaction & Terminal

The main terminal area provides a full interactive command interface to the selected agent.

![Terminal](screenshots/04_terminal.png)

### Terminal Features

| Feature | Description |
|---------|-------------|
| **Color-coded output** | Directories appear in blue, IP addresses in cyan, privileged users in red/bold, and errors in red |
| **Command history** | Arrow key navigation (up/down) through previously executed commands |
| **Tab completion** | Autocomplete dropdown with matching commands and path suggestions |
| **Ghost text hints** | Translucent syntax hints appear as you type, showing expected arguments |
| **Task animations** | Spinner animation while waiting for beacon results |
| **Auto-polling** | Results are fetched every 2.5 seconds until the task completes |

### Quick Info (the Recon group)

One-click reconnaissance commands for immediate situational awareness,
each with its own `Alt` chord:

```
$ whoami
hackepeter

$ id
uid=0(root) gid=0(root) groups=0(root)

$ sysinfo
Linux hackepeter 6.1.0-rpi7-rpi-v8 #1 SMP PREEMPT aarch64 GNU/Linux
```

---

## 4. File Browser

Full-featured remote file browser with tree view navigation, file operations, and drag-and-drop upload.

![File Browser](screenshots/05_file_browser.png)

### Layout

The panel is split into two regions. The **tree view** on the left shows a collapsible directory hierarchy with expand/collapse icons for quick navigation. The **directory listing** on the right displays files and folders with metadata columns.

### File Details (per entry)

| Column | Content |
|--------|---------|
| **Name** | File name with color-coded type badge (`code`, `text`, `image`, `archive`, `binary`, `cert`, `database`) |
| **Owner / Group** | UNIX owner and group of the file |
| **Permissions** | Standard UNIX string (e.g. `rwxr-xr-x`) |
| **Modified** | Last modification timestamp |
| **Size** | Human-readable file size |

### File Operations

| Action | Description |
|--------|-------------|
| Navigate | Click folder to browse into it |
| View | View file contents inline (via `cat`) |
| Download | Download file from agent to C2 server |
| Loot | Flag file for exfiltration |
| Upload | Drag-and-drop or button upload to current directory |

### Upload

Pick **Files → Upload a file** (`Alt+U`) or drag files directly onto the drop zone. The operator is prompted for a remote destination path on the target. The file is transferred as base64-encoded task data within the encrypted C2 channel.

---

## 5. Process Viewer & AV/EDR Detection

### Local Process Viewer (Recon → Processes)

Lists all running processes on the agent with automatic AV/EDR product detection. The beacon runs `ps aux` (Linux/macOS) or `tasklist /v` (Windows) and cross-references every process name against a built-in detection database.

![Process Viewer](screenshots/06_procs.png)

### Detection Database (30+ products)

| Category | Products Detected |
|----------|-------------------|
| **EDR** | CrowdStrike Falcon, SentinelOne, Carbon Black, Cortex XDR, Elastic EDR, Cybereason, Cynet, HarfangLab |
| **AV** | Windows Defender, Kaspersky, Bitdefender, Sophos, McAfee/Trellix, ESET, Avast, AVG, F-Secure/WithSecure, Symantec SEP, G DATA, Malwarebytes, Panda/WatchGuard, Trend Micro, Acronis |
| **SIEM/Audit** | Splunk, Sysmon, osquery, Wazuh |
| **Other** | FortiClient, FortiEDR, Check Point, Cylance, Tanium, Rapid7, Qualys, Ivanti |

Detected products are highlighted with severity badges: **HIGH** (red) for EDR solutions that actively block, **MED** (yellow) for products that alert but don't prevent, and **LOW** (green) for monitoring-only tools. The beacon's own PID is also highlighted for easy identification.

### Remote AV/EDR Enumeration (Recon → AV / EDR)

Server-side remote enumeration via Impacket SMB — no beacon interaction needed. This runs from the C2 server directly against a target host.

![AV/EDR Enum](screenshots/07_avedr.png)

### Three Detection Methods

1. **LsarLookupNames** — Unprivileged technique that queries LSA for known AV service accounts. Works without admin rights and leaves minimal forensic artifacts.
2. **Named Pipe Enumeration** — Connects to IPC$ and checks for pipes registered by known AV/EDR products. Also unprivileged, but may trigger network-level alerts.
3. **Service Control Manager** — Queries SCM for AV/EDR service display names and binary paths. Requires local admin or equivalent privileges on the target.

### Input Fields

| Field | Description |
|-------|-------------|
| **Target IP** | Host to enumerate |
| **Domain** | Active Directory domain name |
| **Username** | Account for authentication |
| **Password / Hash** | Cleartext password or NTLM hash |
| **Pass-the-Hash** | Toggle to authenticate with NT hash instead of password |

---

## 6. Network Analysis (Netstat)

Detailed network connection analysis with service identification and attack surface assessment.

![Netstat](screenshots/08_netstat.png)

### Summary Stats

The header row shows four counters at a glance: total connections, listening ports, established connections, and unique remote hosts. This gives an immediate read on the target's network footprint.

### Service Identification

60+ port-to-service mappings are built in, covering:

| Category | Example Ports |
|----------|---------------|
| **Standard Services** | SSH (22), HTTP (80/443), DNS (53), SMB (445), RDP (3389) |
| **Database Services** | MySQL (3306), PostgreSQL (5432), MSSQL (1433), MongoDB (27017), Redis (6379) |
| **Enterprise** | LDAP (389/636), Kerberos (88), WinRM (5985/5986) |
| **Monitoring** | Prometheus (9090), Grafana (3000), Elasticsearch (9200) |

### Suspicious Port Detection

The analyzer flags uncommon high ports, known backdoor ports, and unusual listeners. Connections to unexpected external hosts are highlighted, drawing operator attention to potential exfiltration or unauthorized tunnels.

### Attack Surface Assessment

Identified listeners on high-value ports (e.g. RDP, WinRM, SQL) are tagged as pivot opportunities. The panel also flags potential lateral movement targets based on open management ports on neighboring hosts discovered during `netscan`.

---

## 7. Pivot Map

Interactive HTML5 Canvas network topology visualization showing the relationship between C2, beacons, and discovered hosts.

![Pivot Map](screenshots/09_pivot_map.png)

### Node Types

| Node | Color | Description |
|------|-------|-------------|
| **C2 Server** | Red | Central node, always visible at the center |
| **Beacon Nodes** | Green | Connected agents with hostname labels |
| **Discovered Hosts** | Blue | Hosts found via `netscan` or `arptable` |

### Subnet Grouping

Hosts are automatically grouped into subnet boxes (`10.0.1.0/24`, `192.168.1.0/24`, etc.) with labels showing the subnet CIDR and host count. This makes large networks scannable at a glance.

### Interactive Controls

| Control | Action |
|---------|--------|
| **Click + drag** | Rearrange nodes to preferred positions |
| **Scroll wheel** | Zoom in and out of the topology |
| **Hover** | Tooltip with IP, open ports, banners, OS guess, MAC vendor (from OUI) |
| **Animated paths** | Packet flow animation along C2 ↔ beacon connections |

### Data Sources

The map aggregates data from three sources: agent registration (IP, hostname), `netscan` results (live hosts, open ports, banners), and `arptable` results (MAC vendor, neighbor info). New data points appear automatically as agents report back.

### Legend

A color-coded legend in the corner maps node types and connection status indicators, so the operator can read the topology without memorizing the schema.

---

## 8. Malleable C2 Profile Editor

Full-featured editor for creating and managing Malleable C2 profiles that make beacon traffic mimic legitimate services.

![Profile Editor](screenshots/10_profile_editor.png)

### Editor Features

| Feature | Description |
|---------|-------------|
| **Syntax Highlighting** | Keywords (`set`, `http-get`, `http-post`, `client`, `server`, `metadata`), strings, and comments are color-coded |
| **Line Numbers** | Synced scrolling between line numbers and the code area |
| **Real-Time Linting** | Validates structure, required blocks, and field values — returns errors, warnings, and info messages |

The linter runs before a profile ever reaches a beacon, and says so in
the bar under the editor:

![Profile linter](screenshots/14_profile_lint.png)

### Top Bar Actions

| Button | Function |
|--------|----------|
| Lint | Validate profile syntax and structure |
| Save & Apply | Parse profile and activate server-side |
| Push to Agents | Push active profile to all or selected beacons |
| Import from Burp | Generate profile from raw HTTP traffic |
| Library | Open preset profile library |
| Template | Load annotated starter template |
| Clear | Reset editor |

### Tutorial Sidebar (7 sections)

The collapsible sidebar walks operators through profile creation step by step:

1. **Overview** — What Malleable C2 profiles do and why they matter
2. **Global Options** — `sleeptime`, `jitter`, `useragent`, `host_stage`
3. **http-get / http-post** — URI sets, client/server blocks, and how data flows
4. **Data Transforms** — `base64`, `base64url`, `netbios`, `mask`, `prepend`, `append`
5. **https-certificate** — CN, O, C, validity fields for TLS certificate mimicry
6. **Advanced** — `stage`, `process-inject`, `post-ex` blocks for fine-grained control
7. **Example profiles** — Ready-to-use templates with copy-paste support

### Profile Parsing Engine

The server-side parser extracts globals (sleeptime, jitter, useragent), http-get and http-post blocks with their URI sets, client headers, parameters, and metadata/id/output sub-blocks. Each sub-block contains its transform chain and terminator (header, parameter, or print). The parsed profile is then injected into every generated beacon.

### Example: Slack API Profile

```
set sleeptime "30000";
set jitter    "40";
set useragent "Slackbot 1.0 (+https://api.slack.com/robots)";

https-certificate {
    set CN   "hooks.slack.com";
    set O    "Slack Technologies";
}

http-get {
    set uri "/api/conversations.history /api/channels.info /api/users.list";

    client {
        header "Accept" "application/json";
        header "Accept-Charset" "utf-8";

        metadata {
            base64url;
            prepend "xoxb-";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        header "Strict-Transport-Security" "max-age=31536000";

        output {
            mask;
            base64;
            prepend "{\"ok\":true,\"messages\":[{\"text\":\"";
            append "\"}]}";
            print;
        }
    }
}

http-post {
    set uri "/api/chat.postMessage /api/files.upload";

    client {
        header "Content-Type" "application/json; charset=utf-8";

        id {
            base64url;
            parameter "channel";
        }

        output {
            mask;
            base64;
            print;
        }
    }
}
```

---

## 9. Profile Library

Curated collection of 8 Malleable C2 profiles mimicking legitimate SaaS and CDN traffic.

![Profile Library](screenshots/11_profile_library.png)

| Profile | Mimics | User-Agent | GET URIs | POST URIs | Category |
|---------|--------|------------|----------|-----------|----------|
| **Amazon CDN** | CloudFront edge | `Amazon CloudFront` | `/cdn/dist/`, `/assets/` | `/cdn/upload/` | CDN |
| **Slack Webhook** | Slack API | `Slackbot 1.0` | `/api/conversations.history` | `/api/chat.postMessage` | SaaS |
| **Google APIs** | Google OAuth | `google-api-python-client/2.0` | `/oauth2/v4/token` | `/upload/drive/v3/files` | API |
| **OneDrive Sync** | Microsoft sync | `Microsoft OneDrive` | `/v1.0/me/drive/root` | `/v1.0/me/drive/items` | SaaS |
| **jQuery CDN** | Static assets | `Mozilla/5.0 ...` | `/jquery-3.6.0.min.js` | `/ajax/libs/` | CDN |
| **GitHub API** | GitHub REST v3 | `GitHub-Hookshot/` | `/api/v3/repos/` | `/api/v3/gists` | API |
| **Outlook/O365** | Office 365 | `Microsoft Office/16.0` | `/api/v2.0/me/messages` | `/api/v2.0/me/sendmail` | SaaS |
| **Cloudflare Workers** | Edge compute | `Cloudflare-Workers` | `/cdn-cgi/trace` | `/client/v4/zones/` | CDN |

Each profile ships with realistic HTTP headers matching the mimicked service, proper metadata encoding chains (base64url with service-specific prefixes like `xoxb-` for Slack), response wrapping that matches the service's JSON schema, and TLS certificate parameters for SNI mimicry.

### Search & Filter

The library supports real-time search by profile name and category filter tags: **CDN** (blue), **SaaS** (purple), **API** (green), **Web** (orange).

---

## 10. Burp Suite Import

Generate a Malleable C2 profile directly from captured HTTP traffic in Burp Suite.

![Burp Import](screenshots/12_burp_import.png)

### Workflow

1. Capture a legitimate HTTP request/response in Burp Suite
2. Copy the raw HTTP request and response
3. Paste into the import dialog's two text areas
4. Select where to store beacon metadata, ID, and output:
   > **Header** — blend into an existing header value  
   > **URI Parameter** — append as a query string parameter  
   > **Body** — embed within the request/response body
5. Choose encoding: `base64`, `base64url`, `netbios`, `netbiosu`
6. Click Generate — the profile is created and loaded into the editor

### Use Case

> You observe that the target network allows traffic to `updates.vendor.com`. Capture a legitimate request in Burp, import it, and your beacon traffic becomes indistinguishable from real update checks.

---

## 11. Beacon Config & Dynamic Reconfiguration

Per-agent configuration panel for timing, persistence, C2 profile management, and beacon lifecycle.

![Beacon Config](screenshots/13_beacon_config.png)

### Persistence

7 persistence methods with auto-detection based on target OS:

| Method | OS | Mechanism |
|--------|----|-----------|
| `auto` | Any | Auto-detect best method for OS |
| `registry` | Windows | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| `startup` | Windows | VBScript in Startup folder |
| `schtask` | Windows | Scheduled task at logon |
| `crontab` | Linux/macOS | Crontab entry (`@reboot`) |
| `bashrc` | Linux | Append to `~/.bashrc` |
| `systemd` | Linux | User-level systemd service |

Select a method and click **Install** to deploy. Click **Remove** to clean up all persistence artifacts the beacon created.

### C2 Profile Section

The panel displays two information cards side by side.

**Agent Profile (from beacon telemetry):**

A purple-bordered card showing what the beacon is actively using. It displays the User-Agent string, beacon interval and jitter percentage, GET URIs (blue tags) that the beacon rotates through, POST URIs (orange tags) for result delivery, GET/POST custom headers (green tags), the metadata encoding chain (e.g. `base64url prepend="xoxb-"`), and the beacon ID encoding (e.g. `base64url → parameter channel`).

**Last Beacon HTTP Request (from server-side capture):**

A blue-bordered card showing the actual HTTP request received from this beacon. It displays the request path (e.g. `/api/v1/api/users.list`), User-Agent header, timestamp, and all custom headers. A green confirmation message appears when the profile is actively applied — *"Profile is actively applied — beacon is using C2 profile URI ... instead of default paths"*.

### Dynamic Reconfiguration

Push a new profile to running beacons without redeployment:

1. Select a profile from the library dropdown or open the editor
2. **Push to Agent** — reconfigure this specific beacon
3. **Push to All** — fleet-wide reconfiguration (with confirmation dialog)
4. Beacon receives `reconfig` command on next check-in
5. Beacon immediately switches: URIs, headers, user-agent, timing
6. Next telemetry confirms the new profile is active

### Kill Agent

The red "Kill Agent" button sends a `kill` command that terminates the beacon process on the target. Before exiting, the beacon removes any installed persistence mechanisms and cleans up on-disk artifacts.

---

## 12. Profile Verification

The C2 server captures every beacon HTTP request server-side. This provides proof that the Malleable C2 profile is actively applied — no Wireshark or TLS decryption needed.

### Without Profile (default random evasion)

```
Path:        /beacon.js?_t=1722081234&sid=84721
User-Agent:  Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
Headers:     Accept: application/json, text/plain, */*
             X-Requested-With: XMLHttpRequest
```

### With Slack Profile Active

```
Path:        /api/v1/api/users.list
User-Agent:  Slackbot 1.0 (+https://api.slack.com/robots)
Headers:     Accept: application/json
             Accept-Charset: utf-8
             Accept-Encoding: identity

 ✔ Profile is actively applied — beacon is using C2 profile URI
   /api/v1/api/users.list instead of default paths
```

![Profile Verification](screenshots/14_profile_verification.png)

### How It Works

```mermaid
sequenceDiagram
    participant B as Beacon
    participant C2 as C2 Server

    B->>C2: POST /api/conversations.history<br/>UA: Slackbot 1.0<br/>Auth: xoxb-[metadata]
    Note right of C2: Captures path, UA, headers
    Note right of C2: Stores as _last_request
    Note right of C2: Compares with profile URIs
    Note right of C2: Shows ✔ or ⚠ in GUI
    C2-->>B: {"ok":true,"messages":[...]}
```

---

## 13. Impacket & NetExec Integration

Server-side tool execution — these tools run on the C2 server, not on the beacon. This keeps the agent footprint minimal while giving operators full access to the Impacket and NetExec tool suites.

### Impacket Tools (16 tools)

![Impacket Menu](screenshots/15_impacket.png)

| Tool | Purpose |
|------|---------|
| **PsExec** | Remote command execution via SMB service |
| **WMIExec** | Remote execution via WMI |
| **SMBExec** | Remote execution via SMB shares |
| **AtExec** | Remote execution via Task Scheduler |
| **DcomExec** | Remote execution via DCOM |
| **SecretsDump** | Dump SAM, LSA secrets, cached creds, NTDS.dit |
| **Lsassy** | Extract credentials from LSASS memory |
| **SAMRDump** | Enumerate users via SAMR |
| **LookupSID** | Brute-force SID lookup |
| **Reg.py** | Remote registry operations |
| **GetADUsers** | Enumerate Active Directory users |
| **GetUserSPNs** | Kerberoasting — request TGS for SPNs |
| **GetNPUsers** | AS-REP Roasting — find users without preauth |
| **NTLMRelayx** | NTLM relay attack |
| **SMBServer** | Start SMB share for file transfer |
| **Ticketer** | Forge Kerberos tickets (Golden/Silver) |
| **Custom** | Run any Impacket command |

Each tool prompts for: target IP, domain, username, password/hash.

### RDP and VNC sessions

**Lateral → RDP / VNC** (`Alt+R`) opens a desktop session against a
discovered host from the team server itself — xfreerdp with
Pass-the-Hash, or a VNC viewer. The dialog takes the target, the port,
the domain and either a password or an NTLM hash, and it is the one
place that says which of the two binaries it will run.

![RDP and VNC](screenshots/22_rdp_vnc.png)

### NetExec (NXC) Scans

![NetExec Scans](screenshots/16_nxc.png)

**Subnet Discovery:**

| Scan | Finds |
|------|-------|
| SMB scan | Windows hosts with SMB open |
| RDP scan | RDP-enabled hosts |
| WinRM scan | WinRM-enabled hosts |
| SSH scan | SSH servers |
| MSSQL scan | Database servers |

**Per-Host Enumeration:**

| Module | Description |
|--------|-------------|
| Shares | List SMB shares with access permissions |
| Users | Enumerate local user accounts |
| Sessions | List active logon sessions |
| Password Policy | Dump domain password policy |
| Groups | Enumerate local and domain groups |
| LDAP Users | Enumerate users via LDAP |

---

## 14. Responder & RelayKing

### Responder (LLMNR/NBT-NS/mDNS Poisoner)

![Responder Dialog](screenshots/17_responder.png)

| Setting | Description |
|---------|-------------|
| **Interface** | Network interface to poison on |
| **Mode** | Analyze (passive, observe only) or Poison (active, capture hashes) |
| **WPAD Proxy** | Serve a malicious WPAD file to redirect HTTP traffic |
| **Force WPAD Auth** | Force authentication on WPAD requests |
| **Verbose** | Detailed logging of all poisoned queries |

Responder captures NTLMv1/v2 hashes from poisoned name resolution requests. These hashes can be cracked offline with hashcat or john, or relayed directly using RelayKing.

### RelayKing (NTLM Relay Audit)

![RelayKing Dialog](screenshots/18_relayking.png)

| Setting | Description |
|---------|-------------|
| **Target IP** | Host to relay credentials to |
| **DC IP** | Domain controller for LDAP relay validation |
| **Protocols** | SMB, LDAP, LDAPS, HTTP, HTTPS, MSSQL (checkbox selection) |
| **Audit Mode** | Check relay paths without executing attacks |
| **Port Scan** | Enumerate open relay targets before relaying |
| **NTLMv1 Downgrade** | Attempt to downgrade authentication for easier cracking |
| **Generate Relay List** | Automatically build a target list from network scan |
| **Coerce All** | Trigger authentication from all discovered hosts |
| **Threads** | Concurrent connection count |

RelayKing identifies relay opportunities across the network, mapping which hosts accept relayed credentials and over which protocols.

---

## 15. SMBLoot (Pure-Python SMB2 Browser)

Browse, read, and download files from remote SMB shares — **directly from the beacon**, without loading impacket or any other external package. The entire SMB2 protocol stack (negotiate, NTLM auth, tree connect, create, read, query directory) is implemented in pure Python stdlib.

![SMBLoot](screenshots/21_smbloot.png)

### Why?

Traditional tools like `smbclient.py` or `impacket` require additional packages on the beacon host. In restricted environments (no pip, no outbound downloads, minimal Python install), this is a problem. SMBLoot solves this by implementing SMB2 with only `socket`, `struct`, and `hashlib`.

### Beacon Usage (C2 Terminal)

```
smbloot <server> <user> <pass_or_hash> [domain] <action> [share] [path]
```

**Actions:**

| Action | Description |
|--------|-------------|
| `shares` | List all available shares on the target |
| `ls <share> [path]` | List directory contents |
| `cat <share> <path>` | Read file content (text preview, max 64KB) |
| `get <share> <path>` | Download file (returned as base64 to C2) |
| `tree <share> [path]` | Recursive directory listing (max 3 levels) |

**Examples:**

```bash
# List shares
smbloot 10.0.1.5 Administrator P@ssw0rd shares

# Browse Users share
smbloot 10.0.1.5 Administrator P@ssw0rd ls Users

# Read a file
smbloot 10.0.1.5 Administrator P@ssw0rd cat SYSVOL corp.local/Policies/GPT.INI

# Download a file
smbloot 10.0.1.5 Administrator P@ssw0rd get C$ Windows\System32\config\SAM

# Recursive tree of SYSVOL
smbloot 10.0.1.5 Administrator P@ssw0rd . tree SYSVOL corp.local

# Pass-the-Hash (LM:NT format)
smbloot 10.0.1.5 Administrator aad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 shares

# NT hash only
smbloot 10.0.1.5 Administrator 31d6cfe0d16ae931b73c59d7e0c089c0 CORP shares
```

### Standalone CLI Usage

SMBLoot is also available as a standalone terminal tool (no C2 connection needed):

```bash
python3 smbloot.py <server> <user> <pass_or_hash> [options] <action> [args]
```

**Options:**

| Flag | Description |
|------|-------------|
| `-d`, `--domain` | Domain name (default: `.`) |
| `-p`, `--port` | SMB port (default: 445) |
| `--depth` | Tree recursion depth (default: 3) |

**CLI Examples:**

```bash
# List shares
python3 smbloot.py 10.0.1.5 admin P@ssw0rd shares

# Browse with domain
python3 smbloot.py 10.0.1.5 admin P@ssw0rd -d CORP ls C$ Users\\Public

# Download file to local disk
python3 smbloot.py 10.0.1.5 admin P@ssw0rd get C$ Windows\\win.ini ./win.ini

# Deep tree scan
python3 smbloot.py 10.0.1.5 admin P@ssw0rd --depth 5 tree SYSVOL
```

### GUI Integration

The Impacket tools panel includes a dedicated **"SMBLoot"** section with one-click access to all five actions: **List Shares**, **Browse Share (ls)**, **Tree (recursive)**, **Read File (cat)**, and **Download File (get)**. The GUI reuses the target/user/pass fields from the Impacket panel, plus two additional fields for share name and path.

### Technical Details

| Component | Implementation |
|-----------|---------------|
| SMB2 Negotiate | Dialect 2.0.2 / 2.1 |
| Authentication | NTLMv2 (SPNEGO wrapped) |
| Pass-the-Hash | Direct NT hash injection |
| Share Enumeration | SRVSVC `NetShareEnumAll` via IPC$ named pipe |
| Directory Listing | `QueryDirectory` (FileBothDirectoryInformation) |
| File Read | SMB2 Read with 64KB chunking |
| Dependencies | **None** — stdlib only (`socket`, `struct`, `hashlib`, `hmac`) |

### Limitations

| Constraint | Detail |
|------------|--------|
| No SMB signing | Works against most targets with signing not required |
| No SMB3 encryption | Targets requiring encryption will reject the connection |
| Max file size | 10MB per download |
| Tree recursion | Capped at 2000 entries to prevent timeout |

---

## 16. Loot Vault

Centralized storage for all exfiltrated files across all agents.

![Loot Vault](screenshots/19_loot_vault.png)

### Features

The Loot Vault collects every downloaded and exfiltrated file from all connected agents in one place. Each entry shows the source agent, timestamp, original remote path, and file size. Files are stored in the server's data directory and can be downloaded individually via the download button.

### Exfiltration Methods

| Command | Channel | Description |
|---------|---------|-------------|
| `download <path>` | HTTPS | Download a single file through the primary C2 channel |
| `loot <dir>` | HTTPS | Recursively zip an entire directory and exfiltrate it |
| `exfil <path>` | DNS | Exfiltrate a file via DNS TXT records (for restricted networks where HTTPS is blocked) |

---

## 17. Server Log & Notifications

### Server Log (right-side drawer)

![Server Log](screenshots/20_server_log.png)

The server log is a filterable event stream accessible from the right-side drawer. It auto-polls every 5 seconds.

| Category | Events |
|----------|--------|
| **All** | Everything |
| **Register** | New agent registrations |
| **Reconnect** | Returning agents |
| **Task** | Tasks queued by operator |
| **Dispatch** | Tasks sent to agents |
| **Result** | Task results received |
| **Download** | File downloads completed |
| **Startup** | Server start events |

### Notifications

The bell icon in the header shows an unread count badge. Real-time toast notifications appear for agent connect/disconnect/reconnect, task completion, tool results, and errors. The notification dropdown panel displays each entry with its type, timestamp, and message, plus a "Clear all" button.

### Server Settings

| Section | Content |
|---------|---------|
| **Network** | Listen address, port, SSL status |
| **Security** | Encryption key (reveal/copy), operator token (reveal/copy) |
| **Storage** | Data directory path |
| **Statistics** | Uptime, online/total agents, total tasks dispatched |

---

## 18. Full Attack Flow

```mermaid
sequenceDiagram
    participant Op as Operator
    participant C2 as C2 Server
    participant B as Beacon
    participant T as Target Network

    Note over Op,C2: Phase 1 — Setup
    Op->>C2: Create Malleable C2 Profile (Slack)
    Op->>C2: Save & Apply Profile
    Op->>C2: Generate Beacon (profile baked in)

    Note over C2,B: Phase 2 — Initial Access
    C2-->>B: Beacon deployed on target
    B->>C2: POST /api/conversations.history<br/>UA: Slackbot 1.0<br/>Auth: xoxb-[metadata]
    C2-->>B: {"ok":true,"messages":[{"text":"[tasking]"}]}

    Note over Op,B: Phase 3 — Reconnaissance
    Op->>C2: whoami, sysinfo, procs
    C2-->>B: Queue tasks
    B->>C2: Results (uid=0, Linux 6.1, no EDR)
    Op->>C2: netscan 10.0.1.0/24
    C2-->>B: Queue netscan
    B->>C2: 10.0.1.5:445, 10.0.1.10:3389, 10.0.1.20:22
    Note over Op: Pivot Map updates automatically

    Note over Op,T: Phase 4 — Lateral Movement
    Op->>C2: Impacket SecretsDump → 10.0.1.5
    C2->>T: SMB + DCE/RPC (server-side)
    T-->>C2: SAM hashes, cached creds
    Op->>C2: Impacket PsExec → 10.0.1.10
    C2->>T: Service creation + shell

    Note over Op,B: Phase 5 — Dynamic Reconfiguration
    Op->>C2: Switch profile → Google APIs
    Op->>C2: Push to All Agents
    C2-->>B: reconfig command
    B->>C2: POST /oauth2/v4/token<br/>UA: google-api-python-client/2.0
    Note over B: Beacon now mimics Google traffic

    Note over Op,B: Phase 6 — Exfiltration
    Op->>C2: loot /etc/shadow, download /tmp/dump.zip
    B->>C2: POST /api/chat.postMessage<br/>[encrypted loot data]
    Note over Op: Files appear in Loot Vault
```

---

## 19. The Listener Console

![Listener console](screenshots/25_listener_console.png)

One table for every way a beacon can reach this server: the four
transports that have listeners — `https`, `smb`, `quic`, `dns` — the
gsocket carriers, and as **row zero** this team server's own beacon
socket, which is not a listener and says *built in* instead of offering a
Start that could not work. Its port comes from `--port` at launch.

The columns are the ones an answer actually carries, which is the reason
there are not two more. The first draft of this console had a `Beacons`
column and a `Next check-in` column per listener, and the server records
no transport on an agent — so neither could have been filled. The
check-in countdown went where its data is: the header, for the fleet's
soonest, and each agent's own card.

| Column | What it says |
|---|---|
| Name | What `start` and `stop` act on. `built in` under it marks row zero. |
| Transport | And the value a payload for it has to agree with: a DNS zone, an SMB pipe name, `tls` or `plain` for HTTPS. |
| Bind | Host and port — or, for a gsocket carrier, the implant identity it listens under, because a carrier binds nothing. |
| Health | Four states, each with its word: green serving, yellow alive but not answering its control socket, orange died, grey stopped or unmanaged. A listener with no beacons is normal, so quiet counters are never a fault. |
| State | What the supervisor reports: `running`, `stopped`, `died`, `unmanaged`. |
| Uptime | From the child's own control socket. |
| Counters | Whatever that transport counts. The page does not know which keys a transport has, by design. |
| Origin | `yaml`, `console`, or `launch flag` — which half of the inventory a row came from, and therefore what a restart keeps. |

The line under the table is the selected row's reason, where there is room
for a bind error and the child's own stderr tail: *exited with code 1:
address already in use*. **Restart** is two requests, stop then start:
the route takes exactly those two verbs, and a third would cost more than
it is worth.

The console works with no agent selected and with no agents at all — the
normal state of a server on which somebody is about to create their first
listener.

### Two fields and a listener exists

![New listener](screenshots/26_listener_new.png)

A transport and a port; everything else is folded away. The name is
proposed as `<transport>-<port>` and recomputed until it is edited, the
relay URL is computed from this server's own beacon socket, and an HTTPS
listener can have a self-signed pair minted on the spot — by the team
server, which has the machinery, never by the listener, which may not
hold a secret.

**What this accepts, the next start accepts.** The refusal an operator
reads comes from one `load_listeners` call over `configs/raccoon.yaml`'s
entries, every listener already created, and the new one — the same code
and the same words a startup refusal uses. A duplicate name, a wildcard
bind colliding with a specific one, a relay URL on the port being bound,
a setting the transport does not take: all refused here.

Two buttons, because a listener on a privileged port may need its socket
unit before it can bind: **Create** and **Create and start**, and a start
that fails leaves the listener created and says so.

Created listeners live in `data_dir/listeners.json`, owner-readable only,
and **come back serving** after a restart. `configs/raccoon.yaml` is never
written to — it is half documentation, and a machine rewrite would return
it without a single comment — and a listener in *that* file with
`enabled: true` still binds nothing at boot, exactly as before.

**Payload…** on a row opens the Beacon Generator already configured for
that listener. That is the gap this console was built to close: the
generator asks for a DNS zone and an SMB pipe name, those values lived
only in the YAML, nothing checked that they matched what was running, and
a mismatch showed up as a beacon that never checked in.

---

## 20. The Tunnel Console

![Tunnel console](screenshots/27_tunnel_console.png)

The console beside the terminal for the other half of this server's
reach: the listeners are how a beacon gets **in**, the tunnel is how an
operator gets **out** — a SOCKS proxy and a shell on the implant's
network, carried over Noise.

**One tunnel server per deployment**, categorically: one implant-facing
port, one port table, one key store. So this is not a table of servers.
It is a **server strip** over an **endpoint table**, with the selected
endpoint's card below.

The strip is the one object. It says the state with a word beside the
colour, the address it binds, the SOCKS range, the shell range when there
is one, which crypto path the process got, the uptime, the relay session
count, and **origin** — `yaml` or `console`, which decides what a restart
keeps and where to go to change it. When the deployment opens no shell
port, the strip says so in a band of its own and names
`shell_port_first`, `shell_port_last` and the file they go in.

| Column | What it says |
|---|---|
| Endpoint | The tunnel identity, and the peer address under it. The drop-box's identity wears a crown and is written in gold. |
| State | `connected`, `disconnected`, or `pending start`/`pending stop` with the time the agent is next expected. |
| Host | What the endpoint's own `HELLO` reported, and the account a shell session there would run as. |
| SOCKS | The fixed loopback port for this identity, and how many connections it refused. |
| Shell | The sibling port that carries a terminal — or the reason there is none. |
| Traffic | Bytes in and out, as the server counted them. |
| Sessions | Open SOCKS sessions against the cap. |
| Fleet | The agent above this endpoint, or `unlinked` — which is a supported deployment, not a fault: a drop-box started from a systemd unit has no beacon above it and is started and stopped there. |

The endpoint in the figure is the **drop-box**, and it is crowned. The
drop-box is the endpoint with **no beacon above it** — normally the
operator's own hardware implant, started from
`services/raccoon-tunnel.service`, which is where a drop-box comes from
— and the endpoint is what says so: it announces `standalone` in its
`HELLO`, and the console draws the crown for that and not for `unlinked`,
which is also true of an ordinary host whose beacon has not checked in
yet. That announcement is the whole of what the crown rests on, and it
carries no claim about which unit started the process — nothing does. So
anything running the standalone endpoint is crowned **however it was
launched**: a laptop, or this demo's own endpoint, which
`tools/demo_env.py` builds in process and which is the row in the figure.
The crown claims a deployment and not a board — nothing in the `HELLO`
names the hardware. An endpoint from an image built before the
announcement shows no crown until the image is updated, because it
announced nothing; the full account is in [TUNNEL.md](TUNNEL.md).

A disconnected identity **keeps its row**, because it keeps its port.
Hiding it would make an endpoint that aged out look like one that was
never issued a port.

The card under the table is the selected endpoint in full: the SOCKS
credential, the shell port with its own password — labelled as not the
SOCKS one, because the two sit a few lines apart and pasting the wrong
one is refused with nothing to say why — and the three commands to
attach, in the order they have to be run. It is a card and not a wider
row because of what it holds: a table cell cannot hold a command you
click to select.

**Two controls with two latencies, named apart.** *Start* and *Stop* act
on the server process and are immediate; *Stop* asks first and says how
many endpoints it is about to drop, because that number is what makes
the warning true for this deployment rather than general. *Start
endpoint* and *Stop endpoint* queue a task for that endpoint's agent and
take effect at its **next check-in** — so the row says `pending` with the
expected time, and both controls are refused until the agent reports
back. A stop that silently takes five minutes is the cousin of a start
button that silently does nothing.

### One field and a tunnel server exists

![New tunnel server](screenshots/28_tunnel_new.png)

A port; everything else is folded away with a default — the bind host,
the SOCKS range `19050`–`19099`, the keepalive. Offered when this
deployment has none, because there is only ever one.

**What this accepts, the next start accepts.** One `tunnel_server_config`
call, the same one a startup refusal comes from, and the sentence an
operator reads is that validator's own with the field named. A port
outside 1–65535, a reversed SOCKS range, a keepalive of zero: all refused
here.

Two buttons, because a tunnel server on a privileged port may need
something freeing first: **Create** and **Create and start**, and a start
that fails leaves the server created and says why. It lives in
`data_dir/tunnel-server.json`, owner-readable only, and **comes back
serving** after a restart — *Start* and *Stop* write that answer back, so
a port closed on purpose stays closed.

**No shell port is opened from here, and the form says so before you
press anything.** A shell port is a **root shell on the implant host**:
its absence is the whole switch, so it is turned on by writing
`shell_port_first` and `shell_port_last` into the `c2.tunnel_server`
block of `configs/raccoon.yaml` and restarting the team server. The
console reports it as missing; it does not fix it behind your back. A
hand-edited store that carries one is refused by field name for the same
reason.

---

## 21. Command Reference

![Command reference](screenshots/23_command_reference.png)

### File Operations

| Command | Arguments | Description |
|---------|-----------|-------------|
| `ls` | `<path>` | List directory contents |
| `cat` | `<path>` | Read file contents |
| `pwd` | | Print working directory |
| `cd` | `<path>` | Change directory |
| `cp` | `<src> <dst>` | Copy file |
| `mv` | `<src> <dst>` | Move or rename file |
| `rm` | `<path>` | Remove file or directory |
| `mkdir` | `<path>` | Create directory |
| `chmod` | `<mode> <file>` | Change file permissions |
| `write` | `<path>` | Write text content to file |
| `upload` | `<path>` | Upload file from operator to agent |
| `download` | `<path>` | Download file from agent to C2 |

### Execution

| Command | Arguments | Description |
|---------|-----------|-------------|
| `shell` | `<cmd>` | Execute shell command |

### Reconnaissance

| Command | Arguments | Description |
|---------|-----------|-------------|
| `netscan` | `[subnet]` | Scan /24 subnet: live hosts, open ports, banners |
| `arptable` | | ARP neighbor table with vendor/OS/port info |
| `proxyinfo` | | Show proxy configuration |
| `avenum` | | Enumerate local AV/EDR/SIEM products |

### SMBLoot (Remote Share Access)

| Command | Arguments | Description |
|---------|-----------|-------------|
| `smbloot` | `<server> <user> <pass/hash> [domain] shares` | List available SMB shares |
| `smbloot` | `<server> <user> <pass/hash> [domain] ls <share> [path]` | List directory on share |
| `smbloot` | `<server> <user> <pass/hash> [domain] cat <share> <path>` | Read remote file as text |
| `smbloot` | `<server> <user> <pass/hash> [domain] get <share> <path>` | Download remote file |
| `smbloot` | `<server> <user> <pass/hash> [domain] tree <share> [path]` | Recursive directory listing |

### Exfiltration

| Command | Arguments | Description |
|---------|-----------|-------------|
| `loot` | `<path>` | Zip and exfiltrate directory recursively |
| `exfil` | `<path>` | Exfiltrate file via DNS channel |

### Beacon Control

| Command | Arguments | Description |
|---------|-----------|-------------|
| `sleep` | `<sec> <jitter%>` | Set beacon interval and jitter |
| `persist` | `<method>` | Install persistence (auto/registry/startup/schtask/crontab/bashrc/systemd) |
| `unpersist` | `<method>` | Remove persistence mechanism |
| `kill` | | Terminate beacon and clean up |

### Internal (not user-facing)

| Command | Description |
|---------|-------------|
| `reconfig` | Push new C2 profile config (triggered via GUI) |
| `lsjson` | JSON directory listing (used by File Browser) |

---

## 22. Automated Attack — configuring a campaign

The **Automated Attack** button sits in the agent toolbar. With no agent
service running it is rendered greyed out with the reason in its tooltip —
not hidden, so the feature is discoverable even when it is unavailable.

The form's first choice decides what the rest of it means.

![Mode](screenshots/31_agent_mode.png)

| Mode | Who answers a gated action |
|---|---|
| **Automated Attack** | you, in the drawer, while the terminal stays usable |
| **Full Automated** | the expected-value check, and every decision is logged |

Then the phases. Four are pre-selected; exploitation is deliberately not,
and the wifi phases are greyed out unless a selected beacon reports a
monitor-capable adapter.

![Phases](screenshots/32_agent_phases.png)

These labels are the same strings the model is told — one table in
`software/agent/prompts.py`, compared by a test — so unticking a box
switches off the activity it names.

OpSec last, because it is the one an operator should not be able to miss:

![OpSec](screenshots/33_agent_opsec.png)

`yolo` lifts the scan rate limits **and nothing else**. The eight
irreversible actions stay blocked and the approval gate stays in place in
every profile.

The form also shows the never-permitted list with each entry's reason,
generated from the same table the gate enforces, and refuses to submit
while the scope is empty or a range is malformed — checked locally as a
convenience, and re-checked by the server with the real parser, which is
the authority.

---

## 23. Automated Attack — watching one run

Three regions, each with one job: the agent stream across the full width,
the operator terminal underneath it, and the drawer on the right for the
things that must not scroll away.

![Drawer](screenshots/34_agent_drawer.png)

This is a real run against a Linux beacon in a lab subnet: phase 5 of 5,
score 145, no detections against a budget of 3, six of seven tasks done,
21 findings, 237k of 600k tokens, 23 of 45 minutes.

A stream line opens its full record — the arguments the model chose, the
raw output, and the command that actually ran if the limiter rewrote it.
That last one matters: a request for all 65535 ports is narrowed to nmap's
thousand most common, because at the forced `-T2 --max-rate 50` the full
range cannot finish inside nmap's own limit, and the model is told what ran
rather than what it asked for.

The chain this run went through:

```
phase 3   nmap --top-ports 1000   → 2121 open
          nmap -sV                → vsFTPd 2.3.4
phase 4   lookup_cve              → CVE-2011-2523, CVSS 9.8 CRITICAL
phase 5   exploit_known_poc       → the gate asks
```

The terminal underneath stays yours throughout. What you type goes out at
the next check-in regardless of how long the agent's plan is — an operator
waiting behind an agent is an anti-goal of the design, and an end-to-end
test asserts it with five agent tasks queued ahead of one operator command.

---

## 24. Automated Attack — the approval gate

Phase 5 is exploitation, and exploitation is gated. In **Automated Attack**
the question comes to the drawer:

![Knock card](screenshots/30_agent_knock_card.png)

Two reasons, because the decision is made from them:

| | |
|---|---|
| **Why it asks** | the classifier's reason — "exploitation against a confirmed service version" |
| **Why the numbers say so** | `200 × 0.40 − 33 × 0.30 = +70.1 (threshold 0.0)`, and how many detections have happened so far |

`200` is the value of what the action unlocks. `33` is the risk
coefficient — what it costs the *run* to be noticed once, which is a
different thing from the 100 points a detection costs in the score. The
card says when the model's own success estimate is the only thing lifting
an action over the line.

Deciding happens here; the stream carries one log line. Clicking **Deny**
in this run recorded:

```
id=1  exploit_known_poc  refused  by operator
```

A second request went unanswered, and because the run was configured to
pause rather than decide without its operator, the campaign suspended with
that knock still open for a return. Supervised runs default to pausing for
exactly that reason: in a supervised run the operator is the arbiter, and
stepping away should not quietly promote the expected-value check.

---

## 25. Automated Attack — the deliverable

A campaign ends with something you can hand over. The service panel has a
**Report** button for every campaign, running or finished, and the same
thing is at `GET /api/ai/campaign/<id>/report` as `text/markdown`.

![The service panel](screenshots/35_agent_service_panel.png)

The panel also names the fallback provider chain — the order the agent tries
if the first one cannot serve. The counts above the button come from the
same `/api/ai/status` the form reads.

This is a real report from the run in the figure above — not an example
written for the documentation:

```markdown
# Campaign report — run 1

- **Mode**: Automated Attack
- **Status**: completed, phase 5
- **Authorised scope**: 127.0.0.0/8
- **Phases**: 1, 2, 3, 4, 5
- **OpSec profile**: normal

## Summary

- Findings: **3**
- Tasks: 3 of 3 completed, 0 failed
- Gated actions: 1

## Findings

### 127.0.0.1

- **service** · executed-live — vsftpd 2.3.4 answering on 2121 — a version with a known backdoor

  ```
  2121/tcp open  ftp     vsftpd 2.3.4
  ```

- **vuln** · inferred — CVE-2011-2523 in vsftpd 2.3.4, CVSS 9.8 — read from the banner, not triggered

## Decisions

| Action | Decision | By | EV |
|---|---|---|---|
| `exploit_known_poc` | refused | operator | +110.1 |
```

Three things in it are deliberate.

**Each finding says how it was proven.** `executed-live` means the agent
ran it and saw the result; `inferred` means it read it off a banner and
never triggered it. Without that distinction a vulnerability read from a
version string looks exactly like one that was reproduced — and in this
report the CVE is the second kind, because the operator refused the
exploit.

**The decisions table is not an appendix.** A report listing only what the
agent did would invite the reader to assume it did everything it wanted.
The refusal, with its expected-value arithmetic, is the evidence that it
did not.

**A campaign that found nothing still gets a report**, and says so against
its completed task count. "Nothing was found" and "nothing was looked for"
are different results, and only the task count tells them apart.

---

> **Configuration guide:** [`AGENT.md`](AGENT.md) — providers and capability
> tiers, risk and OpSec profiles with measured numbers, the scope rules that
> surprise people, budgets, what is logged, and the traps worth knowing
> before the first run.

---

## 26. Automated Attack — reading a campaign back

A campaign that has ended used to leave one readable thing behind: the
report. Everything else — which task spent those tokens, what the
evidence behind a finding actually said, whether the fallback provider
served — sat in SQLite, because every `/api/ai/campaign/<id>/…` route
except the report resolves through the campaign manager, and the manager
knows live campaigns only.

Three views read it back from the store instead, so a run that finished
last week answers exactly as the one running now does. They are tabs
beside the stream, and the same three sit in the status panel beside every
campaign, every finished run, and once more under *Across all campaigns*.

A finished run gets the pane too: **Show** on its row in the panel brings
the tab strip back and keeps it — a campaign that ends while being watched
has twelve seconds of grace and then the GUI is the old GUI, but a run the
operator opened deliberately stays until they close it. Pause and Stop
grey out, because on a finished run both could only earn a 404. And when
the service has let go of that run — it holds the last twenty finished
campaigns — the stream and the drawer say so and the three tabs carry on,
because they read the store and the store forgets nothing.

**The rule they are arranged around:** an attribution is drawn where the
store proves it and **named where it does not**. Nothing is placed by
timestamp to stand in for a missing column — a view that guessed would be
read as one that knew.

### The path

![The path view](screenshots/38_agent_path.png)

Run → phase → task → model calls. Every edge says what carries it:
`placed by tasks.phase` under a phase,
`attributed by llm_interactions.caller_context = 'executor:host and
neighbours'` under a task's six calls. The knock hangs off phase 5
because its stored classification names that phase, with the same EV
arithmetic the drawer shows beside it.

And the three dashed **BEACON NOT RECORDED** markers are the point as much
as the tree is. `tasks.beacon_agent_id` exists in the schema and nothing
in the agent writes it, so which beacon a task ran against is not in the
store — the row says so, and the campaign's beacons are shown on the run
node, where the fact actually lives. Below the tree, off the bottom of
this frame, a footer prints each marker's sentence once:

```
not recorded  Which beacon a task ran against is not recorded:
              `tasks.beacon_agent_id` and `tasks.c2_task_id` exist in the
              schema and nothing writes them.
```

Below the phases, *Not attributable to a task* holds what the store
records against the run and nothing narrower: the planning loop's own
seven calls, the findings, the detections. A finding written by
`log_discovery` came from some dispatched task — `findings.source` says
`executor` — but which one is not recorded, so it hangs here rather than
under a guess.

Drawn as a nested list, not on a canvas: it is task names, counts and
sentences, and those want to be selectable and findable with the
browser's own search. The canvas pivot map in section 7 stays this
project's starting point for a real graph.

### The findings

![The findings view](screenshots/39_agent_findings.png)

This one is read from a **finished** campaign, in the side panel, with
its own tab strip and a Refresh — the pane it would otherwise live in was
removed when the run ended.

Grouped by host, phase, type or proof basis; filtered by any of those
plus free text; and exported as CSV or JSON of whatever the filter
currently shows, which is what the button says
(*CSV of these 3*). The `EXECUTED-LIVE` and `INFERRED` chips are the
agent's `proof_basis` on the row rather than inside the disclosure,
because whether something was reproduced or read off a banner is the
first thing to know about it.

The evidence is the output the agent cited, verbatim, with its length
stated. And `CONFIRMED` with *your note* underneath is the operator's own
triage — two nullable columns the agent never reads:

| status | means |
|---|---|
| `confirmed` | reproduced, or accepted as real on the evidence recorded |
| `needs-proof` | plausible and not yet proven; the evidence is not enough |
| `false-positive` | checked, and not real |
| `out-of-scope` | real, and outside what this engagement authorises |
| `reported` | written into the deliverable |

It travels into the Markdown report, beside the proof basis and never
instead of it:

```markdown
- **host** · executed-live · triage: confirmed — Darwin on arm64, unprivileged
  - operator's note: reproduced against the lab FTP; the banner matches CVE-2011-2523
```

Grouping *by phase* is where the honesty costs something visible — pick it
from the **GROUP** box and the buckets become *the planning loop — no
task, no phase* and *written by a task — phase not recorded*, each with
its own sentence. A finding has no phase column, so those are what the
store does carry. The alternative was to read the open task's phase off
the timestamps, which is a guess wearing a number.

### The model

![The model view](screenshots/40_agent_llm.png)

Eighteen calls, 36k tokens against a 500k budget — and the budget's
provenance on the line below it, `runs.config_json.campaign.max_tokens_total`,
the campaign's own setting stored when it started.

*The links that answered* is the one thing a token count cannot say on
its own. The provider and model on an interaction row are whichever link
of the chain served **that turn**, so a run that fell over to a fallback
has its tokens filed under a model the form never showed; this row marks
the primary and marks everything else as "a link further down the chain
answered". *Per task, and per loop* splits the same calls by
`caller_context`, resolved to the task it names.

Then every call, with `no text stored` in its text column — and the box
at the bottom says which absence that is:

```
no text  llm_log_level was not "full" when this call was made, so neither
         the prompt nor the response was written to the store
```

The figure shows the shipped default. With `llm_log_level: "full"` the
same rows carry `prompt + response` and open to the text; a call that
failed before answering reads `prompt, no response (the call failed)` and
shows the provider's error. Three different absences, and an operator who
cannot tell them apart will read the first as the second.

**These three figures come out of a real run.** `tools/capture_figures.sh
views` stands up the C2 with a beacon checked in from the capture host,
the real agent service with `tools/scripted_model.py` as the model, walks
`tools/storyboards/agent_views.json` through the campaign form, waits for
the gate, photographs two tabs, denies the knock, waits for the run to
finish and photographs the third from the panel. What the views show is
read from that run's own SQLite — the tasks, the findings with their
evidence and proof basis, the knock with its arithmetic and the eighteen
model calls are what the campaign actually wrote. The same walk with
captions is the third GIF at the top of this page
(`tools/capture_figures.sh views-gif`).

### The same campaign as a graph

The Path tab draws a tree because it has to be selectable, findable with
the browser's own search, and fit a 560-pixel pane. A figure has none of
those constraints and one thing the tree cannot do: put the **decision**
where it belongs, as a fork — the branch that was taken solid, the one
that was not dashed, and the arithmetic that chose between them beside it.

![One campaign as a graph](screenshots/41_agent_campaign_graph.png)

`tools/campaign_graph.py` draws it from the store, which is the only way a
picture of a campaign is worth anything: give it a database and a run id
and it draws what those rows say. It reads through the same
`software/agent/views.py` the three tabs are built on, so the sentence
under each missing edge is the sentence the operator reads in the
interface, not a second copy of it.

Four things in that figure are worth naming:

| in the picture | and why |
|---|---|
| **Phase 3 is absent** | no task carries it — the model went from 2 straight to 4. An empty phase is not invented to fill the gap. |
| **`refused` is solid red, `approved — not taken` is dashed** | the dashed box is the only thing in the drawing that is not a row in the database, and it says so. Had it gone the other way the same `approvals` row would read `approved`. |
| **`worth it` and `costs it` on separate lines** | `200 × 0.60 − 33 × 0.30 = +110.1` is right and nobody reads it twice. The two halves are different quantities: what the action is worth, and what being noticed costs the *run*. |
| **the order comes from `tasks.phase`, not from clocks** | `runs.phase` is the phase the run had reached; when it moved is journalled nowhere. The graph lays the phases out by the column that records them. |

### The campaign as a canvas

The figure above is a document: portrait, static, fully expanded, drawn
offline by `tools/campaign_graph.py`. The **Graph** tab is the same
campaign as something to move around in — one of seven tabs, `Stream ·
Goals · Graph · Path · Findings · LLM · Service`, in the pane and in the
status panel. The eye in the toolbar — **View** — chooses among them with
a sentence and a thumbnail each, and chooses the arrangement of the
windows and the campaign in the same place.

![The campaign canvas, with two goals on it](screenshots/42_agent_graph.png)

Drag pans, the wheel zooms about the cursor, the three buttons are in,
out and fit-all, and the minimap in the corner has a viewport rectangle
you can drag. The keyboard reaches every card left to right by rank:
Enter opens one, the arrows pan, `+` and `-` zoom, `0` fits.

Where it sits is the point of the arrangement. In the **pane** — the row
above the console, two thirds of the region — the card you open docks to
the right of the canvas rather than underneath it: the world is wider
than it is tall, so a panel below spends the width that is there and
takes the height that is short, and a click on a card used to move
everything you were reading. The console keeps the lower third with the
beacon's own panels beside it. In the **status panel** there is no width
to spend, so the detail stays below the canvas the way it shipped. The
grip between pane and console still drags, and a dragged height wins
over the share.

The **legend is the filter**. Each of the nine edge families is a toggle
that names the column it rests on — `tasks.phase`, `caller_context`,
`approvals.decision`, `goal_citations` — and switching one off greys the
cards nothing then reaches rather than hiding them, because a card that
vanished would read as a card the store does not hold. Clicking a card
fills the panel below with what the store holds about it and the column
it came from; a finding's evidence and a model call's text are fetched
when the card is opened, never carried by the four-second poll.

Two **goals** are on this canvas, and they are the one thing in the
drawing that is not the agent's. A goal is your own sentence, its state
is your verdict, and the rows you cite for it are drawn as the edges
underneath it. Both were written *before* this campaign started — from
the form's own `or read the store:` row, which with no run in hand writes
the engagement's goals — and that order is the point: the campaign's
brief quotes the goals in scope, so a goal that does not exist yet cannot
be named by a task. The one marked *met* has a citation and two tasks
dispatched for it; the open one has a citation and nothing dispatched,
and says so rather than leaving a blank. Nothing derives a goal's state
from the rows and no tool can write it — a green *met* with nothing
behind it is precisely the claim this whole surface refuses to make.

A second kind of edge reaches a goal, and the legend keeps the two apart.
A `cites` edge is yours, written after the fact: *this row is why I say
so*. A `served` edge rests on `tasks.goal_id`, which the orchestrator
wrote the moment it dispatched: *this is what I was working on*. Naming a
goal buys the campaign nothing — the scope, the risk table and the gate
decide exactly as they would with no goal set at all — and the model has
no tool that can answer one.

**This figure comes out of a real run too.**
`tools/capture_figures.sh canvas` stands up its own stack on ports 18910,
18911 and 18912, walks `tools/storyboards/agent_graph.json` through the
campaign form, writes the two goals through the Goals band *before*
starting the run, lets the run finish, cites a finding for one of them,
marks it met and photographs the Graph tab. Its own ports, because the
capture script shuts down by pattern on the ports it was given and a
shared one once shot down a parallel session.

**And the order is the part a still cannot show.**
`tools/capture_figures.sh goals-gif` walks the same campaign as sixteen
captioned screens — the empty Goals band, the two goals going in before
any run exists, the gate asking exactly as it would with no goal set, the
read-back with the dispatched tasks beside the citations, the Path row,
the legend's two switches, and the two cards that say which record is
whose:

![The goals reaching the campaign](screenshots/agent_goals.gif)

The frame where `Cites` is switched off is the one worth waiting for: the
goal two tasks were dispatched for stays lit, and the goal that rests on a
citation alone greys. Two families, because they are two claims.

---

## 27. The gsocket carrier panel

The beacon's fifth transport has no address. `gsocket` reaches the team
server through a `gs-netcat` process on each side that meets its
counterpart on the Global Socket Relay Network — a third-party relay — and
the two find each other by a shared secret rather than by a host and port.
So the 📡 panel, which otherwise lists listeners by what they bind, grows a
row of a different kind.

![The gsocket carrier in the Listeners panel](screenshots/35_gsocket_carrier_panel.png)

*Captured from a running team server with a live carrier and an implant
that had registered through it, by `tools/gsocket_rig.py --serve` and
`tools/capture_gui.py`.*

### What the row says, and why it reads differently

| Column | A listener | A gsocket carrier |
|--------|-----------|-------------------|
| **What identifies it** | bind host and port — `0.0.0.0:445` | the implant's identity — `gsocket for implant gs-pi-01` |
| **Socket** | the one it binds | *no socket of its own* |
| **Key** | never holds the encryption key | never holds it either |
| **Secret** | the listener token, for DNS only | one relay secret **per implant**, from the store |
| **Start / Stop** | the same buttons | the same buttons |

One carrier serves one implant, because the secret is per-implant: a
fleet-wide secret would mean one recovered implant image handed its finder
a dialable path to the beacon socket for every implant on the engagement.
So a fleet of four carriers is four rows.

### What this panel cannot show you

**Which leg an agent actually came in on.** The carrier forwards into the
same beacon socket a listener relays into, so the server records
`last_channel = "http"` for a gsocket check-in exactly as it does for SMB
and QUIC. Only DNS gets a `VIA DNS` tag, because only DNS is answered
somewhere else. An agent reached over the relay network therefore looks, in
the agent list, like any other — which is a property of where the traffic
lands rather than something this panel chose to hide.

**Whether the far end is up.** The row's `running` is about *this* process:
that our end joined the relay and is waiting. `gs-netcat -t` could ask the
relay whether the peer is listening, and `GsocketCarrier.probe()` wraps it,
but nothing calls it from the status path — it re-hashes the binary on
every call, and a panel that did that on each page load would be paying a
multi-megabyte digest for a yes.

### The warm-up cycle, which is not a fault

The implant's carrier is **lazy**: it does not run while another leg is
delivering, so a healthy implant holds no connection to the relay network
at all. It starts on the first check-in cycle that ends with nothing
delivered, and then stays up.

That means the first cycle of an outage reports the leg as failed —
`GSOCKET: its gs-netcat did not come up` — because the latch starts the
carrier *after* the chain has been tried. The leg registers on the cycle
after that. Read as a fault it looks like a broken transport; it is the
price of not holding a relay connection open on a healthy implant, and
[`LISTENERS.md`](LISTENERS.md#the-warm-up-cycle-which-is-not-a-fault) says
so next to the setting that governs it.

### Not in the Beacon Generator

Section 2's generator will refuse this leg with a 400: a generated build is
a single file and the leg needs a `gs-netcat` binary beside it. Five
transports are the hardware implant's; a generated build has four. The
refusal names the hardware implant, so the message is actionable rather
than only negative.

---

> **Operator guide:** [`LISTENERS.md`](LISTENERS.md#the-fifth-transport-gsocket-over-the-gsrn)
> — what the relay network costs, why one secret per implant, how both
> copies of that secret are placed by hand, and what the implant's forward
> exposes.
