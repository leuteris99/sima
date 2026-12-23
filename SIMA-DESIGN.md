# `sima` — Rust CLI & TUI Architecture Specification

> **Status:** Locked Architecture Direction (v1 Blueprint)  
> **Interactive TUI Mockups:** [sima-tui-main.html](docs/tui/sima-tui-main.html), [sima-tui-flows.html](docs/tui/sima-tui-flows.html), [sima-tui-nav.html](docs/tui/sima-tui-nav.html)  
> **Grounded in:** Official Cloudflare Documentation via Cloudflare Docs MCP (`https://docs.mcp.cloudflare.com/mcp`)

---

## 1. Locked Product & Architecture Decisions

| Decision | Choice | Rationale |
|---|---|---|
| **Language** | **Rust** (Edition 2024, single static binary) | Fast startup, memory safety, fearless async concurrency (`tokio`), first-class TUI ecosystem (`ratatui`), zero runtime dependencies. |
| **Interface** | **CLI + Ratatui TUI from Day 1** | Running `sima` with no subcommand opens the full interactive TUI; every TUI action maps 1:1 to a scriptable CLI command with `--json` and `--non-interactive` support. |
| **State Model** | **Hybrid** (Live Cloudflare API + optional `sima.yaml`) | Cloudflare is the authoritative live source of truth for imperative commands; `sima export`, `sima diff`, and `sima apply` enable declarative GitOps & team sync without mandatory lock-in. |
| **Access Protection Default** | **Opt-in (`--access` / `--policy`)** | Creating a resource does **not** attach a Cloudflare Access application/policy unless explicitly requested. Both CLI and TUI display a clear `Public` vs `Access` badge so exposure is always explicit. |
| **SSH Connection Engine** | **Dual-Mode: `russh` (core) + OpenSSH (`--raw` / `ssh-config`)** | `russh` (pure Rust async SSH) powers embedded TUI terminals, dynamic live `-L`/`-R` port forwarding, `HostKeyAlias` verification, and 30s loopback handshake deadlines; `--raw` / `sima ssh-config` delegates to system OpenSSH (`ProxyCommand`) for FIDO2/hardware keys, VS Code Remote-SSH, and `rsync`/`scp`. |
| **Day-One Feature Scope** | **Full scope from Day 1** | Published apps (`ssh`, `tcp`, `http`/`https`, `rdp`, `smb`, `unix`, `bastion`), Private Network CIDR routes + Virtual Networks (WARP-to-Tunnel), opt-in Cloudflare Access (reusable policies, Service Tokens, browser terminals, Access for Infrastructure SSH CA), and multi-profile fleet management. |

---

## 2. Rust Technology Stack & Crate Architecture

### Recommended Crates

| Concern | Crate(s) | Notes |
|---|---|---|
| Async runtime | `tokio` | Drives Cloudflare HTTP calls, `cloudflared` subprocess supervision, `russh` channels, and TUI event loop |
| CLI parsing | `clap` (derive) + `clap_complete` | Subcommands, shell completions, `--json`, `--profile`, `--non-interactive` |
| TUI framework | `ratatui` + `crossterm` | Immediate-mode TUI, split panes, modals, tables, tabs, command palette |
| Embedded terminal (TUI SSH) | `vt100` | Renders remote PTY ANSI output cleanly inside a Ratatui pane alongside the live forwards sidebar |
| Native async SSH | `russh` + `russh-keys` | Pure Rust SSH client: `ssh-agent`, key/password auth, `direct-tcpip` (`-L`), `tcpip-forward` (`-R`), custom `HostKeyAlias` verification |
| Cloudflare REST API v4 | `reqwest` (rustls) + `serde` + `serde_json` | **Prefer a thin, typed internal client over `cloudflare-rs`**: stays lean, supports 2025–2026 Zero Trust endpoints (`destinations[]`, reusable policies, `is_deleted=false`, granular permissions, `teamnet/routes`, SSH CA) immediately, with full pagination and retry/backoff |
| Config & Manifests | `serde_yaml_ng`, `directories` | `~/.config/sima/config.yaml` (`0600`) + project/repo `sima.yaml` manifest |
| Secrets | `keyring` + env overrides | OS Keychain / Secret Service / Credential Manager, falling back cleanly to env vars (`SIMA_CF_API_TOKEN`, `CF_SERVICE_TOKEN_*`) or `0600` config |
| Errors & Diagnostics | `thiserror`, `miette` (or `anyhow`), `tracing` | Typed errors (`LoginRequired`, `PolicyDenied`, `ApiError`, `HostKeyMismatch`) + structured file logging so logs never corrupt TUI rendering |

### Why Dual-Mode SSH (`russh` + OpenSSH) Is Optimal in Rust

1. **Inside the TUI (`russh`):**
   - Opens a local loopback listener (`cloudflared access ssh --hostname <h> --url ssh://127.0.0.1:<ephemeral-port>`).
   - Dials `127.0.0.1:<port>` with an explicit **30s SSH handshake deadline** (loopback TCP `connect()` always succeeds even when the remote origin is offline).
   - Verifies the server host key against the **logical `<hostname>:22`** (never `127.0.0.1:<port>`), keeping `~/.ssh/known_hosts` clean and secure.
   - Multiplexes interactive PTY (`vt100`) **and** live dynamic `-L`/`-R` port forwards over the same SSH connection, letting users add/pause/remove forwards in the TUI sidebar without disconnecting.
2. **Raw CLI & External Ecosystem (System OpenSSH):**
   - `sima connect <res> --raw` (or pressing `R` in TUI to suspend Ratatui cleanly and hand off the terminal) invokes system `ssh` with `-o ProxyCommand="cloudflared access ssh --hostname <h>"` (zero local port allocation!) or `-o HostKeyAlias=<h> -o CheckHostIP=no`.
   - Supports FIDO2/U2F security keys, custom `~/.ssh/config` directives, `ControlMaster`, and `sima ssh-config --write` for `rsync`, `scp`, and VS Code Remote-SSH.

### Workspace / Module Layout

```text
sima/
├── Cargo.toml
├── src/
│   ├── main.rs                  # Entrypoint: dispatch CLI subcommand or launch TUI
│   ├── cli/                     # Clap command definitions & JSON/text formatters
│   ├── config/                  # Profiles (~/.config/sima/config.yaml), keyring, env resolution
│   ├── manifest/                # Hybrid sima.yaml parser, exporter, diff & reconciler
│   ├── cloudflare/              # Typed REST v4 client (tunnels, ingress, dns, access, teamnet, ca)
│   ├── cfaccess/                # ~/.cloudflared JWT scanner, explicit login, org-token bootstrap, loop detection
│   ├── tunnel/                  # cloudflared subprocess wrapper (ssh, tcp, rdp, curl/token), TCP readiness probe
│   ├── ssh/                     # russh engine, known_hosts/HostKeyAlias, live -L/-R forwards, OpenSSH handoff
│   ├── bootstrap/               # Remote cloudflared installers (systemd, Docker, compose, shell)
│   └── tui/                     # Ratatui app state, event loop, views, modals, command palette, theme
└── docs/tui/                    # Interactive HTML TUI design mockups
```

---

## 3. Cloudflare Platform Integration (2025–2026 API Rules)

Grounded directly in Cloudflare's official documentation:

### 3.1 Remotely-Managed Tunnels (`config_src: "cloudflare"`)
- **Create:** `POST /accounts/{acct}/cfd_tunnel` with `{"name": "...", "config_src": "cloudflare"}` → returns both `id` and `token`.
- **List:** `GET /accounts/{acct}/cfd_tunnel?is_deleted=false` (always pass `is_deleted=false` explicitly; paginate all pages; respects May 2026 granular per-tunnel permissions).
- **Ingress config:** `GET` / `PUT /accounts/{acct}/cfd_tunnel/{id}/configurations` — `PUT` replaces the full `config.ingress[]` array and **must** end with `{"service": "http_status:404"}` (max ~1 MB / ~5k–10k routes).
- **Run token:** `GET /accounts/{acct}/cfd_tunnel/{id}/token` → base64 `eyJ...` token for `cloudflared service install` / Docker / multi-host HA replicas.
- **Delete:** `DELETE /accounts/{acct}/cfd_tunnel/{id}` (cleans active connections first if `--force`).
- **Supported ingress protocols:** `ssh://`, `tcp://`, `http://`, `https://`, `rdp://`, `smb://`, `unix:`, `bastion`, `http_status:404` (IPv6 literals bracketed per RFC 3986).

### 3.2 DNS Routing
- Upsert proxied `CNAME` via `POST`/`PUT /zones/{zone_id}/dns_records`: `<hostname> -> <tunnel_id>.cfargotunnel.com` (`proxied: true`; `.fed-cfargotunnel.com` for FedRAMP High).
- **Single-level subdomain warning:** Multi-level subdomains (`a.b.example.com`) require an Advanced Certificate; `sima` warns and defaults to flat names (`<name>.<base_domain>`).
- **Clean teardown:** Deleting a resource or tunnel explicitly removes its managed CNAME to prevent orphaned `1016`/`1033` errors.

### 3.3 Private Networks & Virtual Networks (Day 1)
- **CIDR routes:** `POST`/`GET`/`DELETE /accounts/{acct}/teamnet/routes` (routes e.g. `10.0.0.0/24` through a `cloudflared` tunnel to WARP clients).
- **Virtual networks:** `POST`/`GET`/`DELETE /accounts/{acct}/teamnet/virtual_networks` (isolates overlapping private IP ranges across environments/sites).

### 3.4 Opt-In Cloudflare Access Layer (Day 1)
- **Strict opt-in:** `sima resource add` creates **no** Access App or Policy unless `--access` / `--policy` is specified (or enabled in `sima.yaml` / toggled via `[a]` in TUI).
- **Reusable Policies (required for new apps):** `POST`/`GET`/`PUT`/`DELETE /accounts/{acct}/access/policies` (`decision: "allow" | "non_identity" | "block" | "bypass"`).
- **Self-Hosted Access Applications:** `POST /accounts/{acct}/access/apps` (`type: "self_hosted"`) using modern **`destinations: [{"type": "public", "uri": "<hostname>"}]`** (replaces deprecated `self_hosted_domains`) and attaching reusable policy IDs.
- **Service Tokens:** `POST`/`GET`/`PUT`/`DELETE /accounts/{acct}/access/service_tokens` + `POST .../refresh`; paired with `decision: "non_identity"` (**Service Auth**) policies and passed to `cloudflared` **only via environment variables** (`TUNNEL_SERVICE_TOKEN_ID` / `TUNNEL_SERVICE_TOKEN_SECRET`).
- **Browser-Rendered Terminals (`SSH`/`VNC`/`RDP`):** Opt-in flag `--browser-terminal` with validation guard (Cloudflare only allows `Allow`/`Block` policies on browser-rendered apps — never `Bypass` or `Service Auth`).
- **Access for Infrastructure (WARP + Short-Lived SSH Certs):** Support managing Cloudflare SSH CA (`/access/gateway_ca` / Zero Trust Service Credentials) and infrastructure SSH targets alongside clientless `cloudflared access ssh`.

### 3.5 Least-Privilege API Token Matrix

| Capability | Scope | Required Permission |
|---|---|---|
| Read tunnel health & configs | Account | `Cloudflare Tunnel Read` (or granular per-tunnel read) |
| Tunnel CRUD, ingress, token | Account | `Cloudflare Tunnel Write` / `Cloudflare One Connector: cloudflared Write` |
| DNS CNAMEs | Zone | `DNS Edit` |
| Access Apps & Reusable Policies | Account | `Access: Apps and Policies Read` / `Write` |
| Access Service Tokens | Account | `Access: Service Tokens Write` |
| Private CIDR Routes & VNets | Account | `Cloudflare Tunnel Write` / Zero Trust Network Routes |

---

## 4. Hybrid State Model (`sima.yaml` + Live API)

```yaml
# Shortened example; see sima.example.yaml for the full commented version (zero secrets)
version: 1
profile: prod
base_domain: example.com

policies:
  team-devs:
    decision: allow
    include:
      - email_domain: { domain: example.com }
  ci-bot:
    decision: non_identity
    include:
      - service_token: { token_id: 00000000-0000-0000-0000-000000000000 }

tunnels:
  prod-eu-1:
    resources:
      - name: prod-ssh
        protocol: ssh
        service: ssh://localhost:22
        hostname: prod-ssh.example.com
        access:
          enabled: true
          policies: [team-devs]
          browser_terminal: false
      - name: prod-db
        protocol: tcp
        service: tcp://127.0.0.1:5432
        hostname: prod-db.example.com
        local_port: 15432
        access:
          enabled: true
          policies: [team-devs, ci-bot]
      - name: status-web
        protocol: http
        service: http://localhost:8080
        hostname: status.example.com
        # access omitted -> Public (no Access app/policy created)
    cidr_routes:
      - network: 10.42.0.0/24
        virtual_network: prod-eu
        comment: "EU private VPC"
```

- **Imperative workflow:** Run `sima tunnel create`, `sima resource add`, `sima net route add`, or create inside the TUI → mutates Cloudflare live immediately (pass `--save` to also update local `sima.yaml`).
- **Declarative workflow:** `sima export > sima.yaml` snapshots live Cloudflare state; `sima diff` computes create/update/delete drift; `sima apply [--dry-run]` reconciles idempotently.

---

## 5. TUI Design Specification (Ratatui)

The TUI is designed around **keyboard-first speed** (`vim` + arrow navigation, single-key actions, `/` live filter, `Ctrl+P` command palette) with a calm, high-density layout modeled after `k9s` and `lazygit`.

### 5.1 Shell Layout (Always Visible)
- **Header Bar (1–2 lines):** Brand (`sima`), active profile switcher (`[p] prod · example.com`), Access session indicator (`Org Token 18h` / `Service Mode` / `Logged Out`), live tunnel health count (`4/5 healthy`), and manifest drift indicator (`sima.yaml: 2 drift`).
- **Primary Navigation Tabs (`1`–`5` or `Tab`/`Shift+Tab`):**
  1. **`[1] Resources`** — All published apps (`SSH`, `TCP`, `HTTP`, `RDP`, `SMB`, `Bastion`) across tunnels, with live health dot, exposure badge (`Public` vs `Access`), active local forward port, and right-hand Inspector.
  2. **`[2] Tunnels`** — Remotely-managed tunnels with replica count, edge colos (`FRA`, `AMS`), origin IPs, `cloudflared` versions, attached routes, and `[b] Bootstrap` / `[t] Token` actions.
  3. **`[3] Networks`** — Private Network CIDR routes (`10.x.x.x/24`), Virtual Networks, WARP routing status, and Infrastructure SSH targets.
  4. **`[4] Access`** — Reusable Policies (`Allow`, `Service Auth`, `Block`), protected Access Apps, Service Tokens (with expiry & `[r] Refresh`), and local `~/.cloudflared` auth session controls (`[L] Login`, `[X] Logout`).
  5. **`[5] Manifest`** — Hybrid `sima.yaml` drift viewer (`+ create`, `~ update`, `- remove`) with live `[a] Apply` and `[e] Export` actions.
- **Footer Keybar (1 line):** Context-sensitive shortcuts for the focused pane/tab, plus `[Ctrl+P] Palette` and `[?] Help`.

### 5.2 Core Interactive Workflows & Modals
- **Connect (`Enter`)**:
  - `SSH` → opens the **Active Session View**: embedded `vt100` PTY (`russh`) + collapsible right-hand **Live Forwards & Telemetry Sidebar** (`[+]` add `-L`/`-R` forward live, `[d]` stop forward, `HostKeyAlias` verified badge, colo/latency); press `R` from Resources instead to hand off directly to raw system `ssh`.
  - `TCP` / `RDP` → starts `cloudflared access tcp`/`rdp` on an ephemeral (or configured) `127.0.0.1:<port>`, registers it in the active forwards tray, and copies `127.0.0.1:<port>` to clipboard.
  - `HTTP`/`HTTPS` → opens browser URL (or runs `cloudflared access token` and copies `cf-access-token` header).
- **New Resource Wizard (`n`)**: Multi-field modal (Name, Tunnel, Protocol, Origin Service, Hostname with single-level subdomain check, and **Access toggle — OFF by default**; when toggled ON, reveals Reusable Policy multi-select & Browser Terminal checkbox) with a live preview of exact Cloudflare API operations before confirming.
- **Access Login Modal (`cfaccess`)**: Automatically intercepts `LoginRequiredError` without hanging — shows the `/cdn-cgi/access/...` URL with `[o] Open Browser`, `[c] Copy URL`, `[Esc] Cancel`, then seamlessly resumes the interrupted connect/forward action; detects immediate post-login policy denial loops.
- **Host-Key Verification Modal**: Displays the logical `<hostname>:22` SHA256 fingerprint (never `127.0.0.1:<port>`) with `[s] Save to known_hosts`, `[o] Trust once`, `[Esc] Cancel`.
- **Bootstrap Modal (`b`)**: Tabbed copyable snippets for `systemd` (with `0600` env file), `Docker`, `Docker Compose`, and `macOS/Windows`.
- **Command Palette (`Ctrl+P`)**: Fuzzy search across every resource, tunnel, profile switch, `doctor` check, and manifest action.

---

## 6. CLI Command Reference (1:1 Parity with TUI)

```text
sima                                      # Launch Ratatui TUI
sima init                                 # Interactive setup wizard (profile, token, zone, domain)
sima profile list | use | add | remove
sima doctor [--json]                      # Check cloudflared, API token scopes, Access auth, DNS & tunnels

sima tunnel create <name>
sima tunnel list | info <name> [--json]
sima tunnel token <name>
sima tunnel bootstrap <name> [--format systemd|docker|compose|sh]
sima tunnel delete <name> [--force]

sima resource add <name> --tunnel <t> --service <url> [--hostname <h>]
                         [--access] [--policy <p>...] [--browser-terminal] [--save]
sima resource list | info <name> [--json]
sima resource protect <name> --policy <p>... [--browser-terminal]
sima resource unprotect <name>
sima resource remove <name> [--keep-dns]

sima net route add <cidr> --tunnel <t> [--vnet <name>] [--comment <txt>]
sima net route list | remove <cidr>
sima net vnet list | create <name> | delete <name>

sima access login [resource] | status | logout [--all]
sima access policy list | create | delete
sima access token list | create | refresh <name> | delete <name>
sima access ssh-ca list | generate

sima connect <resource> [--raw] [-L local:host:remote] [-R ...]
sima forward <resource> [--port <local>]
sima exec <resource> -- <cmd...>
sima ssh-config [--write]

sima export [-o sima.yaml]
sima diff [-f sima.yaml]
sima apply [-f sima.yaml] [--dry-run]
```
