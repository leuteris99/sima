<img src="assets/icon.svg" width="64" height="64" alt="">

# sima

A Rust CLI and Ratatui TUI for managing and connecting to remote resources over **Cloudflare Tunnels** and **Cloudflare Access**.

## Install

On Linux or macOS (x86-64 or ARM64), run:

```bash
curl -fsSL https://raw.githubusercontent.com/leuteris99/sima/main/install.sh | sh
```

This downloads the latest release, verifies its checksum, and installs `sima` to `~/.local/bin` (`/usr/local/bin` when run as root). If [`cloudflared`](https://github.com/cloudflare/cloudflared) is missing, the installer asks whether to install it too, because sima needs it to connect.

Then connect your Cloudflare account and check the setup:

```bash
sima init
sima doctor
```

To upgrade, run the same install command again. It finds the `sima` you already have and upgrades it in place, or tells you it is up to date. Your configuration is kept, and an existing `cloudflared` is left alone.

To change the defaults, set variables on `sh`:

```bash
# Install a specific version, system-wide, without being asked about cloudflared
curl -fsSL https://raw.githubusercontent.com/leuteris99/sima/main/install.sh \
  | sudo env SIMA_VERSION=v0.1.0 SIMA_INSTALL_CLOUDFLARED=yes sh
```

| Variable | Purpose |
|---|---|
| `SIMA_VERSION` | Release to install, including an older one or a reinstall (default: latest) |
| `SIMA_INSTALL_DIR` | Install location (default: where `sima` already is, otherwise as above) |
| `SIMA_INSTALL_CLOUDFLARED` | `yes` or `no`, to skip the question |

To uninstall, delete `sima` from the install location, and `cloudflared` too if the installer added it.

## Tooling & Environment (`mise`)

This project uses [mise-en-place](https://mise.jdx.dev/) (`mise.toml`) to manage the Rust toolchain (`stable` + `rustfmt`, `clippy`), `cloudflared`, project tasks, and local environment variables.

```bash
# Install Rust stable + cloudflared
mise trust
mise install

# Optional: set local environment variables in mise.local.toml (gitignored).
# mise.toml lists the available ones.

# Run checks, lints, and tests
mise run ci

# Launch the interactive TUI
mise run dev

# Or run CLI commands
mise run doctor
cargo run -- --help
```

## Architecture & Design Docs

- [SIMA-DESIGN.md](SIMA-DESIGN.md) — Rust architecture, Cloudflare REST v4 integration, hybrid live + `sima.yaml` state model, opt-in `--access` rules, dual-mode SSH (`russh` + OpenSSH), and TUI spec.
- [sima.example.yaml](sima.example.yaml) — Commented example of the declarative `sima.yaml` manifest. Your own `sima.yaml` is gitignored.
- `docs/tui/` — Interactive HTML TUI mockups (`sima-tui-main.html`, `sima-tui-flows.html`, `sima-tui-nav.html`).

## Releasing

1. Set `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and commit both.
2. Tag the commit and push the tag:

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

The [release workflow](.github/workflows/release.yml) runs the checks, builds every platform, and publishes the binaries with a `SHA256SUMS` file. The tag must match the version in `Cargo.toml`. Run the workflow manually from the Actions tab to test the builds without publishing.
