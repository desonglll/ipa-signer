# ipa-signer

A standalone macOS command-line utility for re-signing, inspecting, verifying,
and deploying iOS `.ipa` archives.

Built in Go with [Cobra](https://github.com/spf13/cobra), `ipa-signer` compiles
into a single self-contained native Mach-O binary with zero runtime dependencies
outside standard macOS/Xcode system tools.

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Building & Installation](#building--installation)
  - [Native Binary](#native-binary)
  - [Universal Binary (Apple Silicon + Intel)](#universal-binary-apple-silicon--intel)
  - [Installing to PATH](#installing-to-path)
  - [Shell Completion](#shell-completion)
- [Synopsis & Usage](#synopsis--usage)
  - [Global Flags](#global-flags)
  - [sign](#sign)
  - [install](#install)
  - [inspect](#inspect)
  - [verify](#verify)
  - [identities](#identities)
  - [devices](#devices)
- [Environment Variables](#environment-variables)
- [Exit Status](#exit-status)
- [Architecture](#architecture)
- [Development & Testing](#development--testing)

---

## Features

- **Keychain & Ephemeral `.p12` Signing**: Sign with identities already installed
  in macOS Keychain, or pass a `.p12` certificate directly. `.p12` files are
  imported into an isolated temporary keychain together with Xcode-bundled Apple
  WWDR (G3/G6) intermediate certificates, then cleanly destroyed on exit without
  polluting the user's login keychain.
- **Recursive Inside-Out Re-Signing**: Automatically signs nested `.dylib`,
  `.so`, `.framework`, `.appex`, `.xpc`, and Watch `.app` bundles deepest-first
  before signing the main `.app` bundle with resolved entitlements and repacking
  atomically.
- **Metadata Mutation**: Override `CFBundleIdentifier` (automatically syncing
  matching nested extension bundle IDs), `CFBundleDisplayName` (updating both
  `Info.plist` and localized `*.lproj/InfoPlist.strings`),
  `CFBundleShortVersionString`, and `CFBundleVersion`. Optionally strip `PlugIns`
  or `Watch` bundles.
- **Inspection & 8-Point Verification**: Inspect `.ipa`, `.app`, and
  `.mobileprovision` files, or run automated integrity and consistency checks
  (structure, `codesign --verify --deep --strict`, profile presence/expiration,
  bundle ID, team ID, certificate SHA-1, and entitlements).
- **iOS Device Discovery & Deployment**: List connected or Wi-Fi paired devices
  via Xcode `devicectl` (with `libimobiledevice` fallback), pre-check device
  UDIDs against provisioning profiles before signing, and install + launch apps
  in one command.
- **Automation-Friendly**: Every subcommand supports `--json` structured output,
  deterministic exit codes, `NO_COLOR`, and shell completion scripts.

---

## Requirements

- **Operating System**: macOS (Apple Silicon or Intel)
- **System Tools**: `/usr/bin/codesign`, `/usr/bin/security`, `/usr/bin/plutil`,
  `/usr/bin/zip`, `/usr/bin/unzip` (included with macOS)
- **Device Deployment** *(optional, for `devices` / `install` / `sign --install`)*:
  Xcode 15+ (`xcrun devicectl`), or `libimobiledevice` + `ideviceinstaller`
- **Building from Source**: Go 1.22+ (tested on Go 1.27)

---

## Building & Installation

`ipa-signer` is compiled directly into a standalone static Go Mach-O executable
(`CGO_ENABLED=0`)—no interpreter or shared runtime libraries are required on
target machines.

### Native Binary

Build `./ipa-signer` for the current host architecture:

```sh
make build
```

Equivalent raw `go build` invocation:

```sh
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w \
    -X github.com/desonglll/ipa-signer/internal/buildinfo.Version=2.0.0 \
    -X github.com/desonglll/ipa-signer/internal/buildinfo.Commit=$(git rev-parse --short HEAD 2>/dev/null || echo dev) \
    -X github.com/desonglll/ipa-signer/internal/buildinfo.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o ./ipa-signer ./cmd/ipa-signer
```

Build flags explained:

- `CGO_ENABLED=0`: Produces a pure-Go binary with no C dynamic library
  dependencies and enables straightforward cross-architecture builds.
- `-trimpath`: Strips absolute local filesystem paths from compiled debug info
  for reproducible builds.
- `-ldflags "-s -w -X ..."`: Strips symbol/DWARF tables to reduce binary size
  and embeds `Version`, `Commit`, and `BuildDate` metadata (inspectable via
  `ipa-signer version`).

### Universal Binary (Apple Silicon + Intel)

Cross-compile `darwin/arm64` and `darwin/amd64` and merge them with `lipo`:

```sh
make build-universal
```

The universal Mach-O binary is written to `dist/ipa-signer`. Verify architectures
with:

```sh
lipo -info dist/ipa-signer
```

### Installing to PATH

```sh
make install                          # installs to /usr/local/bin/ipa-signer
make install PREFIX="$HOME/.local/bin" # custom installation prefix
```

### Shell Completion

Generate completion scripts via Cobra's built-in `completion` command:

```sh
# Zsh (macOS default)
ipa-signer completion zsh > "${fpath[1]}/_ipa-signer"

# Bash
ipa-signer completion bash > /usr/local/etc/bash_completion.d/ipa-signer

# Fish
ipa-signer completion fish > ~/.config/fish/completions/ipa-signer.fish
```

---

## Synopsis & Usage

```text
ipa-signer [command] [flags]
```

Run `ipa-signer --help` or `ipa-signer <command> --help` for full, grouped
option documentation.

### Global Flags

| Flag | Description |
| --- | --- |
| `--json` | Emit structured JSON output for scripting and CI/CD |
| `--no-color` | Disable ANSI colors (also honored via `NO_COLOR`) |
| `-v, --verbose` | Print verbose progress and per-component signing details |
| `-h, --help` | Display help for any command |
| `--version` | Print short version string |

### `sign`

Re-sign an `.ipa` archive and optionally install and launch it on an iOS device.

```sh
# Re-sign using a macOS Keychain identity
ipa-signer sign app.ipa \
  -s "Apple Distribution: Example Corp (TEAMID)" \
  -p ./adhoc.mobileprovision \
  -o app_signed.ipa

# Re-sign with a .p12 file and deploy + launch on a connected iPhone
export IPA_SIGNER_P12_PASSWORD="secret"
ipa-signer sign app.ipa \
  --p12 ./cert.p12 \
  -p ./dev.mobileprovision \
  --install --launch

# Override bundle ID, display name, version, and target a specific device
ipa-signer sign app.ipa \
  --p12 ./cert.p12 --p12-password-env P12_PWD \
  -p ./dev.mobileprovision \
  -b com.example.beta \
  -n "Example Beta" \
  --app-version 2.1.0 \
  --build-version 20261223 \
  -d "Mike's iPhone" --launch

# Provide per-extension provisioning profiles, or strip PlugIns / Watch bundles
ipa-signer sign app.ipa -s <SHA1> -p main.mobileprovision \
  --extension-profile ShareExt.appex=share.mobileprovision
ipa-signer sign app.ipa -s <SHA1> -p main.mobileprovision \
  --remove-plugins --remove-watch

# Preserve wildcard application-identifier (e.g. TEAM.*) when upgrading an existing
# wildcard-signed app in place without uninstalling it
ipa-signer sign app.ipa --p12 ./cert.p12 -p ./wildcard.mobileprovision \
  --preserve-wildcard-app-id --install
```

### `install`

Alias: `deploy`. Install an already-signed `.ipa` or `.app` bundle onto a
connected or paired iOS device.

```sh
ipa-signer install app_signed.ipa
ipa-signer install app_signed.ipa --launch
ipa-signer install app_signed.ipa -d 00008130-001240E81AE2001C --launch
```

### `inspect`

Inspect an `.ipa`, `.app`, or standalone `.mobileprovision` file.

```sh
ipa-signer inspect app_signed.ipa
ipa-signer inspect app_signed.ipa --show-devices
ipa-signer inspect dev.mobileprovision --show-devices
ipa-signer inspect app_signed.ipa --json
```

### `verify`

Run 8 automated integrity and consistency checks (`bundle_structure`,
`codesign_integrity`, `provisioning_profile`, `profile_expiration`,
`bundle_id_match`, `team_id_match`, `certificate_match`, `entitlements_match`).

```sh
ipa-signer verify app_signed.ipa
ipa-signer verify app_signed.ipa --json
```

### `identities`

Aliases: `certs`, `cert`. List code-signing certificates in macOS Keychain or
inside a `.p12` file.

```sh
ipa-signer identities
ipa-signer identities --all
ipa-signer identities --p12 ./cert.p12
ipa-signer identities --p12 ./cert.p12 --p12-password-env P12_PWD --json
```

### `devices`

Alias: `dev`. List connected/paired iOS devices and optionally check each UDID
against a provisioning profile.

```sh
ipa-signer devices
ipa-signer devices --check-profile ./dev.mobileprovision
ipa-signer devices --all --json
```

---

## Environment Variables

| Variable | Description |
| --- | --- |
| `IPA_SIGNER_P12_PASSWORD` | Default `.p12` password when `--p12-password` and `--p12-password-env` are omitted |
| `NO_COLOR` | Any non-empty value disables ANSI terminal coloring (per [no-color.org](https://no-color.org)) |

---

## Exit Status

| Code | Meaning |
| --- | --- |
| `0` | Success (or all `verify` checks passed) |
| `1` | Command failure, invalid input, or one or more failed `verify` checks |
| `130` | Operation interrupted by signal (`SIGINT` / `SIGTERM`) |

---

## Architecture

`ipa-signer` follows a layered Ports & Adapters architecture so each macOS
subsystem is isolated behind small, testable interfaces:

```text
ipa-signer/
├── Makefile                        # Build, universal lipo packaging, install, test, vet
├── cmd/ipa-signer/main.go          # Entry point (signal context, container wiring, exit code)
└── internal/
    ├── buildinfo/                  # Build-time version/commit/date metadata (-ldflags)
    ├── domain/                     # Pure models, structured typed errors, and port interfaces
    ├── infra/                      # Concrete macOS / Xcode adapters
    │   ├── execx/                  # Context-aware subprocess runner
    │   ├── archive/                # unzip/zip archive extraction and atomic repacking
    │   ├── plistx/                 # Binary/XML Info.plist & InfoPlist.strings editor
    │   ├── provision/              # security cms -D profile parser & X.509 cert inspector
    │   ├── keychain/               # Keychain queries & ephemeral .p12 + WWDR keychain manager
    │   ├── codesign/               # codesign signing, verification, and metadata extraction
    │   └── device/                 # xcrun devicectl (JSON) & libimobiledevice fallback
    ├── service/                    # Use-case orchestration & dependency container
    │   ├── container.go            # Dependency wiring
    │   ├── selector.go             # Identity, device, and profile UDID resolution rules
    │   ├── signer.go               # End-to-end signing + pre-flight device check pipeline
    │   ├── inspector.go            # Metadata inspection and 8-point verification engine
    │   └── deployer.go             # Device discovery, installation, and app launch
    └── cli/                        # Cobra commands, grouped --help, terminal UI, JSON output
```

Extending the tool:

- **Add a subcommand**: Create a file under `internal/cli/` and register it in
  `internal/cli/root.go` under the appropriate command group.
- **Add or swap a backend** (e.g., an alternate device deployment or signing
  backend): Implement the corresponding interface in `internal/domain/ports.go`
  and wire it in `internal/service/container.go`.

---

## Development & Testing

```sh
make fmt              # Format Go sources (gofmt -s)
make vet              # Run static analysis (go vet)
make test             # Run unit and end-to-end signing/verification/deployment tests
make build            # Build native ./ipa-signer binary
make build-universal  # Build arm64 + amd64 universal binary under dist/ipa-signer
make clean            # Remove compiled binaries and dist/
```
