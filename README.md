# cpm

[日本語版 README](README.ja.md)

cpm (Curl Package Manager) discovers command-line tools on PATH and tracks standalone installs. Use it alongside Homebrew, Cargo, npm, and other package managers to keep a record of tools installed manually or from vendor scripts.

## Install cpm

Build from this checkout with Rust 1.89 or later and the platform's native linker.

```sh
cargo install --path . --locked
cpm --help
```

Cargo installs cpm into its own bin directory (usually `~/.cargo/bin`).

### Add cpm-installed tools to PATH

To run tools installed by cpm by name in your current zsh or Bash session, append cpm's bin directory to PATH.

```sh
export PATH="$PATH:$HOME/.local/share/cpm/bin"
```

If you have set `XDG_DATA_HOME` to an absolute path, use this line instead.

```sh
export PATH="$PATH:$XDG_DATA_HOME/cpm/bin"
```

To keep the setting for future terminals, add the applicable line to your shell's startup file. Use `~/.zshrc` for zsh or your Bash startup file (usually `~/.bashrc`, or `~/.bash_profile` for a login shell). Open a new terminal to load the setting. After installing a tool, run `command -v example` with its actual command name to check which executable the shell will use.

## Discover and track commands

```sh
cpm scan
cpm scan --all
cpm scan --include-system --json
cpm list --unmanaged
cpm info example
cpm adopt example --path /absolute/path/to/example --version 1.2.3 --dry-run
cpm adopt example --path /absolute/path/to/example --version 1.2.3
cpm list --json
cpm untrack example --path /absolute/path/to/example
```

| Classification | Meaning |
| --- | --- |
| `managed` | Evidence confirms an owner, such as a package manager, the operating system, or cpm. |
| `unmanaged_candidate` | The executable resolves and cpm found no supported ownership evidence. Review it before adopting it. |
| `unknown` | The command could not be resolved or has an unverified ownership signal. Broken links and scripts with a missing absolute interpreter path also appear here. |

`scan` and `list --unmanaged` show unregistered unmanaged candidates. `scan --all` also shows managed, registered, and unknown commands, with the detailed PATH warnings. `scan --include-system` adds OS-owned commands to the full results. JSON output includes scan warnings in the `issues` array.

Results follow PATH order, with separate rows for the same command found at different paths. Repeated directories and aliases of the same directory share the first PATH position. `info` shows the resolved target, ownership evidence, and any matching registrations. Specify `--path` to select one location or inspect an executable outside PATH.

`adopt` registers an unmanaged candidate in Tracking mode. It records the path and resolved target along with an optional `--version` and `--source`. cpm does not run the executable to obtain those values. Tracking grants no update or deletion rights. `untrack` removes either kind of registration and leaves the executable in place. An executable left in cpm's bin directory by `untrack` must be handled manually.

### Track package managers and see ownership relationships

Manager launchers such as `brew`, `uv`, `bun`, `rustup`, `mise`, `asdf`, and `pnpm` follow the same evidence rules as any CLI. A Homebrew-owned mise launcher is managed by Homebrew. A manually installed mise launcher can be a candidate. Its self-update feature does not establish an owner. Third-party macOS installer receipts count as external ownership. OS-owned commands stay outside cpm management.

```sh
cpm info brew
cpm info nvm
cpm adopt nvm --dry-run
cpm graph
cpm graph --json
```

For nvm, cpm reads the installed `nvm.sh` definition without sourcing it or inspecting shell startup files. A discovered definition may or may not be loaded in your current shell. A standalone nvm definition can be tracked. Shell functions have no Managed install, upgrade, or uninstall workflow. Arbitrary functions defined in a running shell are outside the current discovery support.

The graph distinguishes command paths from ecosystems. An ecosystem can `own` a command, or appear as a `possible_owner` when evidence is incomplete. A launcher whose identity can be corroborated `provides` its ecosystem. A duplicate command name can have different edges for each path. For example, a mise launcher from the Homebrew `mise` keg can provide the mise ecosystem. Ecosystem nodes group evidence by manager family. In JSON, edge endpoints are zero-based indexes into `nodes`.

## Install, upgrade, and uninstall

`install` accepts a local native executable or a direct HTTPS URL, such as an uncompressed GitHub Release asset. Obtain its SHA-256 checksum from the publisher through a trusted channel. Inspect the source and destination with `--dry-run` before installing. For a local download, you can inspect the file with `file` and compute its checksum using `shasum -a 256` on macOS or `sha256sum` on Linux. Compare the result with the publisher's checksum.

```sh
cpm install ./example --name example --sha256 "$EXAMPLE_V1_SHA256" --version 1.2.3 --dry-run
cpm install ./example --name example --sha256 "$EXAMPLE_V1_SHA256" --version 1.2.3
cpm upgrade example --source ./example-v2 --sha256 "$EXAMPLE_V2_SHA256" --version 2.0.0 --dry-run
cpm upgrade example --source ./example-v2 --sha256 "$EXAMPLE_V2_SHA256" --version 2.0.0
cpm uninstall example --dry-run
cpm uninstall example
```

An install creates a Managed record with the source, checksum, and file identity. Upgrade and uninstall verify the registered path, device and inode, permissions, and checksum before changing the executable. An existing destination is never overwritten during install. cpm refuses to change a registered executable if it detects another possible owner.

### Check for upstream updates

```sh
cpm outdated                 # Check registered commands
cpm outdated example --json  # Inspect one command
cpm upgrade --dry-run        # Preview all eligible binary updates
cpm upgrade                  # Apply eligible binary updates
cpm upgrade example          # Upgrade one command
```

cpm checks the latest stable release for Managed standalone binaries installed from a direct GitHub Releases asset URL. It uses the recorded repository and matches the original asset name, allowing a release version embedded in the filename to change. The latest tag must compare newer, and GitHub must publish the matching asset's SHA-256. cpm verifies the download and the existing executable before replacing it. For an install from `releases/latest/download`, record the installed version with `--version` so cpm can compare versions. Ambiguous assets, prereleases, older releases, and changed checksums for the same version require manual review. [GitHub release asset documentation](https://docs.github.com/en/rest/releases/assets)

For installer registrations, `outdated` compares the current script's SHA-256 with the reviewed installer. An unchanged script may still fetch a newer binary. Run `cpm upgrade example` to review and approve that installer. Bulk `upgrade` handles eligible binary updates. Update checks are on demand.

### Return to an older release

```sh
cpm downgrade example v1.2.3 --dry-run
cpm downgrade example v1.2.3
```

For a Managed standalone GitHub Releases binary, supply the exact tag of an older stable release. cpm checks the registered repository for the matching platform asset, verifies its published SHA-256, and updates the recorded version after replacing the executable. For an install from `releases/latest/download`, the registration needs a numeric version. Releases without a matching asset or digest, installer scripts, and Tracking registrations are outside this workflow. Application data and configuration remain in place. [GitHub release tag API](https://docs.github.com/en/rest/releases/releases#get-a-release-by-tag-name)

### Upgrade from a pinned replacement

Supply the replacement digest with `--sha256`. cpm uses the recorded binary source unless you supply `--source`. To switch from an installer to a binary, provide its source explicitly. Use `cpm upgrade --manifest upgrades.json` to provide multiple binary pins. The manifest is a JSON array with a unique `name` and a `sha256` for each Managed record. An optional `source` overrides the recorded source, and an optional `version` labels the replacement. Relative source paths are resolved against the current working directory.

```json
[
  {
    "name": "example",
    "source": "./example-v2",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "version": "2.0.0"
  }
]
```

Replace the example digest with the publisher's checksum. Each upgrade commits independently. If a later upgrade fails, earlier successful upgrades remain in place.

### Remove a manager without removing its packages

For a cpm-owned manager launcher, preview the affected tools with `cpm uninstall <name> --dry-run`. cpm checks PATH ownership and common installation directories. If the name suggests a manager but the launcher's identity is unverified, the preview identifies the inventory as a precaution. External-manager inventories may miss custom roots and packages outside the visible scope. If dependents are found or the inventory is incomplete, use `--keep-dependents` to acknowledge removing the launcher. cpm removes only its registered executable and retains dependent files and registrations. It does not call an upstream uninstall script or remove a manager's data directory.

### Manage cpm itself

```sh
cpm self install --dry-run
cpm self install
cpm self check
cpm self update --dry-run
cpm self update
cpm self update ./cpm-new --sha256 "$CPM_SHA256" --dry-run
cpm self update ./cpm-new --sha256 "$CPM_SHA256"
```

`self install` copies the running binary into cpm's private bin directory (by default `~/.local/share/cpm/bin/cpm`). Use that path to invoke the managed copy if an earlier PATH entry also provides `cpm`. `self check` checks the latest official stable release. With no source argument, `self update` selects the macOS or Linux binary for the current architecture, verifies GitHub's SHA-256, and updates the managed copy and its version. This requires a published release newer than the registered version. [Official cpm releases](https://github.com/kirameku26/cpm/releases)

The explicit source form accepts a local file or direct HTTPS binary with a SHA-256 pin. Use `--version` with that form to leave a version for later comparisons. Use `cpm uninstall cpm --dry-run` to review which registered executables would remain after removing the managed launcher.

### Install using a website's shell script

On macOS and Linux (x86-64 or arm64), you can start an interactive install with just an HTTPS installer URL.

```sh
cpm install https://example.com/install.sh
```

Sandboxed installers on Linux require the system Bubblewrap package (`bwrap` 0.8 or later) and working unprivileged user namespaces. On Debian or Ubuntu, install Bubblewrap with `sudo apt install bubblewrap`. The installer stops if its sandbox cannot start. [Bubblewrap documentation](https://github.com/containers/bubblewrap#readme)

cpm displays the script and its SHA-256 before asking for approval. Type `yes` to run that copy in a temporary home with outbound network enabled. The script needs a supported sh or Bash shebang. cpm looks for a native executable in standard bin locations such as `bin`, `.local/bin`, `.bun/bin`, and `.deno/bin` in the temporary home. If the script produces multiple executable files, choose the one to import. Use `--dry-run` with the URL to preview this workflow without fetching the script.

#### Official installer URLs

| Tool | Command | Installation |
| --- | --- | --- |
| uv | `cpm install https://astral.sh/uv/install.sh` | Imports `uv` and `uvx` into cpm's bin directory. The official versioned URL is also supported. |
| Bun | `cpm install https://bun.sh/install` | Imports `bun` into cpm's bin directory. |
| Starship | `cpm install https://starship.rs/install.sh` | Imports `starship` into cpm's bin directory. See [Starship's setup guide](https://starship.rs/guide/) to enable the prompt in your shell. |
| Homebrew | `cpm install https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh` | Uses the default prefix on Apple Silicon macOS and x86-64 or arm64 Linux. The installer can request sudo and macOS developer tools. [Homebrew installation requirements](https://docs.brew.sh/Installation) |
| Rustup | `cpm install https://sh.rustup.rs` | Installs the default Rust toolchain under `~/.rustup` and shims under `~/.cargo/bin`. Add `~/.cargo/bin` to PATH. |
| NVM | `cpm install https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh` | Installs NVM under `~/.nvm`. Any official numeric version tag works. Load `nvm.sh` in your shell, then use `nvm install` to choose a Node.js version. |

uv, Bun, and Starship use the sandbox. Use the named `cpm upgrade` command for each imported executable, including `uvx`. Homebrew, Rustup, and NVM use their official installers outside the sandbox and require a terminal. Read the displayed script and destinations, then type `install on host` to approve. cpm checks the standard and configured locations and PATH for existing installations first. Rustup and NVM are started with shell profile edits disabled. Use each publisher's tools for updates and removal of these native installations.

For automation, a custom output path, or independent checksum verification, use the explicit options below. Review the code and the URLs it uses, then pin that exact script digest. `--inspect` also accepts a local file.

```sh
cpm install https://example.com/install.sh --script --inspect
cpm install https://example.com/install.sh --script --name example --sha256 "$INSTALLER_SHA256" \
  --output .local/bin/example --allow-network --dry-run
cpm install https://example.com/install.sh --script --name example --sha256 "$INSTALLER_SHA256" \
  --output .local/bin/example --allow-network --approve-script
```

Replace the URL, command name and digest with the reviewed installer details. Set `--output` to the path the script creates relative to its temporary home. The default is `bin/<name>`, also accessible from the script through `$CPM_INSTALL_DIR`. The shell defaults to `/bin/sh`. Choose `--shell bash` for Bash scripts and use `--script-arg=VALUE` for each argument to the installer.

`--inspect` fetches the script for review. `--dry-run` shows the plan without fetching it. During execution the script receives a temporary home, a minimal environment and system commands. Files outside the sandbox are protected from writes. Add `--allow-network` when the reviewed script needs outbound TCP or UDP connections. If the publisher provides a checksum for the executable, pass it with `--output-sha256` to verify that file independently of the script. The script pin alone covers only the script bytes.

cpm records both digests and keeps only the specified executable. This workflow is for standalone outputs and works with installers that can use the temporary home or an explicit destination. macOS uses its system sandbox. Linux uses Bubblewrap with a temporary home and read-only mounts for system tools, libraries, and public DNS and certificate configuration. Script inspection and direct executable installs do not require Bubblewrap.

### Upgrade a script-installed tool

```sh
cpm upgrade example --dry-run
cpm upgrade example
```

The named upgrade fetches the registered script, displays it for review, and runs those same bytes after you type `yes`. cpm reuses the saved output path, shell, arguments, and network setting. For older records without these settings, it reads the shebang and looks for exactly one native output matching the registered command name in the sandbox bin directories. Specify `--script --output <path>` or `--script --shell bash` if the installer needs a custom path or shell. Use `--script --source <URL>` when the saved URL points to a fixed release and you want a different release.

For automation, review with `cpm upgrade example --script --inspect`, then use `cpm upgrade example --script --sha256 "$INSTALLER_SHA256" --approve-script`. Use `--output-sha256` to verify the produced executable independently. cpm leaves the existing executable in place if the installer fails or produces identical bytes. A cancelled or invalid upgrade also leaves the installed command in place.

## Ownership evidence

| Manager | Evidence checked |
| --- | --- |
| Homebrew | A resolved file in a registered keg, or a binary, wrapper, or app bundle matched to an installed cask receipt. |
| Cargo | Installed bin names in `.crates2.json` or `.crates.toml`, including custom install roots. |
| uv | Entry point names in `uv-receipt.toml` matched to tool environment executables, and uv's `EXTERNALLY-MANAGED` marker in Python installations. |
| npm | Global package `bin` entries matched to the linked file, including scoped packages. |
| pnpm | Global package `bin` metadata matched to a link or a shim with a `cmd-shim-target` marker. |
| Bun | Global package `bin` entries matched to their targets. |
| pipx | App paths in virtual environment receipts. |
| pip | Package `RECORD` paths and SHA-256 hashes in Python user installs and environments next to PATH bin directories. |
| pyenv | Generated shims matched to installed commands and standard CPython commands corroborated by installed version headers. Unverified plugin commands are unknown. |
| mise | Shim symlinks that resolve to a launcher corroborated by an installed mise package record. Unverified shims and direct installs with layout evidence alone are unknown. |
| asdf | Shim declarations corroborated by installed executables in the tool's `bin` directory. |
| nvm | A Node runtime whose version matches its installed header, and npm launchers bundled with that runtime. Other global npm commands are evaluated by the npm detector. |
| rustup | Toolchain component manifests and proxy files sharing identity with the rustup launcher. Unverified standalone launchers and proxies are unknown. |
| Vite+ | Links to the active `vp` launcher corroborated by the installed Vite+ package metadata. |
| VS Code extensions | Extension manifests and matching entries in the installed extensions registry. A matching extension directory without a verified registry entry is unknown. |
| macOS | Known system locations and installer file lists in common third-party install locations, using the system `lsbom` and `pkgutil` utilities. An app bundle identifier is an ownership hint when installer ownership is unverified. |
| APT / dpkg (Debian, Ubuntu) | Installed dpkg file lists. |
| pacman (Arch Linux) | Installed pacman file lists. |
| RPM (Fedora, RHEL, openSUSE) | Local RPM ownership queries in common system locations where `/usr/bin/rpm` is available. |
| APK (Alpine Linux) | The installed package and file database, `/lib/apk/db/installed`. |
| opkg (OpenWrt layout) | Installed entries in `/usr/lib/opkg/status` and the corresponding local `info/*.list` file lists. |
| pkgutils / prt-get (CRUX) | Installed package records and file lists in `/var/lib/pkg/db`. |
| Portage (Gentoo) | File and symlink entries in `/var/db/pkg/*/*/CONTENTS`. |
| XBPS (Void Linux) | Installed file and symlink records from the system `/usr/bin/xbps-query`. |
| pkgtools / slackpkg (Slackware) | Installed package file lists in `/var/lib/pkgtools/packages` or `/var/log/packages`. |
| Snap | Launcher links matched to installed applications and enabled aliases reported by the local snapd socket. |
| Flatpak | Executable files and exported launchers matched to active application deployments in the system or user installation. |
| Nix | Standard `/nix/store` items verified by the local Nix daemon using a system `nix-store` binary. If verification is unavailable, the store layout is an ownership hint. |
| Conda environments | File records in `conda-meta` for linked commands and commands in `bin` or `condabin`. Conda, Mamba, and Micromamba share this environment format. An exact frontend cannot be inferred from a package receipt alone. |

OS-owned commands are hidden by default. Use `--include-system` to see them in `scan`, or query them by name with `info`. A path's location can suggest where to look for corroborating metadata. Local metadata may be missing, stale, or inaccurate. If you use a custom layout, pass the manager's standard directory environment variables where supported. Some manager-specific configuration files, wrappers, and version-specific layouts are outside the detector coverage.

Use `cpm scan --all` for Snap, Flatpak, and Nix ownership evidence on Linux, or `cpm scan --include-system` to also see commands owned by the Linux distribution. These checks use local records and services. Flatpak supports `FLATPAK_SYSTEM_DIR`, `FLATPAK_USER_DIR`, and `XDG_DATA_HOME`. Custom Flatpak installations configured through `installations.d`, custom Nix stores, and standalone wrapper scripts that cannot be matched to a deployment are outside this coverage.

The [Meta Package Manager catalog](https://mpm.run/managers/) is a reference for platforms, projects, and frontends. cpm requires its own file ownership evidence. For example, `pkg` refers to FreeBSD pkg in that catalog, and devkitPro pacman uses a separate installation from the distribution's pacman. cpm currently reads the distribution's pacman database.

## Compatibility and safety

- macOS is the primary platform. The Unix implementation also targets Linux. Managed artifacts are limited to native arm64 and x86-64 Mach-O or 64-bit ELF executables for the running platform. Windows support is planned.
- Discovery checks executable permission bits, paths, and metadata. It never runs discovered executables, sources discovered function definitions, or runs package managers from PATH.
- Script execution requires a matching script SHA-256 and explicit approval. cpm's direct executable workflow accepts native binaries. Standalone binaries must work from the cpm bin directory. App bundles and companion files are outside the install workflow.
- Artifact downloads require HTTPS, including redirects. The 256 MiB size limit applies to both downloads and local files. Checksums verify that the bytes match the supplied digest. Get that digest from a trusted publisher source and review the publisher before running an installed program.
- All mutating commands accept `--dry-run`. Upgrade and downgrade previews may fetch release metadata. Dry runs avoid replacement downloads, execution, and file changes. `--json` is available on all commands. JSON uses normal strings for UTF-8 paths and a `unix_bytes` array when a path contains non-UTF-8 bytes.
- Registry writes are locked and atomic. A pending transaction records enough information to reconcile an interrupted Managed install, upgrade, or uninstall. Reconciliation stops if neither stored file identity matches the current state. Treat the registry and executable directory as cpm-owned data and keep their permissions restricted.
- Updates and removals affect only the executable recorded in the Managed registration. Application preferences, caches, and other files the program creates remain in place.

See [the implementation plan](docs/PLAN.md) for the architecture and development phases.

## Development

The release workflow builds macOS and Linux binaries on pushes to `main` and manual runs. To publish a release, push a tag in the form `vX.Y.Z` that matches the version in `Cargo.toml`. For example, use `v0.1.0` for version `0.1.0`.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Tests use temporary homes and mock package records and executables. The macOS system exclusion test inspects system paths without running the discovered commands.

cpm is released under the [MIT License](LICENSE).
