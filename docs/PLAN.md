# cpm implementation plan

## Phase 1

1. Walk PATH in search order. Keep distinct command locations, resolve symbolic links without executing their targets, and report unreadable entries and broken or cyclic links.
2. Classify each command through independent `OwnerDetector` implementations. Match the command or its resolved target against Homebrew keg receipts, Cargo installation manifests, uv tool receipts, npm package `bin` metadata, and OS ownership records. Separate confirmed evidence from ambiguous signals. Show unregistered unmanaged candidates by default and offer `--all` and `--include-system` for diagnostics.
3. Implement `scan`, `list`, `info`, `adopt`, and `untrack`. Select duplicate names by absolute path. Store adoptions as Tracking records with optional user-supplied version and source information. Support structured JSON output and preview all mutations with `--dry-run`.
4. Validate a versioned JSON registry and serialize writers with an advisory lock. Write new registry snapshots to a temporary file, sync them, and rename them into place on the same filesystem. Test manager formats and command behavior using temporary fixtures.

## Phase 2

1. Recognize additional manager receipts, package metadata, and shims where ownership can be verified. Classify recognizable layouts without enough evidence as unknown and document unsupported layouts.
2. Install standalone native executables from a local file or a direct HTTPS asset URL. Require an explicit SHA-256 digest and keep installed files in cpm's private data directory. Provide an operation preview, and leave installer scripts and archives outside this workflow.
3. Upgrade only Managed records with an explicit replacement digest. Support a single command or a local JSON manifest for multiple pinned upgrades. Verify ownership before replacing or deleting an executable. Serialize changes and recover interrupted file and registry transitions with a single pending transaction.
4. Include ownership evidence, PATH rank, link diagnostics, and registration state in `info` and machine-readable output. Run formatting, linting, and the fixture-based test suite.

## Reviewed installer scripts

1. Provide a read-only inspection command that displays the script and its SHA-256. Require that digest and explicit approval at execution time. Preview the interpreter, expected output, and network setting with `--dry-run`.
2. Run the pinned script with a private temporary home under the macOS system sandbox or with Bubblewrap on Linux. Give it a minimal environment and require explicit opt-in for outbound network connections. Check that one declared output resolves inside the working directory and passes the native executable check before publishing it.
3. Record the reviewed script digest, sandbox settings, and output path alongside the executable's fingerprint. A named installer upgrade reuses those settings after script review or explicit approval of a script pin. Validate the output before replacing the existing file in a registry transaction.
4. Match known official URLs to installer profiles. Import only the declared native outputs for uv, Bun, and Starship. Validate all missing outputs before publishing them, and use existing per-file transactions and ownership checks to resume an interrupted import.
5. Run Homebrew, Rustup, and NVM at their standard destinations after a separate interactive approval. Restrict host execution to the supported official URLs, refuse redirects and existing installations, and leave maintenance to the publisher.

## Upstream update checks

1. Expose read-only update checks through `outdated`. Compare the published release from the original GitHub repository with the saved release tag or version for standalone binary assets. Match the platform asset through its recorded filename and require the publisher's SHA-256.
2. Apply eligible binary updates individually through the existing ownership check, checksum verification, and atomic replacement. Recheck the registration if it changed during a download.
3. Compare saved installer checksums during `outdated` and preserve the interactive script review workflow for named upgrades.
4. Accept an exact older stable GitHub release tag through `downgrade`. Reuse the registered asset identity and the binary update transaction for the replacement.

## Package manager launchers

1. Classify launcher ownership using the same evidence as other commands. Store shell function definitions as a separate kind of Tracking record. Detect nvm on disk without evaluating shell code.
2. Build a directed graph from command paths, manager ecosystems, and ownership evidence. A launcher provides an ecosystem. An ecosystem can own a launcher or another tool. Cycles can represent self-management.
3. Check the registry, visible ownership, and known installation directories before removing a manager launcher. Require acknowledgement when dependents exist or inventory coverage is incomplete. Remove only the registered executable.
4. Provide private self-install and self-update commands that reuse the Managed registry and atomic executable publication. Use the official GitHub Releases repository for self-update checks. Build standalone macOS and Linux assets for aarch64 and x86-64 on pushes to `main`, manual dispatches, and version tag pushes. Publish the assets on version tag pushes that match `Cargo.toml`.

## Linux ownership

1. Keep distribution package ownership separate from user-facing package ecosystems. Hide files backed by the distribution's installed records from ordinary scans and show the matching record in `info`.
2. Load installed file lists from dpkg, pacman, APK, Portage, and Slackware. Use the system RPM and XBPS query binaries for their local databases.
3. Match Snap application links and aliases through the local daemon. Match Flatpak launchers to active deployments and query the local Nix daemon for store item registration. Report recognizable layouts with insufficient evidence as unknown.
4. Use the [Meta Package Manager catalog](https://mpm.run/managers/) to identify upstream projects, supported platforms, and shared backends. Add file-level detectors where installed metadata can corroborate ownership. Keep distribution pacman separate from the devkitPro fork and avoid assigning platform-specific meanings to generic command names such as `pkg` or `bin`.
5. Match installed OpenWrt-style opkg and CRUX pkgutils records. Match Conda-format environment receipts across Conda, Mamba, and Micromamba. Use corroborated launcher identity for `provides` edges and mark uncertain launcher identities in removal previews.
