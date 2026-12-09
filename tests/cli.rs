#[cfg(target_os = "linux")]
use std::ffi::OsString;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct Fixture {
    _temporary: TempDir,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        Self {
            _temporary: temporary,
            home,
        }
    }

    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.home.join(path)
    }

    fn registry(&self) -> PathBuf {
        self.path(".local/share/cpm/registry.json")
    }

    fn installed(&self, name: &str) -> PathBuf {
        self.path(".local/share/cpm/bin").join(name)
    }

    fn write(&self, name: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }

    fn executable(&self, name: impl AsRef<Path>) -> PathBuf {
        let path = self.write(name, b"#!/bin/sh\nexit 97\n");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn link(&self, name: impl AsRef<Path>, target: impl AsRef<Path>) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, &path).unwrap();
        path
    }

    fn command(&self, dirs: &[&str]) -> Command {
        let search_path = std::env::join_paths(dirs.iter().map(|dir| self.path(dir))).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_cpm"));
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", search_path)
            .current_dir(&self.home)
            .arg("--json");
        command
    }

    fn run(&self, dirs: &[&str], args: &[&str]) -> Value {
        success(self.command(dirs).args(args).output().unwrap())
    }

    fn error(&self, dirs: &[&str], args: &[&str], message: &str) {
        failure(self.command(dirs).args(args).output().unwrap(), message);
    }
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn failure(output: Output, message: &str) {
    assert!(
        !output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let value: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(
        value["error"].as_str().unwrap().contains(message),
        "{value}"
    );
}

fn find<'a>(scan: &'a Value, name: &str) -> &'a Value {
    scan["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("Missing {name} in {scan}"))
}

fn assert_owner(scan: &Value, name: &str, owner: &str) {
    let entry = find(scan, name);
    assert_eq!(entry["classification"], "managed", "{entry}");
    assert!(
        entry["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["owner"] == owner && e["confirmed"] == true),
        "{entry}"
    );
}

#[test]
fn discovers_links_candidates_and_phase_one_owners_without_running_commands() {
    let fixture = Fixture::new();
    let marker = fixture.path("invoked");
    for name in ["manual", "brew", "cargo", "uv", "npm"] {
        let fake = fixture.write(
            format!("local/bin/{name}"),
            format!("#!/bin/sh\ntouch {:?}\n", marker),
        );
        fs::set_permissions(fake, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fixture.executable("brew/Cellar/example/2.0/bin/keg-tool");
    fixture.write(
        "brew/Cellar/example/2.0/INSTALL_RECEIPT.json",
        r#"{"homebrew_version":"4.0.0"}"#,
    );
    fixture.link("brew/bin/keg-tool", "../Cellar/example/2.0/bin/keg-tool");
    fixture.executable("brew/Cellar/missing/1.0/bin/no-receipt");
    fixture.link(
        "brew/bin/no-receipt",
        "../Cellar/missing/1.0/bin/no-receipt",
    );

    fixture.executable(".cargo/bin/cargo-tool");
    fixture.write(
        ".cargo/.crates.toml",
        "[v1]\n\"old 1.0.0 (registry+x)\" = [\"cargo-tool\"]\n",
    );
    fixture.executable("custom-cargo/bin/custom-tool");
    fixture.write(
        "custom-cargo/.crates2.json",
        r#"{"installs":{"example 1.0.0 (registry+x)":{"bins":["custom-tool"]}}}"#,
    );

    fixture.executable(".local/share/uv/tools/uv-tool/bin/tool");
    fixture.link(".local/bin/tool", "../share/uv/tools/uv-tool/bin/tool");
    fixture.write(
        ".local/share/uv/tools/uv-tool/uv-receipt.toml",
        format!(
            "[tool]\nentrypoints = [{{ name = \"tool\", install-path = {:?} }}]\n",
            fixture.path(".local/bin/tool")
        ),
    );

    fixture.executable("node/lib/node_modules/@scope/npm-tool/cli.js");
    fixture.write(
        "node/lib/node_modules/@scope/npm-tool/package.json",
        r#"{"name":"@scope/npm-tool","bin":{"node-tool":"./cli.js"}}"#,
    );
    fixture.link(
        "node/bin/node-tool",
        "../lib/node_modules/@scope/npm-tool/cli.js",
    );

    fixture.link("local/bin/hop", "../../links/middle");
    fixture.link("links/middle", "../local/bin/manual");
    fixture.link("local/bin/broken", "missing");
    fixture.link("local/bin/cycle", "cycle-other");
    fixture.link("local/bin/cycle-other", "cycle");
    fixture.link("local/bin/nonexec-link", "plain");
    fixture.write("local/bin/plain", "plain text");
    fixture.link("path-alias", "local/bin");

    let scan = success(
        fixture
            .command(&[
                "local/bin",
                "path-alias",
                "brew/bin",
                ".cargo/bin",
                "custom-cargo/bin",
                ".local/bin",
                "node/bin",
                "missing-path",
            ])
            .env("HOMEBREW_PREFIX", fixture.path("brew"))
            .env("CARGO_INSTALL_ROOT", fixture.path("custom-cargo"))
            .args(["scan", "--all"])
            .output()
            .unwrap(),
    );
    for (name, owner) in [
        ("keg-tool", "homebrew"),
        ("cargo-tool", "cargo"),
        ("custom-tool", "cargo"),
        ("tool", "uv"),
        ("node-tool", "npm"),
    ] {
        assert_owner(&scan, name, owner);
    }
    for name in [
        "cycle",
        "cycle-other",
        "broken",
        "nonexec-link",
        "no-receipt",
    ] {
        assert_eq!(find(&scan, name)["classification"], "unknown");
    }
    assert!(
        find(&scan, "cycle")["diagnostic"]
            .as_str()
            .unwrap()
            .contains("loop")
    );
    assert!(
        find(&scan, "broken")["diagnostic"]
            .as_str()
            .unwrap()
            .contains("Broken")
    );
    assert_eq!(
        find(&scan, "hop")["resolved_path"],
        fixture.path("local/bin/manual").to_str().unwrap()
    );
    assert_eq!(
        find(&scan, "manual")["classification"],
        "unmanaged_candidate"
    );
    assert_eq!(
        scan["commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["name"] == "manual")
            .count(),
        1
    );
    assert_eq!(scan["issues"].as_array().unwrap().len(), 1);
    assert!(!marker.exists());
    assert!(!fixture.registry().exists());
    failure(
        fixture
            .command(&["brew/bin"])
            .env("HOMEBREW_PREFIX", fixture.path("brew"))
            .args(["adopt", "keg-tool"])
            .output()
            .unwrap(),
        "classified as managed",
    );
}

#[test]
fn tracking_keeps_distinct_paths_and_never_changes_an_executable() {
    let fixture = Fixture::new();
    let first = fixture.executable("one/tool");
    let second = fixture.executable("two/tool");
    let paths = ["one", "two"];
    fixture.error(&paths, &["adopt", "tool"], "Multiple executable paths");

    let first_arg = first.to_str().unwrap();
    let second_arg = second.to_str().unwrap();
    let preview = fixture.run(&paths, &["adopt", "tool", "--path", first_arg, "--dry-run"]);
    assert_eq!(preview["status"], "planned");
    assert!(!fixture.registry().exists());
    fixture.run(
        &paths,
        &[
            "adopt",
            "tool",
            "--path",
            first_arg,
            "--version",
            "1.2.3",
            "--source",
            "publisher",
        ],
    );
    let candidates = fixture.run(&paths, &["list", "--unmanaged"]);
    assert_eq!(candidates["commands"].as_array().unwrap().len(), 1);
    assert_eq!(find(&candidates, "tool")["path"], second_arg);

    fixture.run(&paths, &["adopt", "tool", "--path", second_arg]);
    let info = fixture.run(&paths, &["info", "tool"]);
    assert_eq!(info.as_array().unwrap().len(), 2);
    assert_eq!(info[0]["discovery"]["path_index"], 0);
    assert_eq!(info[1]["discovery"]["path_index"], 1);
    assert_eq!(info[0]["registration"]["mode"], "tracking");
    assert_eq!(info[0]["registration"]["version"], "1.2.3");
    assert_eq!(info[0]["registration"]["candidate_source"], "publisher");
    fixture.error(&paths, &["untrack", "tool"], "Multiple registrations");
    fixture.error(
        &paths,
        &["uninstall", "tool", "--path", first_arg],
        "Tracking",
    );
    assert_eq!(
        fixture.run(&paths, &["upgrade", "tool", "--path", first_arg])[0]["status"],
        "skipped"
    );

    fixture.run(
        &paths,
        &["untrack", "tool", "--path", first_arg, "--dry-run"],
    );
    assert_eq!(fixture.run(&paths, &["list"]).as_array().unwrap().len(), 2);
    fixture.run(&paths, &["untrack", "tool", "--path", first_arg]);
    assert!(first.is_file());
    assert!(second.is_file());

    fs::remove_file(&second).unwrap();
    fs::remove_dir(second.parent().unwrap()).unwrap();
    assert!(
        fixture.run(&paths, &["info", "tool", "--path", second_arg])[0]["diagnostic"]
            .as_str()
            .unwrap()
            .contains("Cannot inspect")
    );
    fixture.run(&paths, &["untrack", "tool", "--path", second_arg]);
    assert_eq!(fixture.run(&paths, &["list"]), json!([]));
}

#[test]
#[cfg(target_os = "linux")]
fn serializes_non_utf8_executable_paths() {
    let fixture = Fixture::new();
    let basename = OsString::from_vec(b"tool-\xff".to_vec());
    let path = fixture.executable(Path::new("bin").join(basename));
    let scan = fixture.run(&["bin"], &["scan"]);
    let entry = &scan["commands"][0];
    assert_eq!(
        entry["path"]["unix_bytes"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        255
    );
    let name = entry["name"].as_str().unwrap();
    success(
        fixture
            .command(&["bin"])
            .args(["adopt", name, "--path"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert_eq!(fixture.run(&["bin"], &["list"])[0]["path"], entry["path"]);
}

#[test]
fn verifies_supported_phase_two_layouts_and_marks_unverified_shims() {
    let fixture = Fixture::new();
    fixture.executable(".bun/install/global/node_modules/bun-tool/main.js");
    fixture.write(
        ".bun/install/global/node_modules/bun-tool/package.json",
        r#"{"name":"bun-tool","bin":"main.js"}"#,
    );
    fixture.link(
        ".bun/bin/bun-tool",
        "../install/global/node_modules/bun-tool/main.js",
    );

    let pnpm_target = fixture.executable("pnpm/global/v11/id/node_modules/pkg/command.js");
    fixture.write(
        "pnpm/global/v11/id/node_modules/pkg/package.json",
        r#"{"name":"pkg","bin":{"pnpm-tool":"command.js"}}"#,
    );
    let pnpm_shim = fixture.write(
        "pnpm/bin/pnpm-tool",
        format!("#!/bin/sh\n# cmd-shim-target={}\n", pnpm_target.display()),
    );
    fs::set_permissions(pnpm_shim, fs::Permissions::from_mode(0o755)).unwrap();
    fixture.executable("pnpm/bin/unverified-pnpm");

    let pipx_target = fixture.executable(".local/share/pipx/venvs/app/bin/pipx-tool");
    fixture.write(
        ".local/share/pipx/venvs/app/pipx_metadata.json",
        json!({
            "main_package": { "app_paths": [{"__Path__": pipx_target}] }
        })
        .to_string(),
    );
    fixture.link(".local/bin/pipx-tool", &pipx_target);

    fixture.executable("local/Cellar/mise/1/bin/mise");
    fixture.write(
        "local/Cellar/mise/1/INSTALL_RECEIPT.json",
        r#"{"homebrew_version":"7.0.0"}"#,
    );
    let mise = fixture.link("local/bin/mise", "../Cellar/mise/1/bin/mise");
    fixture.link(".local/share/mise/shims/mise-tool", mise);
    fixture.executable(".local/share/mise/installs/pkg/1/bin/unverified-mise");

    fixture.executable(".asdf/installs/demo/1/bin/asdf-tool");
    let asdf_shim = fixture.write(
        ".asdf/shims/asdf-tool",
        "#!/bin/sh\n# asdf-plugin: demo 1\n",
    );
    fs::set_permissions(asdf_shim, fs::Permissions::from_mode(0o755)).unwrap();

    fixture.executable(".nvm/versions/node/v20.3.1/bin/node");
    fixture.write(".nvm/versions/node/v20.3.1/include/node/node_version.h",
        "#define NODE_MAJOR_VERSION 20\n#define NODE_MINOR_VERSION 3\n#define NODE_PATCH_VERSION 1\n");
    fixture.executable(".nvm/versions/node/v20.3.1/lib/node_modules/npm/bin/npm-cli.js");
    fixture.write(
        ".nvm/versions/node/v20.3.1/lib/node_modules/npm/package.json",
        r#"{"name":"npm","bin":{"npm":"bin/npm-cli.js"}}"#,
    );
    fixture.link(
        ".nvm/versions/node/v20.3.1/bin/npm",
        "../lib/node_modules/npm/bin/npm-cli.js",
    );

    fixture.executable(".rustup/toolchains/stable/bin/rustc");
    fixture.write(
        ".rustup/toolchains/stable/lib/rustlib/manifest-rustc-test",
        "file:bin/rustc\n",
    );

    let scan = success(
        fixture
            .command(&[
                ".bun/bin",
                "pnpm/bin",
                ".local/bin",
                "local/bin",
                ".local/share/mise/shims",
                ".local/share/mise/installs/pkg/1/bin",
                ".asdf/shims",
                ".nvm/versions/node/v20.3.1/bin",
                ".rustup/toolchains/stable/bin",
            ])
            .env("PNPM_HOME", fixture.path("pnpm"))
            .args(["scan", "--all"])
            .output()
            .unwrap(),
    );
    for (name, owner) in [
        ("bun-tool", "bun"),
        ("pnpm-tool", "pnpm"),
        ("pipx-tool", "pipx"),
        ("mise-tool", "mise"),
        ("asdf-tool", "asdf"),
        ("node", "nvm"),
        ("npm", "nvm"),
        ("rustc", "rustup"),
    ] {
        assert_owner(&scan, name, owner);
    }
    for name in ["unverified-pnpm", "unverified-mise"] {
        assert_eq!(find(&scan, name)["classification"], "unknown");
    }
}

fn native_fixture(label: u8) -> [u8; 64] {
    let mut contents = [0; 64];
    if cfg!(target_os = "macos") {
        let cpu: u32 = if cfg!(target_arch = "aarch64") {
            0x0100_000c
        } else {
            0x0100_0007
        };
        contents[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        contents[4..8].copy_from_slice(&cpu.to_le_bytes());
        contents[12] = 2;
    } else {
        contents[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        contents[16] = 2;
        contents[18] = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
        };
        contents[24] = 1;
    }
    contents[63] = label;
    contents
}

fn digest(contents: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(contents.as_ref()))
}

#[test]
fn installs_upgrades_and_uninstalls_only_verified_owned_files() {
    let fixture = Fixture::new();
    let original = native_fixture(1);
    let replacement = native_fixture(2);
    fixture.write("v1", original);
    fixture.write("v2", replacement);
    fixture.executable("external/tool");
    let digest1 = digest(original);
    let digest2 = digest(replacement);
    let bin = [".local/share/cpm/bin", "external"];

    let preview = fixture.run(
        &bin,
        &[
            "install",
            "https://example.invalid/release",
            "--name",
            "tool",
            "--sha256",
            &digest1,
            "--dry-run",
        ],
    );
    assert_eq!(preview["artifact"]["source"]["kind"], "https");
    assert_eq!(preview["status"], "planned");
    assert!(!fixture.path(".local").exists());

    fixture.error(
        &bin,
        &["install", "v1", "--name", "tool", "--sha256", &digest2],
        "SHA-256 mismatch",
    );
    assert!(!fixture.installed("tool").exists());
    fixture.run(
        &bin,
        &[
            "install",
            "v1",
            "--name",
            "tool",
            "--sha256",
            &digest1,
            "--version",
            "1",
        ],
    );
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), original);
    assert_owner(&fixture.run(&bin, &["scan", "--all"]), "tool", "cpm");

    let preview = fixture.run(
        &bin,
        &[
            "upgrade",
            "tool",
            "--source",
            "v2",
            "--sha256",
            &digest2,
            "--version",
            "2",
            "--dry-run",
        ],
    );
    assert_eq!(preview[0]["status"], "planned");
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), original);
    fixture.run(
        &bin,
        &[
            "upgrade",
            "tool",
            "--source",
            "v2",
            "--sha256",
            &digest2,
            "--version",
            "2",
        ],
    );
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), replacement);
    assert_eq!(fixture.run(&bin, &["list"])[0]["version"], "2");

    fixture.run(&bin, &["uninstall", "tool", "--dry-run"]);
    assert!(fixture.installed("tool").exists());
    fixture.run(&bin, &["uninstall", "tool"]);
    assert!(!fixture.installed("tool").exists());
    assert!(fixture.path("external/tool").exists());
    assert!(!fixture.path(".local/share/cpm/pending.json").exists());
    assert_eq!(fixture.run(&bin, &["list"]), json!([]));
}

#[test]
fn refuses_install_scripts_destination_symlinks_and_tampered_files() {
    let fixture = Fixture::new();
    let script = b"#!/bin/sh\nexit 0\n";
    fixture.write("script", script);
    let contents = native_fixture(1);
    let pin = digest(contents);
    fixture.write("artifact", contents);
    fixture.error(
        &[],
        &[
            "install",
            "script",
            "--name",
            "tool",
            "--sha256",
            &digest(script),
        ],
        "standalone native executable",
    );

    fixture.link(".local/share/cpm/bin/tool", fixture.path("script"));
    fixture.error(
        &[],
        &["install", "artifact", "--name", "tool", "--sha256", &pin],
        "Refusing to replace",
    );
    assert_eq!(fs::read(fixture.path("script")).unwrap(), script);
    fs::remove_file(fixture.installed("tool")).unwrap();

    fixture.run(
        &[],
        &["install", "artifact", "--name", "tool", "--sha256", &pin],
    );
    let receipt = fixture.write(
        ".local/share/cpm/.crates2.json",
        r#"{"installs":{"example 1.0.0 (registry+x)":{"bins":["tool"]}}}"#,
    );
    failure(
        fixture
            .command(&[])
            .env("CARGO_INSTALL_ROOT", fixture.path(".local/share/cpm"))
            .args(["uninstall", "tool"])
            .output()
            .unwrap(),
        "because cargo reported",
    );
    fs::remove_file(receipt).unwrap();
    fs::write(fixture.installed("tool"), "locally changed").unwrap();
    fixture.error(&[], &["uninstall", "tool"], "contents changed");
    fixture.error(
        &[],
        &["upgrade", "tool", "--sha256", &pin],
        "contents changed",
    );
    fixture.run(&[], &["untrack", "tool"]);
    assert_eq!(
        fs::read(fixture.installed("tool")).unwrap(),
        b"locally changed"
    );
    fixture.error(&[], &["uninstall", "tool"], "No registration");
}

#[test]
fn applies_explicit_bulk_upgrade_pins_and_preserves_registry_on_invalid_json() {
    let fixture = Fixture::new();
    let old = native_fixture(1);
    let new = native_fixture(2);
    fixture.write("old", old);
    fixture.write("new", new);
    for name in ["one", "two"] {
        fixture.run(
            &[],
            &["install", "old", "--name", name, "--sha256", &digest(old)],
        );
    }
    let manifest = json!([
        {"name": "one", "source": "new", "sha256": digest(new), "version": "2.0.0"},
        {"name": "two", "source": "new", "sha256": digest(new)}
    ]);
    fixture.write("upgrades.json", manifest.to_string());
    assert_eq!(
        fixture
            .run(&[], &["upgrade", "--manifest", "upgrades.json"])
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for name in ["one", "two"] {
        assert_eq!(fs::read(fixture.installed(name)).unwrap(), new);
    }
    fs::write(fixture.registry(), b"truncated registry").unwrap();
    fixture.error(&[], &["uninstall", "one"], "Cannot read");
    assert_eq!(fs::read(fixture.installed("one")).unwrap(), new);
    assert_eq!(fs::read(fixture.registry()).unwrap(), b"truncated registry");
}

#[cfg(target_os = "macos")]
#[test]
fn excludes_macos_system_commands_by_default() {
    let fixture = Fixture::new();
    assert!(
        fixture.run(&["/usr/bin"], &["scan"])["commands"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let scan = fixture.run(&["/usr/bin"], &["scan", "--include-system"]);
    assert_owner(&scan, "true", "macos");
}

#[test]
fn concurrent_registrations_preserve_both_updates() {
    let fixture = Fixture::new();
    fixture.executable("bin/first");
    fixture.executable("bin/second");
    let mut first = fixture
        .command(&["bin"])
        .args(["adopt", "first"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut second = fixture
        .command(&["bin"])
        .args(["adopt", "second"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
    assert_eq!(
        fixture.run(&["bin"], &["list"]).as_array().unwrap().len(),
        2
    );
}

#[test]
fn default_scan_shows_only_unregistered_candidates() {
    let fixture = Fixture::new();
    fixture.executable("bin/manual");
    fixture.executable("bin/tracked");
    fixture.executable(".cargo/bin/cargo-tool");
    fixture.write(
        ".cargo/.crates2.json",
        r#"{"installs":{"cargo-tool 1.0.0 (registry+x)":{"bins":["cargo-tool"]}}}"#,
    );
    let script = fixture.write(
        "bin/stale-script",
        format!("#!{}\n", fixture.path("missing-python").display()),
    );
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fixture.link("bin/broken", "missing");
    let paths = ["bin", ".cargo/bin", "missing-path"];

    fixture.run(&paths, &["adopt", "tracked"]);
    let scan = fixture.run(&paths, &["scan"]);
    assert_eq!(scan, fixture.run(&paths, &["list", "--unmanaged"]));
    let entries = scan["commands"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "manual");
    assert_eq!(scan["issues"].as_array().unwrap().len(), 1);

    let full_scan = fixture.run(&paths, &["scan", "--all"]);
    assert_owner(&full_scan, "cargo-tool", "cargo");
    assert_eq!(
        find(&full_scan, "tracked")["classification"],
        "unmanaged_candidate"
    );
    assert_eq!(find(&full_scan, "broken")["classification"], "unknown");
    let stale = find(&full_scan, "stale-script");
    assert_eq!(stale["classification"], "unknown");
    assert!(
        stale["diagnostic"]
            .as_str()
            .unwrap()
            .contains("Script interpreter is missing")
    );
    fixture.error(&paths, &["adopt", "stale-script"], "classified as unknown");
}

#[test]
fn homebrew_cask_receipts_cover_binaries_wrappers_and_app_contents() {
    let fixture = Fixture::new();
    fixture.executable("brew/Caskroom/sample/1.0/bin/standalone");
    fixture.executable("brew/Caskroom/sample/1.0/.homebrew-command-wrappers/sample");
    let app = fixture.executable("Applications/Sample.app/Contents/MacOS/sample-app");
    fixture.executable("Applications/Sample.app/Contents/MacOS/bundled-tool");
    fixture.link(
        "brew/Caskroom/sample/1.0/Sample.app",
        fixture.path("Applications/Sample.app"),
    );
    fixture.link(
        "brew/bin/standalone",
        "../Caskroom/sample/1.0/bin/standalone",
    );
    fixture.link(
        "brew/bin/sample",
        "../Caskroom/sample/1.0/.homebrew-command-wrappers/sample",
    );
    fixture.link("brew/bin/sample-app", &app);
    fixture.executable("brew/bin/manual");
    fixture.executable("brew/Caskroom/sample/1.0/bin/unlisted");
    fixture.link("brew/bin/unlisted", "../Caskroom/sample/1.0/bin/unlisted");
    fixture.write(
        "brew/Caskroom/sample/.metadata/INSTALL_RECEIPT.json",
        json!({
            "homebrew_version": "7.0.0",
            "source": {"version": "1.0"},
            "uninstall_artifacts": [
                {"binary": ["bin/standalone"]},
                {"binary": [app]},
                {"command_wrapper": ["sample", {"executable": "sample"}]},
                {"app": ["Sample.app"]}
            ]
        })
        .to_string(),
    );
    let paths = ["brew/bin", "Applications/Sample.app/Contents/MacOS"];
    let run = |args: &[&str]| {
        success(
            fixture
                .command(&paths)
                .env("HOMEBREW_PREFIX", fixture.path("brew"))
                .args(args)
                .output()
                .unwrap(),
        )
    };

    let full_scan = run(&["scan", "--all"]);
    for name in ["standalone", "sample", "sample-app", "bundled-tool"] {
        assert_owner(&full_scan, name, "homebrew");
    }
    let candidates = run(&["scan"]);
    let names: Vec<_> = candidates["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["manual", "unlisted"]);
}

#[cfg(target_os = "macos")]
#[test]
fn app_bundled_executable_without_a_receipt_is_unknown() {
    let fixture = Fixture::new();
    let executable = fixture.executable("Example.app/Contents/MacOS/tool");
    fixture.write(
        "Example.app/Contents/Info.plist",
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key>",
            "<string>com.example.app</string></dict></plist>",
        ),
    );
    fixture.link("bin/tool", executable);
    let paths = ["bin"];
    assert_eq!(fixture.run(&paths, &["scan"])["commands"], json!([]));
    let info = fixture.run(&paths, &["info", "tool"]);
    let entry = &info[0]["discovery"];
    assert_eq!(entry["classification"], "unknown");
    assert!(
        entry["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|evidence| evidence["owner"] == "macos-app" && evidence["confirmed"] == false)
    );
}

#[test]
fn identifies_pyenv_shims_and_uv_installed_python_by_their_metadata() {
    let fixture = Fixture::new();
    let launcher = fixture.executable("bin/pyenv");
    fixture.executable("pyenv/versions/3.13.0/bin/python");
    fixture.executable("pyenv/versions/3.13.0/bin/pydoc3.13");
    fixture.executable("pyenv/versions/3.13.0/bin/python-extra");
    fixture.write(
        "pyenv/versions/3.13.0/include/python3.13/patchlevel.h",
        "#define PY_VERSION \"3.13.0\"\n",
    );
    let plugin = fixture.write(
        "pyenv/plugins/demo/bin/pyenv-demo",
        "#!/bin/sh\n# Usage: pyenv demo\n",
    );
    fs::set_permissions(plugin, fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["python", "stale-shim"] {
        let shim = fixture.write(format!("pyenv/shims/{name}"), format!(
            "#!/usr/bin/env bash\nprogram=\"${{0##*/}}\"\nexec \"{}\" exec \"$program\" \"$@\"\n",
            launcher.display()
        ));
        fs::set_permissions(shim, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fixture.executable("pyenv/shims/manual");
    fixture.executable("standalone/python");
    let interpreter = fixture.executable("python-store/cpython-3.13.0-test/bin/python3.13");
    fixture.write(
        "python-store/cpython-3.13.0-test/lib/python3.13/EXTERNALLY-MANAGED",
        "[externally-managed]\nError=This Python installation is managed by uv and should not be modified.\n",
    );
    fixture.link("bin/python3.13", interpreter);
    let unverified = fixture.executable("python-store/cpython-3.12.0-test/bin/python3.12");
    fixture.link("bin/python3.12", unverified);
    let run = |args: &[&str]| {
        success(
            fixture
                .command(&[
                    "pyenv/shims",
                    "bin",
                    "pyenv/versions/3.13.0/bin",
                    "pyenv/plugins/demo/bin",
                    "standalone",
                ])
                .env("PYENV_ROOT", fixture.path("pyenv"))
                .env("UV_PYTHON_INSTALL_DIR", fixture.path("python-store"))
                .args(args)
                .output()
                .unwrap(),
        )
    };
    let scan = run(&["scan", "--all"]);
    assert_owner(&scan, "python", "pyenv");
    assert_owner(&scan, "python3.13", "uv");
    assert_owner(&scan, "pydoc3.13", "pyenv");
    for name in ["python3.12", "stale-shim", "pyenv-demo"] {
        assert_eq!(find(&scan, name)["classification"], "unknown");
    }
    let candidates = run(&["scan"]);
    assert_eq!(
        find(&candidates, "python")["path"],
        fixture.path("standalone/python").to_str().unwrap()
    );
    assert_eq!(
        find(&candidates, "manual")["classification"],
        "unmanaged_candidate"
    );
    assert_eq!(
        find(&candidates, "python-extra")["classification"],
        "unmanaged_candidate"
    );
}

#[test]
fn distinguishes_vite_shims_and_vscode_extension_binaries_from_standalone_tools() {
    let fixture = Fixture::new();
    fixture.executable("vite-plus/1.0.0/bin/vp");
    fixture.write(
        "vite-plus/1.0.0/package.json",
        r#"{"name":"vp-global","version":"1.0.0","dependencies":{"vite-plus":"1.0.0"}}"#,
    );
    fixture.link("vite-plus/current", "1.0.0");
    fixture.link("vite-plus/bin/node", "../current/bin/vp");
    fixture.link("vite-plus/fallback-bin/bun", "../current/bin/vp");
    fixture.executable("vite-plus/bin/manual");

    for (version, name) in [("1.0.0", "extension-tool"), ("2.0.0", "unregistered-tool")] {
        fixture.executable(format!(
            ".vscode/extensions/example.tools-{version}-darwin-arm64/bin/{name}"
        ));
        fixture.write(format!(".vscode/extensions/example.tools-{version}-darwin-arm64/package.json"), json!({
            "publisher":"example", "name":"tools", "version":version, "engines":{"vscode":"^1.0.0"}
        }).to_string());
    }
    fixture.write(
        ".vscode/extensions/extensions.json",
        json!([{
            "identifier":{"id":"example.tools"}, "version":"1.0.0",
            "relativeLocation":"example.tools-1.0.0-darwin-arm64"
        }])
        .to_string(),
    );
    fixture.link(
        "bin/extension-alias",
        fixture.path(".vscode/extensions/example.tools-1.0.0-darwin-arm64/bin/extension-tool"),
    );
    fixture.executable(".bun/bin/bun");
    fixture.executable(".deno/bin/deno");
    let paths = [
        "vite-plus/bin",
        "vite-plus/fallback-bin",
        "bin",
        ".vscode/extensions/example.tools-2.0.0-darwin-arm64/bin",
        ".bun/bin",
        ".deno/bin",
    ];
    let run = |args: &[&str]| {
        success(
            fixture
                .command(&paths)
                .env("VP_HOME", fixture.path("vite-plus"))
                .args(args)
                .output()
                .unwrap(),
        )
    };

    let scan = run(&["scan", "--all"]);
    assert_owner(&scan, "node", "vite-plus");
    assert_owner(&scan, "bun", "vite-plus");
    assert_owner(&scan, "extension-alias", "vscode");
    let stale = find(&scan, "unregistered-tool");
    assert_eq!(stale["classification"], "unknown");
    assert_eq!(stale["evidence"][0]["owner"], "vscode");
    let candidates = run(&["scan"]);
    assert_eq!(
        find(&candidates, "bun")["path"],
        fixture.path(".bun/bin/bun").to_str().unwrap()
    );
    for name in ["deno", "manual"] {
        assert_eq!(
            find(&candidates, name)["classification"],
            "unmanaged_candidate"
        );
    }
}

#[test]
fn checks_python_package_record_hashes_before_claiming_ownership() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let fixture = Fixture::new();
    let contents = b"#!/bin/sh\nexit 97\n";
    fixture.executable(".local/bin/pip,tool");
    let modified = fixture.executable(".local/bin/modified-tool");
    fs::write(modified, b"#!/bin/sh\nexit 0\n").unwrap();
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(contents));
    fixture.write(".local/lib/python3.14/site-packages/sample-1.0.0.dist-info/RECORD", format!(
        "\"../../../bin/pip,tool\",sha256={hash},{}\r\n../../../bin/modified-tool,sha256={hash},{}\r\n",
        contents.len(), contents.len()
    ));
    fixture.write(
        ".local/lib/python3.14/site-packages/sample-1.0.0.dist-info/INSTALLER",
        "pip\n",
    );
    let scan = fixture.run(&[".local/bin"], &["scan", "--all"]);
    assert_owner(&scan, "pip,tool", "pip");
    assert_eq!(find(&scan, "modified-tool")["classification"], "unknown");
    assert_eq!(
        fixture.run(&[".local/bin"], &["scan"])["commands"],
        json!([])
    );
}

#[test]
fn installer_inspection_and_preview_do_not_execute_or_write() {
    let fixture = Fixture::new();
    let script = b"#!/bin/sh\nprintf should-not-run > marker\n";
    fixture.write("installer.sh", script);

    let inspection = fixture.run(&[], &["install", "installer.sh", "--script", "--inspect"]);
    let sha256 = digest(script);
    assert_eq!(inspection["sha256"], sha256);
    assert_eq!(inspection["contents"], std::str::from_utf8(script).unwrap());
    assert_eq!(inspection["source"]["kind"], "local");

    let selection = [
        "install",
        "installer.sh",
        "--script",
        "--name",
        "example",
        "--sha256",
        &sha256,
    ];
    let preview = fixture.run(
        &[],
        &[
            &selection[..],
            &[
                "--dry-run",
                "--output",
                ".local/bin/example",
                "--shell",
                "bash",
                "--allow-network",
                "--script-arg=--quiet",
            ],
        ]
        .concat(),
    );
    assert_eq!(preview["status"], "planned");
    assert_eq!(preview["output"], ".local/bin/example");
    assert_eq!(preview["shell"], "bash");
    assert_eq!(preview["allow_network"], true);
    assert_eq!(preview["args"], json!(["--quiet"]));
    fixture.error(
        &[],
        &selection,
        "then pass its SHA-256 and --approve-script",
    );
    fixture.error(
        &[],
        &[&selection[..], &["--dry-run", "--output", "../example"]].concat(),
        "relative file path",
    );

    assert!(!fixture.path("marker").exists());
    assert!(!fixture.path(".local").exists());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn official_installer_urls_preview_the_expected_workflow_without_writing() {
    let fixture = Fixture::new();
    for (url, profile, outputs) in [
        (
            "https://astral.sh/uv/install.sh",
            "uv",
            json!(["bin/uv", "bin/uvx"]),
        ),
        (
            "https://astral.sh/uv/0.13.13/install.sh",
            "uv",
            json!(["bin/uv", "bin/uvx"]),
        ),
        ("https://bun.sh/install", "Bun", json!([".bun/bin/bun"])),
        (
            "https://starship.rs/install.sh",
            "Starship",
            json!(["bin/starship"]),
        ),
    ] {
        let plan = fixture.run(&[], &["install", url, "--dry-run"]);
        assert_eq!(plan["operation"], "install_script");
        assert_eq!(plan["sandboxed"], true);
        assert_eq!(plan["profile"], profile);
        assert_eq!(plan["outputs"], outputs);
    }
    for (url, profile) in [
        (
            "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh",
            "Homebrew",
        ),
        ("https://sh.rustup.rs", "Rustup"),
        (
            "https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh",
            "NVM",
        ),
    ] {
        if profile == "Homebrew" && cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            fixture.error(&[], &["install", url, "--dry-run"], "Apple Silicon");
            continue;
        }
        let plan = fixture.run(&[], &["install", url, "--dry-run"]);
        assert_eq!(plan["operation"], "install_native");
        assert_eq!(plan["sandboxed"], false);
        assert_eq!(plan["profile"], profile);
        assert!(
            plan["destination"]
                .as_str()
                .is_some_and(|path| path.starts_with('/'))
        );
        fixture.error(&[], &["install", url], "interactive terminal");
    }
    for url in [
        "https://sh.rustup.rs.example.com/",
        "https://sh.rustup.rs/?mirror=elsewhere",
        "https://raw.githubusercontent.com/elsewhere/nvm/v0.41.0/install.sh",
        "https://raw.githubusercontent.com/nvm-sh/nvm/master/install.sh",
    ] {
        let plan = fixture.run(&[], &["install", url, "--dry-run"]);
        assert_eq!(plan["sandboxed"], true);
        assert!(plan["profile"].is_null());
    }
    assert!(!fixture.registry().exists());
    assert!(!fixture.path(".cargo").exists());
    assert!(!fixture.path(".nvm").exists());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn installer_sandbox_available() -> bool {
    #[cfg(target_os = "macos")]
    let probe = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1) (allow default)", "/usr/bin/true"])
        .output();
    #[cfg(target_os = "linux")]
    let probe = {
        let Some(program) = ["/usr/bin/bwrap", "/bin/bwrap"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
        else {
            return false;
        };
        Command::new(program)
            .args([
                "--unshare-user",
                "--disable-userns",
                "--ro-bind",
                "/",
                "/",
                "--",
                "/bin/true",
            ])
            .output()
    };
    let probe = probe.unwrap();
    let stderr = String::from_utf8_lossy(&probe.stderr);
    if stderr.contains("Operation not permitted") || stderr.contains("No permissions to create") {
        eprintln!("Test sandbox unavailable: {}", stderr.trim());
        return false;
    }
    assert!(probe.status.success(), "{stderr}",);
    true
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn approved_installer_imports_only_verified_sandbox_output() {
    if !installer_sandbox_available() {
        return;
    }
    let fixture = Fixture::new();

    let binary = native_fixture(9);
    let encoded: String = binary.iter().map(|byte| format!("\\{byte:03o}")).collect();
    let script = format!(
        "#!/bin/sh\nset -eu\nif (printf escape > \"$1\") 2>/dev/null; then exit 97; fi\nprintf '{encoded}' > \"$CPM_INSTALL_DIR/example\"\n"
    );
    fixture.write("installer.sh", &script);
    let script_hash = digest(&script);
    let binary_hash = digest(binary);
    let marker = fixture.path("outside");
    let selection = [
        "install",
        "installer.sh",
        "--script",
        "--approve-script",
        "--name",
        "example",
    ];
    let launch = [
        "--script-arg",
        marker.to_str().unwrap(),
        "--output-sha256",
        &binary_hash,
    ];

    fixture.error(
        &[],
        &[&selection[..], &["--sha256", &binary_hash], &launch].concat(),
        "script SHA-256 mismatch",
    );
    fixture.error(
        &[],
        &[
            &selection[..],
            &[
                "--sha256",
                &script_hash,
                "--output-sha256",
                &script_hash,
                "--script-arg",
                marker.to_str().unwrap(),
            ],
        ]
        .concat(),
        "SHA-256 mismatch",
    );
    assert!(!fixture.installed("example").exists());
    assert!(!marker.exists());

    let result = fixture.run(
        &[],
        &[&selection[..], &["--sha256", &script_hash], &launch].concat(),
    );
    assert_eq!(result["status"], "completed");
    assert_eq!(result["installed_sha256"], binary_hash);
    assert_eq!(fs::read(fixture.installed("example")).unwrap(), binary);
    assert!(!marker.exists());
    assert_eq!(
        fixture.run(&[], &["list"])[0]["artifact"]["installer_sha256"],
        script_hash
    );

    fixture.error(
        &[],
        &["upgrade", "example", "--sha256", &binary_hash],
        "standalone replacement executable",
    );

    let upgraded = native_fixture(11);
    let encoded: String = upgraded
        .iter()
        .map(|byte| format!("\\{byte:03o}"))
        .collect();
    let upgraded_script = format!(
        "#!/bin/sh\nset -eu\nif (printf escape > \"$1\") 2>/dev/null; then exit 97; fi\nprintf '{encoded}' > \"$CPM_INSTALL_DIR/example\"\n"
    );
    fixture.write("installer.sh", &upgraded_script);
    let upgrade_args = [
        "upgrade",
        "example",
        "--script",
        "--approve-script",
        "--sha256",
        &digest(&upgraded_script),
    ];
    let before = fs::read(fixture.registry()).unwrap();
    fixture.error(
        &[],
        &[&upgrade_args[..], &["--output-sha256", &binary_hash]].concat(),
        "SHA-256 mismatch",
    );
    assert_eq!(fs::read(fixture.registry()).unwrap(), before);
    assert_eq!(fs::read(fixture.installed("example")).unwrap(), binary);
    let result = fixture.run(
        &[],
        &[&upgrade_args[..], &["--output-sha256", &digest(upgraded)]].concat(),
    );
    assert_eq!(result[0]["status"], "completed");
    assert_eq!(fs::read(fixture.installed("example")).unwrap(), upgraded);
    assert!(!marker.exists());

    let recorded = fixture.run(&[], &["list"]);
    assert_eq!(
        recorded[0]["artifact"]["installer"]["args"][0],
        marker.to_str().unwrap()
    );
    let result = fixture.run(&[], &upgrade_args);
    assert_eq!(result[0]["status"], "unchanged");
    assert_eq!(
        fixture.run(&[], &["list"])[0]["fingerprint"],
        recorded[0]["fingerprint"]
    );

    let replacement = native_fixture(10);
    fixture.write("replacement", replacement);
    fixture.run(
        &[],
        &[
            "upgrade",
            "example",
            "--source",
            "replacement",
            "--sha256",
            &digest(replacement),
        ],
    );
    assert_eq!(fs::read(fixture.installed("example")).unwrap(), replacement);
    fixture.run(&[], &["uninstall", "example"]);
    assert!(!fixture.installed("example").exists());

    let symlink_script = "#!/bin/sh\nln -s /bin/sh \"$CPM_INSTALL_DIR/example\"\n";
    fixture.write("installer.sh", symlink_script);
    fixture.error(
        &[],
        &[&selection[..], &["--sha256", &digest(symlink_script)]].concat(),
        "points outside its sandbox",
    );
    assert!(!fixture.installed("example").exists());
}

#[test]
fn legacy_installer_records_can_preview_and_review_an_upgrade() {
    let fixture = Fixture::new();
    let binary = native_fixture(1);
    fixture.write("native", binary);
    fixture.run(
        &[],
        &[
            "install",
            "native",
            "--name",
            "tool",
            "--sha256",
            &digest(binary),
        ],
    );
    let source = fixture.path("legacy.sh");
    let mut stored: Value = serde_json::from_slice(&fs::read(fixture.registry()).unwrap()).unwrap();
    let artifact = &mut stored["records"][0]["artifact"];
    artifact["source"] = json!({"kind": "local", "path": source});
    artifact["installer_sha256"] = json!(digest(b"Original script"));
    fs::write(fixture.registry(), stored.to_string()).unwrap();

    let plan = fixture.run(&[], &["upgrade", "tool", "--dry-run"]);
    assert_eq!(plan[0]["operation"], "upgrade_script");
    assert_eq!(plan[0]["status"], "planned");
    assert_eq!(plan[0]["output"], Value::Null);
    assert_eq!(plan[0]["script_sha256"], Value::Null);
    fixture.error(&[], &["upgrade", "tool"], "require an interactive terminal");
    assert_eq!(fixture.run(&[], &["upgrade"])[0]["status"], "skipped");

    let script = "#!/bin/sh\n: > marker\n";
    fs::write(source, script).unwrap();
    let review = fixture.run(&[], &["upgrade", "tool", "--script", "--inspect"]);
    assert_eq!(review["contents"], script);
    assert_eq!(review["sha256"], digest(script));
    assert!(!fixture.path("marker").exists());
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), binary);
}

#[test]
fn bare_installer_url_requires_a_terminal_before_fetching() {
    let fixture = Fixture::new();
    let preview = fixture.run(
        &[],
        &["install", "https://example.invalid/install.sh", "--dry-run"],
    );
    assert_eq!(preview["status"], "planned");
    assert_eq!(preview["requires_confirmation"], true);
    fixture.error(
        &[],
        &["install", "https://example.invalid/install.sh"],
        "requires an interactive terminal",
    );
    fixture.error(
        &[],
        &["install", "local-file"],
        "Supply --name and --sha256",
    );
    assert!(!fixture.path(".local").exists());
}

#[test]
fn package_manager_launchers_have_independent_owners_and_form_a_directed_graph() {
    let fixture = Fixture::new();
    fixture.executable("brew/Cellar/mise/1.0/bin/mise");
    fixture.write(
        "brew/Cellar/mise/1.0/INSTALL_RECEIPT.json",
        r#"{"homebrew_version":"7.0.0"}"#,
    );
    fixture.link("brew/bin/mise", "../Cellar/mise/1.0/bin/mise");
    fixture.executable("brew/bin/brew");
    fixture.link(
        ".local/share/mise/shims/demo",
        fixture.path("brew/bin/mise"),
    );
    let rustup = fixture.executable(".cargo/bin/rustup");
    fs::hard_link(rustup, fixture.path(".cargo/bin/rustc")).unwrap();
    fixture.write(".rustup/settings.toml", "version = \"12\"\n");
    fixture.executable(".bun/bin/bun");
    fixture.executable("pnpm/bin/pnpm");
    for name in ["uv", "asdf"] {
        fixture.executable(format!("manual/{name}"));
    }
    let bins = [
        "brew/bin",
        ".local/share/mise/shims",
        ".cargo/bin",
        ".bun/bin",
        "pnpm/bin",
        "manual",
    ];
    let run = |args: &[&str]| {
        success(
            fixture
                .command(&bins)
                .env("PNPM_HOME", fixture.path("pnpm"))
                .args(args)
                .output()
                .unwrap(),
        )
    };
    let candidates = run(&["scan"]);
    for name in ["brew", "rustup", "bun", "pnpm", "uv", "asdf"] {
        assert_eq!(
            find(&candidates, name)["classification"],
            "unmanaged_candidate"
        );
    }
    let all = run(&["scan", "--all"]);
    assert_owner(&all, "mise", "homebrew");
    assert_owner(&all, "demo", "mise");
    assert_owner(&all, "rustc", "rustup");

    let graph = run(&["graph"]);
    let nodes = graph["nodes"].as_array().unwrap();
    let endpoint = |name: &str, kind: &str| {
        nodes
            .iter()
            .position(|node| node["kind"] == kind && node["name"] == name)
            .unwrap() as u64
    };
    let edges = graph["edges"].as_array().unwrap();
    for (from, to, relation) in [
        (
            endpoint("homebrew", "ecosystem"),
            endpoint("mise", "command"),
            "owns",
        ),
        (
            endpoint("mise", "command"),
            endpoint("mise", "ecosystem"),
            "provides",
        ),
        (
            endpoint("mise", "ecosystem"),
            endpoint("demo", "command"),
            "owns",
        ),
    ] {
        assert!(edges.iter().any(|edge| edge["from"] == from
            && edge["to"] == to
            && edge["relationship"] == relation));
    }
}

#[test]
fn discovers_and_tracks_an_nvm_definition_without_sourcing_it() {
    let fixture = Fixture::new();
    let definition = fixture.write(
        ".nvm/nvm.sh",
        "# nvm fixture\nprintf executed > marker\nnvm() { :; }\n",
    );
    let scan = fixture.run(&[], &["scan"]);
    assert_eq!(find(&scan, "nvm")["kind"], "shell_function");
    assert_eq!(find(&scan, "nvm")["path_index"], Value::Null);
    let definition_arg = definition.to_str().unwrap();
    fixture.run(&[], &["adopt", "nvm", "--path", definition_arg]);
    assert_eq!(fixture.run(&[], &["list"])[0]["kind"], "shell_function");
    assert_eq!(
        fixture.run(&[], &["info", "nvm"])[0]["discovery"]["kind"],
        "shell_function"
    );
    fixture.error(&[], &["uninstall", "nvm"], "Tracking");
    fixture.run(&[], &["untrack", "nvm"]);
    assert!(definition.is_file());
    assert!(!fixture.path("marker").exists());
}

#[test]
fn manager_uninstall_reports_off_path_dependents_and_preserves_them() {
    let fixture = Fixture::new();
    let launcher = native_fixture(2);
    fixture.write("uv", launcher);
    let dependent = fixture.executable(".local/share/uv/tools/example/bin/example");
    fixture.run(
        &[],
        &[
            "install",
            "uv",
            "--name",
            "uv",
            "--sha256",
            &digest(launcher),
        ],
    );
    let preview = fixture.run(&[], &["uninstall", "uv", "--dry-run"]);
    assert_eq!(preview["status"], "blocked");
    assert_eq!(preview["impact"]["manager"], "uv");
    assert_eq!(preview["impact"]["launcher_verified"], false);
    assert_eq!(
        preview["impact"]["dependents"][0]["path"],
        fixture
            .path(".local/share/uv/tools/example")
            .to_str()
            .unwrap()
    );
    fixture.error(&[], &["uninstall", "uv"], "--keep-dependents");
    assert!(fixture.installed("uv").is_file());
    fixture.run(&[], &["uninstall", "uv", "--keep-dependents"]);
    assert!(!fixture.installed("uv").exists());
    assert!(dependent.is_file());
}

#[test]
fn private_self_install_and_update_leave_the_bootstrap_binary_and_registry_intact() {
    let fixture = Fixture::new();
    fixture.error(&[], &["self", "check"], "Run cpm self install first");
    fixture.error(
        &[],
        &["self", "update", "--dry-run"],
        "Run cpm self install first",
    );
    assert!(!fixture.path(".local").exists());
    let helper = native_fixture(4);
    fixture.write("helper-binary", helper);
    fixture.run(
        &[],
        &[
            "install",
            "helper-binary",
            "--name",
            "helper",
            "--sha256",
            &digest(helper),
        ],
    );
    let preview = fixture.run(&[], &["self", "install", "--dry-run"]);
    assert_eq!(preview["status"], "planned");
    assert!(!fixture.installed("cpm").exists());
    fixture.run(&[], &["self", "install"]);
    let managed = fixture.installed("cpm");
    let output = Command::new(&managed).arg("--version").output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with("cpm ")
    );

    let replacement = native_fixture(8);
    fixture.write("next-cpm", replacement);
    success(
        Command::new(&managed)
            .env_clear()
            .env("HOME", &fixture.home)
            .current_dir(&fixture.home)
            .args([
                "--json",
                "self",
                "update",
                "next-cpm",
                "--sha256",
                &digest(replacement),
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read(&managed).unwrap(), replacement);
    let blocked = fixture.run(&[], &["uninstall", "cpm", "--dry-run"]);
    assert_eq!(blocked["impact"]["inventory_complete"], true);
    assert_eq!(blocked["status"], "blocked");
    fixture.run(&[], &["uninstall", "cpm", "--keep-dependents"]);
    assert!(!managed.exists());
    assert!(fixture.installed("helper").exists());
    assert!(Path::new(env!("CARGO_BIN_EXE_cpm")).is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn recognizes_active_flatpak_exports_without_claiming_layout_only_ownership() {
    let fixture = Fixture::new();
    let root = ".local/share/flatpak";
    let app = format!("{root}/app/org.example.Tool");
    let branch = format!("{app}/aarch64/stable");
    let commit = "0".repeat(64);
    let deployment = format!("{branch}/{commit}");
    let directory = format!("{root}/exports/bin");
    fixture.executable(format!("{deployment}/export/bin/org.example.Tool"));
    fixture.write(
        format!("{deployment}/metadata"),
        "[Application]\nname=org.example.Tool\n",
    );
    fixture.write(format!("{deployment}/deploy"), "deployment record");
    fixture.link(format!("{app}/current"), "aarch64/stable");
    fixture.link(format!("{branch}/active"), commit);
    fixture.link(
        format!("{directory}/org.example.Tool"),
        "../../app/org.example.Tool/current/active/export/bin/org.example.Tool",
    );
    fixture.executable(format!("{directory}/org.example.Other"));
    fixture.executable("manual/bin/flatpak");
    let paths = [directory.as_str(), "manual/bin"];

    let scan = fixture.run(&paths, &["scan", "--all"]);
    assert_owner(&scan, "org.example.Tool", "flatpak");
    let other = find(&scan, "org.example.Other");
    assert_eq!(other["classification"], "unknown");
    assert_eq!(other["evidence"][0]["owner"], "flatpak");
    assert_eq!(other["evidence"][0]["confirmed"], false);
    let info = fixture.run(&paths, &["info", "org.example.Tool"]);
    assert_eq!(info[0]["discovery"]["evidence"][0]["owner"], "flatpak");
    assert_eq!(info[0]["discovery"]["evidence"][0]["confirmed"], true);
    fixture.error(&paths, &["adopt", "org.example.Tool"], "managed");
    find(&fixture.run(&paths, &["scan"]), "flatpak");
    let graph = fixture.run(&paths, &["graph"]);
    let ecosystem = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .position(|node| node["kind"] == "ecosystem" && node["name"] == "flatpak")
        .unwrap();
    let edges = graph["edges"].as_array().unwrap();
    assert!(
        edges
            .iter()
            .any(|edge| edge["from"] == ecosystem && edge["relationship"] == "owns")
    );
    assert!(
        !edges
            .iter()
            .any(|edge| edge["to"] == ecosystem && edge["relationship"] == "provides")
    );

    fs::remove_file(fixture.path(format!("{deployment}/deploy"))).unwrap();
    let scan = fixture.run(&paths, &["scan", "--all"]);
    assert_eq!(find(&scan, "org.example.Tool")["classification"], "unknown");
}

#[test]
fn distinguishes_conda_receipts_and_manager_launchers_from_same_named_tools() {
    let fixture = Fixture::new();
    fixture.write("env/conda-meta/history", "# environment history\n");
    let conda = fixture.executable("env/bin/conda");
    fixture.write(
        "env/conda-meta/conda-1.0-build_0.json",
        r#"{"name":"conda","version":"1.0","build":"build_0","paths_data":{"paths":[{"_path":"bin/conda"}]}}"#,
    );
    fixture.executable("env/bin/snap");
    fixture.write(
        "env/conda-meta/image-tools-2.0-build_0.json",
        r#"{"name":"image-tools","version":"2.0","build":"build_0","files":["bin/snap","../local/bin/snap"]}"#,
    );
    fixture.executable("env/bin/no-record");
    fixture.executable("env/bin/cpm");
    fixture.write(
        "env/conda-meta/cpm-1.0-build_0.json",
        r#"{"name":"cpm","version":"1.0","build":"build_0","files":["bin/cpm"]}"#,
    );
    for name in ["conda", "mise", "apk", "snap", "pkg", "bin"] {
        fixture.executable(format!("local/bin/{name}"));
    }
    fixture.link(
        ".local/share/mise/shims/example",
        fixture.path("local/bin/mise"),
    );
    let paths = ["local/bin", "env/bin", ".local/share/mise/shims"];
    let all = fixture.run(&paths, &["scan", "--all"]);
    let owned = all["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == conda.to_str().unwrap())
        .unwrap();
    assert_eq!(owned["evidence"][0]["package"], "conda");
    assert_eq!(owned["classification"], "managed");
    assert_eq!(find(&all, "no-record")["classification"], "unknown");
    assert_eq!(find(&all, "example")["classification"], "unknown");
    let candidates = fixture.run(&paths, &["scan"]);
    for name in ["conda", "mise", "apk", "snap", "pkg", "bin"] {
        assert_eq!(
            find(&candidates, name)["classification"],
            "unmanaged_candidate"
        );
    }
    let graph = fixture.run(&paths, &["graph"]);
    let nodes = graph["nodes"].as_array().unwrap();
    let providers: Vec<_> = graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["relationship"] == "provides")
        .map(|edge| &nodes[edge["from"].as_u64().unwrap() as usize]["path"])
        .collect();
    assert_eq!(providers, [&json!(conda)]);
}

#[test]
fn checks_installer_changes_without_running_them_or_modifying_the_registry() {
    let fixture = Fixture::new();
    let binary = native_fixture(1);
    fixture.write("native", binary);
    fixture.run(
        &[],
        &[
            "install",
            "native",
            "--name",
            "tool",
            "--sha256",
            &digest(binary),
        ],
    );
    assert_eq!(
        fixture.run(&[], &["outdated", "tool"])[0]["status"],
        "skipped"
    );

    let original = "#!/bin/sh\n: > marker\n";
    let source = fixture.write("installer.sh", original);
    let mut saved: Value = serde_json::from_slice(&fs::read(fixture.registry()).unwrap()).unwrap();
    saved["records"][0]["artifact"]["source"] = json!({"kind": "local", "path": source});
    saved["records"][0]["artifact"]["installer_sha256"] = json!(digest(original));
    let original_registry = saved.to_string();
    fs::write(fixture.registry(), &original_registry).unwrap();

    assert_eq!(
        fixture.run(&[], &["outdated"])[0]["status"],
        "installer_unchanged"
    );
    fs::write(&source, "#!/bin/sh\n: > marker\n# changed\n").unwrap();
    let updates = fixture.run(
        &[],
        &[
            "outdated",
            "tool",
            "--path",
            fixture.installed("tool").to_str().unwrap(),
        ],
    );
    assert_eq!(updates[0]["status"], "installer_changed");
    assert_eq!(fixture.run(&[], &["upgrade"])[0]["status"], "skipped");
    assert!(!fixture.path("marker").exists());
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), binary);
    assert_eq!(
        fs::read_to_string(fixture.registry()).unwrap(),
        original_registry
    );
}

#[test]
fn downgrade_refuses_unverifiable_sources_before_modifying_any_files() {
    let fixture = Fixture::new();
    fixture.executable("local/bin/observed");
    fixture.run(&["local/bin"], &["adopt", "observed"]);
    fixture.error(
        &[],
        &["downgrade", "observed", "v1.0.0"],
        "Managed registration",
    );

    let binary = native_fixture(1);
    fixture.write("source", binary);
    fixture.run(
        &[],
        &[
            "install",
            "source",
            "--name",
            "tool",
            "--sha256",
            &digest(binary),
            "--version",
            "v2.0.0",
        ],
    );
    let saved = fs::read(fixture.registry()).unwrap();
    fixture.error(
        &[],
        &["downgrade", "tool", "v1.0.0", "--dry-run"],
        "direct GitHub Releases asset URL",
    );
    assert_eq!(fs::read(fixture.registry()).unwrap(), saved);

    let mut registry: Value = serde_json::from_slice(&saved).unwrap();
    let record = registry["records"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|record| record["name"] == "tool")
        .unwrap();
    record["artifact"]["source"] = json!({"kind": "https", "url": "https://github.com/example/tool/releases/download/v2.0.0/tool"});
    fs::write(fixture.registry(), registry.to_string()).unwrap();
    let saved = fs::read(fixture.registry()).unwrap();
    fixture.error(&[], &["downgrade", "tool", "v2.0.0"], "must be older");
    fixture.error(
        &[],
        &["downgrade", "tool", "v2.1.0", "--dry-run"],
        "must be older",
    );
    assert_eq!(fs::read(fixture.installed("tool")).unwrap(), binary);
    assert_eq!(fs::read(fixture.registry()).unwrap(), saved);
}
