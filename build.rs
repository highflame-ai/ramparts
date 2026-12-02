use std::process::Command;

fn get_git_output(args: &[&str], default: &str) -> String {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .and_then(|output| {
            if output.status.success() {
                String::from_utf8(output.stdout).ok()
            } else {
                None
            }
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn main() {
    // YARA-X is a pure Rust implementation and doesn't require system libraries
    // or build-time configuration unlike the original YARA which needed C bindings.
    // This build script is kept minimal for future build requirements.

    println!("cargo:rerun-if-changed=build.rs");

    embed_rules();

    // Capture git commit information. Defaults are `"unknown"` for
    // all three so that:
    //
    // - Downstream JSON / SARIF consumers see the literal string
    //   `"unknown"` for non-git builds (e.g. `cargo install ramparts`
    //   off crates.io) — backward-compatible with how
    //   `ScanResult.ramparts_commit` has always been populated.
    //   Empty strings serialize to `""` which some consumers don't
    //   handle gracefully (`if (result.ramparts_commit)` would
    //   branch incorrectly).
    //
    // - The display-side consumers in `src/banner.rs` and
    //   `src/utils.rs` (markdown report header) check both
    //   `is_empty()` AND `== "unknown"` to mean "no commit info" and
    //   suppress the `(<sha>)` suffix. The defense-in-depth check
    //   handles either default value cleanly.
    let git_commit = get_git_output(&["rev-parse", "--short", "HEAD"], "unknown");
    let git_commit_full = get_git_output(&["rev-parse", "HEAD"], "unknown");
    let git_branch = get_git_output(&["rev-parse", "--abbrev-ref", "HEAD"], "unknown");
    let git_dirty = Command::new("git")
        .args(["diff", "--quiet"])
        .output()
        .map(|output| !output.status.success())
        .unwrap_or(false);

    // Set build-time environment variables
    println!("cargo:rustc-env=GIT_COMMIT_SHORT={git_commit}");
    println!("cargo:rustc-env=GIT_COMMIT_FULL={git_commit_full}");
    println!("cargo:rustc-env=GIT_BRANCH={git_branch}");
    println!("cargo:rustc-env=GIT_DIRTY={git_dirty}");
    println!(
        "cargo:rustc-env=BUILD_DATE={}",
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );
}

/// Compile the default YARA rules into the binary so an install never
/// depends on a rules folder on disk. Writes `EMBEDDED_RULES`, a sorted
/// list of `(phase, file stem, source)` for `rules/pre` and `rules/post`.
fn embed_rules() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    // Watch rules/ itself so adding a post/ folder later re-runs this.
    println!(
        "cargo:rerun-if-changed={}",
        manifest.join("rules").display()
    );
    let mut entries = Vec::new();
    for phase in ["pre", "post"] {
        let dir = manifest.join("rules").join(phase);
        if dir.is_dir() {
            println!("cargo:rerun-if-changed={}", dir.display());
        }
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<_> = read
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "yar"))
            .collect();
        files.sort();
        for path in files {
            println!("cargo:rerun-if-changed={}", path.display());
            let stem = path.file_stem().unwrap().to_string_lossy().to_string();
            entries.push(format!(
                "    ({phase:?}, {stem:?}, include_str!({:?})),\n",
                path.display().to_string()
            ));
        }
    }
    assert!(
        entries.iter().any(|e| e.starts_with("    (\"pre\"")),
        "rules/pre must hold at least one .yar file to embed"
    );
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("embedded_rules.rs");
    let body = format!(
        "/// Built-in YARA rules: (phase, file stem, source).\n\
         pub static EMBEDDED_RULES: &[(&str, &str, &str)] = &[\n{}];\n",
        entries.concat()
    );
    std::fs::write(out, body).unwrap();
}
