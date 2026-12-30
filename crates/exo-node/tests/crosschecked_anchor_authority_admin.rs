// Copyright 2026 Exochain Foundation
// SPDX-License-Identifier: Apache-2.0

//! The owner command line as shipped: the real `exochain` binary.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use tempfile::TempDir;

const REGISTRY_SQL: &str = include_str!("fixtures/crosschecked_anchor_registry_v2.sql");
const REFUSAL: &str = "CrossChecked anchor authority provision, retire and revoke are disabled in v0.4.0: independently verifiable first-effect enforcement is not enabled; nothing was read or changed";
const EVENTS: [&str; 3] = ["provision", "retire", "revoke"];

fn run_admin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exochain"))
        .args(args)
        .output()
        .expect("execute exochain owner admin command")
}

fn assert_refused(output: &Output, case: &str) {
    assert!(!output.status.success(), "{case} must fail");
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(shown.contains(REFUSAL), "{case}: {shown}");
    for claim in ["applied_at_ms", "disposition"] {
        assert!(!shown.contains(claim), "{case} printed {claim}");
    }
}

fn write_owner_only(path: &Path, contents: &[u8]) {
    fs::write(path, contents).expect("write input");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("owner-only input");
    }
}

fn listing(directory: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(directory)
        .expect("directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    names.sort();
    names
}

/// Schema objects and every row of every table of one SQLite file.
fn snapshot(path: &Path) -> String {
    let connection = rusqlite::Connection::open(path).expect("open registry");
    let mut out = String::new();
    let mut schema = connection
        .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
        .expect("schema");
    let rows = schema
        .query_map([], |row| {
            Ok(format!(
                "{:?}|{:?}|{:?}\n",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?
            ))
        })
        .expect("schema rows");
    for row in rows {
        out.push_str(&row.expect("schema row"));
    }
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("tables")
        .query_map([], |row| row.get(0))
        .expect("table names")
        .collect::<Result<_, _>>()
        .expect("table names");
    for table in tables {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM {table}"))
            .expect("table");
        let columns = statement.column_count();
        let mut rows = statement.query([]).expect("rows");
        while let Some(row) = rows.next().expect("row") {
            for index in 0..columns {
                out.push_str(&format!(
                    "{:?}",
                    row.get::<_, rusqlite::types::Value>(index).expect("value")
                ));
                out.push('|');
            }
            out.push('\n');
        }
    }
    out
}

fn files_under(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut stack = vec![directory.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push((path.clone(), fs::read(&path).expect("read file")));
            }
        }
    }
    found.sort();
    found
}

/// With an existing registry and every input in place, the refusal happens
/// before any of them is read: no file changes, no package is written, and
/// the registry directory keeps its mode.
#[test]
fn the_binary_refuses_every_owner_command_and_touches_nothing() {
    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    let registry_dir = data_dir.join("crosschecked_anchor");
    fs::create_dir_all(&registry_dir).expect("registry directory");
    let records_path = registry_dir.join("records.sqlite3");
    rusqlite::Connection::open(&records_path)
        .expect("create registry")
        .execute_batch(REGISTRY_SQL)
        .expect("restore the fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Deliberately loose: a command that ran would tighten it.
        fs::set_permissions(&registry_dir, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let inputs: [PathBuf; 3] =
        ["command.json", "secret.json", "authorization.json"].map(|name| temp.path().join(name));
    for input in &inputs {
        write_owner_only(input, b"{\"never\": \"read\"}");
    }
    let before = snapshot(&records_path);
    let files_before = files_under(temp.path());
    let (temp_files, registry_files) = (listing(temp.path()), listing(&registry_dir));

    for event in EVENTS {
        let package = temp.path().join(format!("{event}.cbor"));
        let output = run_admin(&[
            "crosschecked-anchor-authority",
            event,
            "--data-dir",
            data_dir.to_str().expect("data dir"),
            "--command",
            inputs[0].to_str().expect("command path"),
            "--intermediate-secret-file",
            inputs[1].to_str().expect("secret path"),
            "--governance-authorization",
            inputs[2].to_str().expect("authorization path"),
            "--signed-package-out",
            package.to_str().expect("package path"),
        ]);
        assert_refused(&output, event);
        assert!(!package.exists(), "{event} exported a package");
    }
    assert!(snapshot(&records_path) == before, "registry changed");
    assert_eq!(listing(temp.path()), temp_files);
    assert_eq!(listing(&registry_dir), registry_files);
    assert!(files_under(temp.path()) == files_before, "a file changed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&registry_dir)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "the registry directory was restricted");
    }
}

/// Nothing is opened before the refusal, so inputs that do not exist give the
/// same answer, and a missing data directory is not created.
#[test]
fn the_binary_refuses_before_it_looks_for_any_input() {
    let temp = TempDir::new().expect("temp directory");
    let missing = |name: &str| temp.path().join(name).to_str().expect("path").to_owned();
    for event in EVENTS {
        let output = run_admin(&[
            "crosschecked-anchor-authority",
            event,
            "--data-dir",
            &missing("no-such-data-dir"),
            "--command",
            &missing("no-command.json"),
            "--intermediate-secret-file",
            &missing("no-secret.json"),
            "--governance-authorization",
            &missing("no-authorization.json"),
        ]);
        assert_refused(&output, event);
    }
    assert_eq!(fs::read_dir(temp.path()).expect("temp").count(), 0);
}

/// Malformed input is refused with the same message: parsing happens after
/// the refusal, so the command never reports an input problem instead.
#[test]
fn the_binary_refuses_before_it_validates_any_input() {
    let temp = TempDir::new().expect("temp directory");
    let bad = temp.path().join("bad.json");
    write_owner_only(&bad, b"not json");
    for event in EVENTS {
        let output = run_admin(&[
            "crosschecked-anchor-authority",
            event,
            "--data-dir",
            temp.path().to_str().expect("dir"),
            "--command",
            bad.to_str().expect("path"),
            "--intermediate-secret-file",
            bad.to_str().expect("path"),
            "--governance-authorization",
            bad.to_str().expect("path"),
        ]);
        assert_refused(&output, event);
    }
}

/// The writable registry constructor is compiled only for the library's own
/// unit tests. No shipped source names it, and no feature selects it.
#[test]
fn no_shipped_build_can_open_a_writable_registry() {
    let store = include_str!("../src/crosschecked_anchor_store.rs");
    assert_eq!(store.matches("fn open_mechanics_for_tests").count(), 1);
    assert!(store.contains("    #[cfg(test)]\n    pub(crate) fn open_mechanics_for_tests("));
    for switch in [
        "cfg(feature",
        "cfg!(feature",
        "env::var",
        "env!(",
        "option_env!(",
    ] {
        assert!(
            !store.contains(switch),
            "the registry must not read {switch}"
        );
    }
    for (name, source) in [
        ("main.rs", include_str!("../src/main.rs")),
        ("cli.rs", include_str!("../src/cli.rs")),
        (
            "crosschecked_anchor_authority_admin_cli.rs",
            include_str!("../src/crosschecked_anchor_authority_admin_cli.rs"),
        ),
        (
            "crosschecked_anchor_http.rs",
            include_str!("../src/crosschecked_anchor_http.rs"),
        ),
    ] {
        assert!(
            !source.contains("open_mechanics_for_tests"),
            "{name} names the test-only constructor"
        );
    }
    let manifest = include_str!("../Cargo.toml");
    for removed in ["mechanics", "test-harness"] {
        assert!(!manifest.contains(removed), "manifest mentions {removed}");
    }
}
