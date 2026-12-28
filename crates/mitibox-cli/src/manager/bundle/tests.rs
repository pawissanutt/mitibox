use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use mitibox_protocol::PROTOCOL_VERSION;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{inspect, inspect_installed, install};
use crate::doctor::facts::BINARY_NAMES;

const PIN: &str = "localhost/mitibox-node-shell@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fixture(root: &Path, revision: &str, archive: bool, change: impl FnOnce(&mut Value)) {
    fs::create_dir_all(root.join("bin")).unwrap();
    let archive_path = "images/node-shell.tar";
    let archive_spec = if archive {
        fs::create_dir(root.join("images")).unwrap();
        fs::write(root.join(archive_path), b"node image").unwrap();
        spec(root, archive_path)
    } else {
        Value::Null
    };
    let binaries: Vec<Value> = BINARY_NAMES
        .iter()
        .map(|name| {
            let relative = format!("bin/{name}");
            let path = root.join(&relative);
            fs::write(&path, b"#!/bin/sh\nexit 78\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            let mut description = spec(root, &relative);
            description["name"] = json!(name);
            description
        })
        .collect();
    let mut manifest = json!({
        "schema": "mitibox.bundle.v1",
        "target": format!("{}-unknown-linux-gnu", std::env::consts::ARCH),
        "source_revision": revision,
        "rustc_version": "rustc fixture",
        "protocol_version": PROTOCOL_VERSION,
        "binaries": binaries,
        "images": [{ "profile": "node-shell", "reference": PIN, "required": true, "archive": archive_spec }],
    });
    change(&mut manifest);
    // The package script writes version before the other metadata, so it has a comma.
    let json = serde_json::to_string_pretty(&manifest).unwrap();
    fs::write(
        root.join("bundle.json"),
        format!("{{\n  \"version\": \"0.2.0\",{}\n", &json[1..]),
    )
    .unwrap();
    fs::write(root.join("install.sh"), b"#!/bin/sh\nexit 79\n").unwrap();
    let mut paths = vec![
        "bin/mitibox",
        "bin/mitibox-quotafs",
        "bin/mitiboxd",
        "bundle.json",
        "install.sh",
    ];
    if archive {
        paths.push(archive_path);
    }
    let sums: String = paths
        .into_iter()
        .map(|p| format!("{}  {p}\n", digest(&root.join(p))))
        .collect();
    fs::write(root.join("SHA256SUMS"), sums).unwrap();
}

fn spec(root: &Path, relative: &str) -> Value {
    let path = root.join(relative);
    json!({"path": relative, "sha256": digest(&path), "size": fs::metadata(path).unwrap().len()})
}

fn digest(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

#[test]
fn strict_inspection_checks_hashes_and_identifies_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    fixture(&root, "a", true, |_| {});
    let bundle = inspect(&root).unwrap();
    let expected = digest(&root.join("bundle.json"));
    assert_eq!(bundle.digest, expected);
    assert_eq!(bundle.build, format!("0.2.0-{}", &expected[..12]));
    assert_eq!(bundle.image, PIN);
    let archive = root.join("images/node-shell.tar");
    assert_eq!(bundle.archive, Some(archive.clone()));
    fs::write(&archive, b"not image!").unwrap();
    assert!(inspect(&root)
        .unwrap_err()
        .contains("SHA256 checksum mismatch"));
    assert_eq!(inspect_installed(&root).unwrap().digest, expected);
}

#[test]
fn manifest_rejects_incompatible_or_misleading_entries_even_with_correct_sums() {
    let changes: [fn(&mut Value); 5] = [
        |m| m["target"] = json!("m68k-unknown-linux-gnu"),
        |m| m["protocol_version"]["major"] = json!(PROTOCOL_VERSION.major + 1),
        |m| m["binaries"][0]["path"] = json!("bin/../mitibox"),
        |m| m["images"][0]["required"] = json!(false),
        |m| m["images"][0]["reference"] = json!("localhost/mitibox-node-shell:latest"),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (index, change) in changes.into_iter().enumerate() {
        let root = tmp.path().join(format!("bundle-{index}"));
        fixture(&root, "a", true, change);
        assert!(inspect(&root).is_err(), "invalid fixture {index}");
    }
}

#[test]
fn rejects_checksum_duplicates_and_unchecked_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    fixture(&root, "a", false, |_| {});
    assert!(inspect(&root).unwrap().archive.is_none());
    let path = root.join("SHA256SUMS");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!("{original}{}\n", original.lines().next().unwrap()),
    )
    .unwrap();
    assert!(inspect(&root).unwrap_err().contains("duplicate checksum"));
    fs::write(path, original).unwrap();
    fs::write(root.join("INSTALL.md"), "unchecked").unwrap();
    assert!(inspect(&root)
        .unwrap_err()
        .contains("does not cover INSTALL.md"));
}

#[test]
fn rejects_symbolic_and_hard_links() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    fixture(&root, "a", false, |_| {});
    let linked = tmp.path().join("linked");
    symlink(&root, &linked).unwrap();
    assert!(inspect(&linked).is_err());
    let bin = root.join("bin/mitibox");
    let moved = tmp.path().join("moved");
    fs::rename(&bin, &moved).unwrap();
    symlink(&moved, &bin).unwrap();
    assert!(inspect(&root).is_err());
    fs::remove_file(&bin).unwrap();
    fs::hard_link(&moved, &bin).unwrap();
    assert!(inspect(&root).is_err());
}

#[test]
fn embedded_installer_switches_builds_and_rolls_back_from_versions() {
    let tmp = tempfile::tempdir().unwrap();
    let old_root = tmp.path().join("old bundle");
    let new_root = tmp.path().join("new bundle");
    let prefix = tmp.path().join("local prefix");
    fixture(&old_root, "old", false, |_| {});
    fixture(&new_root, "new", false, |_| {});
    let old = inspect(&old_root).unwrap();
    let new = inspect(&new_root).unwrap();
    install(&old, &prefix).unwrap();
    install(&new, &prefix).unwrap();
    let lib = prefix.join("lib/mitibox");
    let old = inspect(&lib.join("versions").join(old.build)).unwrap();
    install(&old, &prefix).unwrap();
    assert_eq!(
        fs::read_link(lib.join("current")).unwrap(),
        PathBuf::from("versions").join(old.build)
    );
    assert_eq!(
        fs::read_link(lib.join("previous")).unwrap(),
        PathBuf::from("versions").join(new.build)
    );
}

#[test]
fn installer_refuses_changed_source_and_redirected_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    let prefix = tmp.path().join("prefix");
    fixture(&root, "old", false, |_| {});
    let old = inspect(&root).unwrap();
    fixture(&root, "new", false, |_| {});
    assert!(install(&old, &prefix).unwrap_err().contains("changed"));
    assert!(!prefix.exists());
    let new = inspect(&root).unwrap();
    fs::create_dir(&prefix).unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, prefix.join("lib")).unwrap();
    assert!(install(&new, &prefix).is_err());
    assert!(!elsewhere.join("mitibox").exists());
}
