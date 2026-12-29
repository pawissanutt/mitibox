//! Verify and apply unpacked, local bundles without using any program from the bundle.

mod image;
mod installer;
mod manifest;
#[cfg(test)]
mod tests;
mod tree;

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Bundle {
    pub root: PathBuf,
    pub build: String,
    pub version: String,
    pub image: String,
    /// The optional image for Rust environments.
    pub rust_image: Option<String>,
    pub archive: Option<PathBuf>,
    pub digest: String,
}

pub fn inspect(root: &Path) -> Result<Bundle, String> {
    inspect_tree(root, true).map(|(bundle, _)| bundle)
}

/// For read-only checks of an installed build. Validates the manifest, binary contents and archive
/// paths/sizes, but does not rehash image archives. Cannot be used to approve a bundle change.
pub(super) fn inspect_installed(root: &Path) -> Result<Bundle, String> {
    inspect_tree(root, false).map(|(bundle, _)| bundle)
}

pub fn install(bundle: &Bundle, prefix: &Path) -> Result<(), String> {
    installer::install(bundle, prefix)
}

pub fn prepare_image(bundle: &Bundle) -> Result<(), String> {
    image::prepare(bundle)
}

pub(super) fn image_present(bundle: &Bundle) -> Result<bool, String> {
    image::is_present(bundle)
}

/// Whether local rootless Podman has this pinned image. Loads and creates nothing.
pub(super) fn pinned_image_present(reference: &str) -> Result<bool, String> {
    image::is_pinned_present(reference)
}

pub(super) fn check_prefix(prefix: &Path) -> Result<(), String> {
    installer::checked_prefix(prefix).map(|_| ())
}

fn inspect_tree(
    root: &Path,
    hash_archives: bool,
) -> Result<(Bundle, Option<manifest::FileSpec>), String> {
    let root = tree::absolute_dir(root, false)?;
    let result = verify_tree(&root, hash_archives);
    result.map_err(|e| format!("invalid bundle at {}: {e}", root.display()))
}

fn verify_tree(
    root: &Path,
    hash_archives: bool,
) -> Result<(Bundle, Option<manifest::FileSpec>), String> {
    let raw = tree::read_small(&root.join("bundle.json"))?;
    let manifest = manifest::parse(&raw)?;
    let files = manifest.files()?;
    tree::verify(root, &files, &raw, hash_archives)?;
    let node = manifest.node_image()?;
    let digest = hex::encode(Sha256::digest(&raw));
    Ok((
        Bundle {
            root: root.to_owned(),
            build: format!("{}-{}", manifest.version, &digest[..12]),
            version: manifest.version.clone(),
            image: node.reference.clone(),
            rust_image: manifest.rust_image().map(|i| i.reference.clone()),
            archive: node.archive.as_ref().map(|a| root.join(&a.path)),
            digest,
        },
        node.archive.clone(),
    ))
}

fn require_same(approved: &Bundle, checked: &Bundle) -> Result<(), String> {
    if approved == checked {
        Ok(())
    } else {
        Err(format!(
            "bundle at {} changed; inspect and approve it again",
            approved.root.display()
        ))
    }
}
