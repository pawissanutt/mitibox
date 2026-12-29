use std::collections::BTreeMap;
use std::ffi::CStr;

use mitibox_protocol::{negotiate_version, ProtocolVersion, MIN_SUPPORTED_MINOR, PROTOCOL_VERSION};
use mitibox_runtime::PinnedImageRef;
use serde::Deserialize;

use crate::doctor::facts::{BINARY_NAMES, BUNDLE_SCHEMA};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    schema: String,
    pub(super) version: String,
    target: String,
    source_revision: String,
    rustc_version: String,
    protocol_version: ProtocolVersion,
    binaries: Vec<Binary>,
    images: Vec<Image>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binary {
    name: String,
    path: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    profile: String,
    pub(super) reference: String,
    required: bool,
    // A missing field is not the same as an explicit null in the package format.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) archive: Option<FileSpec>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSpec {
    pub(super) path: String,
    pub(super) sha256: String,
    pub(super) size: u64,
}

pub(super) type Files<'a> = BTreeMap<&'a str, (&'a str, u64)>;

pub(super) fn parse(raw: &[u8]) -> Result<Manifest, String> {
    let text = std::str::from_utf8(raw).map_err(|e| format!("bundle.json: {e}"))?;
    let manifest: Manifest = serde_json::from_str(text).map_err(|e| format!("bundle.json: {e}"))?;
    if manifest.schema != BUNDLE_SCHEMA {
        return Err(format!("unsupported bundle schema {}", manifest.schema));
    }
    if !valid_version(&manifest.version) {
        return Err("bundle.json has an invalid version".into());
    }
    let target = host_target()?;
    if manifest.target != target {
        return Err(format!(
            "bundle target {} does not match {target}",
            manifest.target
        ));
    }
    negotiate_version(
        manifest.protocol_version,
        PROTOCOL_VERSION,
        MIN_SUPPORTED_MINOR,
    )
    .map_err(|e| e.message)?;
    if manifest.source_revision.is_empty() || manifest.rustc_version.is_empty() {
        return Err("bundle.json must identify its source revision and Rust compiler".into());
    }
    // The trusted shell installer reads these three strings by line, not with a JSON parser.
    // Check that it will interpret them the same way before reporting the build for approval.
    for (key, value) in [
        ("schema", BUNDLE_SCHEMA),
        ("version", &manifest.version),
        ("target", &target),
    ] {
        let prefix = format!("  \"{key}\": \"");
        let mut values = text.split('\n').filter_map(|line| {
            let rest = line.strip_prefix(&prefix)?;
            let (value, end) = rest.split_once('"')?;
            (end == "," || (key != "version" && end.is_empty())).then_some(value)
        });
        if values.next() != Some(value) || values.next().is_some() {
            return Err(format!(
                "bundle.json does not use the package format for {key}"
            ));
        }
    }
    Ok(manifest)
}

impl Manifest {
    pub(super) fn files(&self) -> Result<Files<'_>, String> {
        let mut files = Files::new();
        for bin in &self.binaries {
            if !BINARY_NAMES.contains(&bin.name.as_str()) || bin.path != format!("bin/{}", bin.name)
            {
                return Err(format!(
                    "unexpected binary name or path: {} ({})",
                    bin.name, bin.path
                ));
            }
            insert(&mut files, &bin.path, &bin.sha256, bin.size)?;
        }
        if files.len() != BINARY_NAMES.len() {
            return Err("bundle.json must list all three MitiBox binaries".into());
        }
        let mut seen_node = false;
        let mut seen_rust = false;
        for image in &self.images {
            match image.profile.as_str() {
                "node-shell" if image.required && !seen_node => seen_node = true,
                "rust-shell" if !image.required && !seen_rust => seen_rust = true,
                profile => {
                    return Err(format!(
                        "unexpected, repeated or wrongly marked image profile {profile}"
                    ))
                }
            }
            validate_pin(&image.reference)?;
            if let Some(archive) = &image.archive {
                if archive.path != format!("images/{}.tar", image.profile) {
                    return Err(format!(
                        "unexpected {} archive path: {}",
                        image.profile, archive.path
                    ));
                }
                insert(&mut files, &archive.path, &archive.sha256, archive.size)?;
            }
        }
        if !seen_node {
            return Err("bundle.json must list node-shell as a required image".into());
        }
        Ok(files)
    }

    pub(super) fn node_image(&self) -> Result<&Image, String> {
        self.images
            .iter()
            .find(|i| i.profile == "node-shell" && i.required)
            .ok_or_else(|| "bundle.json must list node-shell as a required image".into())
    }

    pub(super) fn rust_image(&self) -> Option<&Image> {
        self.images.iter().find(|i| i.profile == "rust-shell")
    }
}

fn validate_pin(reference: &str) -> Result<(), String> {
    let repo = PinnedImageRef::parse(reference).map_err(|e| e.message)?;
    let repo = repo.repository();
    if !repo.as_bytes()[0].is_ascii_alphanumeric() && !repo.starts_with('[')
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-:[]".contains(&b))
        || repo.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(format!("invalid image repository {repo}"));
    }
    Ok(())
}

fn insert<'a>(
    files: &mut Files<'a>,
    path: &'a str,
    hash: &'a str,
    size: u64,
) -> Result<(), String> {
    if size == 0 || !valid_hash(hash) || files.insert(path, (hash, size)).is_some() {
        return Err(format!(
            "invalid or duplicate file entry for {path} in bundle.json"
        ));
    }
    Ok(())
}

pub(super) fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && lowercase_hex(hash)
}

pub(super) fn lowercase_hex(hash: &str) -> bool {
    hash.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn valid_version(version: &str) -> bool {
    (1..=128).contains(&version.len())
        && version.as_bytes()[0].is_ascii_alphanumeric()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
}

fn host_target() -> Result<String, String> {
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: `uname` initializes the writable object and NUL-terminates its fields on success.
    let uts = unsafe {
        if libc::uname(uts.as_mut_ptr()) != 0 {
            return Err(format!(
                "cannot identify host target: {}",
                std::io::Error::last_os_error()
            ));
        }
        uts.assume_init()
    };
    // SAFETY: these are NUL-terminated fields from a successful `uname`.
    let sys = unsafe { CStr::from_ptr(uts.sysname.as_ptr()) }.to_string_lossy();
    let arch = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }.to_string_lossy();
    if sys != "Linux" {
        return Err(format!("Linux bundle cannot be installed on {sys}"));
    }
    Ok(format!("{arch}-unknown-linux-gnu"))
}
