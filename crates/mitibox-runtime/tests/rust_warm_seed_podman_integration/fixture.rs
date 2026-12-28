use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use mitibox_client::MitiBoxClient;
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    CreateEnvironmentRequest, EnvironmentId, EnvironmentProfile, OperationId, ProjectId, RustBuildBackend,
    RustCompilerCacheMode, RustEnvironmentConfig, RustWarmBuildSettings, RustWarmSeedConfig, RustWarmSeedMode,
    SnapshotId, TrustBoundaryId,
};
use mitibox_runtime::{
    prepare_rust_dependency_bundle, probe_rust_image_toolchain, rust_forge,
    rust_warm_seed::build_forge_target_seed, rust_warm_seed::BuiltRustWarmSeed, BuildRustWarmSeedRequest,
    PodmanRuntime, PodmanRuntimeConfig, PrepareRustDepsRequest, RustDependencyPolicy, RustProfileConfig,
};

use super::super::{
    make_private_dir, resolve_direct_sysroot_cargo, resolve_image_pinned, resolve_local_image_id, resource_profile,
};

pub(super) const EXECUTABLE: &str = "/data/cargo-target/debug/forge-cow-demo";
pub(super) const MARKER: &str = "/data/cargo-target/only-edit";
pub(super) const EXTRA: &str = "/workspace/src/extra.rs";

pub(super) fn request(
    name: &str,
    snapshot_id: &SnapshotId,
    rust: RustEnvironmentConfig,
) -> CreateEnvironmentRequest {
    CreateEnvironmentRequest {
        operation_id: OperationId::parse(format!("forge_cow_{name}_create")).unwrap(),
        snapshot_id: snapshot_id.clone(),
        name: Some(name.to_owned()),
        resources: resource_profile(256),
        declared_services: vec![],
        profile: EnvironmentProfile::RustShell,
        rust: Some(rust),
    }
}

pub(super) fn exec(runtime: &PodmanRuntime, id: &EnvironmentId, argv: &[&str]) -> String {
    let out = runtime.exec_in_environment(id, argv).unwrap();
    assert_eq!(
        out.exit_code, 0,
        "{id} {argv:?} failed:\nstdout={}\nstderr={}",
        out.stdout, out.stderr
    );
    out.stdout
}

pub(super) async fn start(client: &mut MitiBoxClient, name: &str, id: &EnvironmentId, create_us: u128) {
    let started = Instant::now();
    let result = client
        .start_environment(
            OperationId::parse(format!("forge_cow_{name}_start")).unwrap(),
            id.clone(),
        )
        .await
        .unwrap();
    println!(
        "FORGE_COW {name} create_us={create_us} start_us={} validation_us={:?}",
        started.elapsed().as_micros(),
        result
            .environment
            .development
            .and_then(|d| d.timings.start_validation_us)
    );
}

pub(super) fn build(runtime: &PodmanRuntime, name: &str, id: &EnvironmentId, cold: bool) -> String {
    let started = Instant::now();
    if cold {
        // The no-seed reference has no build-settings pin; match the warm request explicitly.
        exec(
            runtime,
            id,
            &["env", "CARGO_INCREMENTAL=1", "cargo", "build", "--offline", "--locked"],
        );
    } else {
        exec(runtime, id, &["cargo", "build", "--offline", "--locked"]);
    }
    println!("FORGE_COW {name} build_us={}", started.elapsed().as_micros());
    exec(runtime, id, &[EXECUTABLE])
}

pub(super) struct Fixture {
    pub state_dir: PathBuf,
    pub src: PathBuf,
    pub project: ProjectId,
    pub runtime: Arc<PodmanRuntime>,
    pub daemon: mitibox_daemon::DaemonHandle,
    pub client: MitiBoxClient,
    pub cold: RustEnvironmentConfig,
    pub warm: RustEnvironmentConfig,
    pub built: BuiltRustWarmSeed,
    pub bundle_dir: PathBuf,
}

pub(super) async fn setup(tmp: &tempfile::TempDir) -> Fixture {
    let binary = std::env::var_os("MITIBOX_TEST_FORGE_BIN").expect("missing Forge binary");
    let plugin = std::env::var_os("MITIBOX_TEST_FORGE_PLUGIN").expect("missing Forge plugin");
    let state_dir = make_private_dir(tmp.path(), "state");
    rust_forge::prepare_files(&state_dir, Path::new(&binary), Path::new(&plugin)).unwrap();
    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image = resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let podman = PathBuf::from("podman");
    let toolchain = probe_rust_image_toolchain(&podman, &resolve_local_image_id(&rust_image))
        .unwrap()
        .to_record(None)
        .unwrap();
    let quotafs_bin = PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs"));
    let project = ProjectId::parse("forge-cow-demo").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project.clone()]);

    // Dependency preparation supports a locked local package with an empty vendor tree.
    let src = make_private_dir(tmp.path(), "project");
    fs::create_dir(src.join("src")).unwrap();
    fs::write(
        src.join("Cargo.toml"),
        "[package]\nname = \"forge-cow-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        src.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"forge-cow-demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let main = src.join("src/main.rs");
    fs::write(
        &main,
        "mod extra; fn main() { println!(\"base:{}\", extra::label()); }\n",
    )
    .unwrap();
    fs::write(
        src.join("src/extra.rs"),
        "pub fn label() -> &'static str { \"present\" }\n",
    )
    .unwrap();

    let started = Instant::now();
    let dep = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: src.clone(),
        project_id: project.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: toolchain.clone(),
        local_registry_dir: None,
        allow_network: false,
        cargo_bin: Some(resolve_direct_sysroot_cargo()),
        git_bin: None,
    })
    .unwrap();
    assert!(dep.manifest.sources.is_empty());
    println!("FORGE_COW prepare_deps_us={}", started.elapsed().as_micros());

    let mut settings = RustWarmBuildSettings::default_for_target(&toolchain.target);
    settings.incremental = Some(true);
    let started = Instant::now();
    let built = build_forge_target_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: src.clone(),
        project_id: project.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: true,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("base".into()),
        build_settings: settings.clone(),
        resources: resource_profile(256),
        snapshot_limits: Default::default(),
        podman_bin: podman,
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap();
    assert!(!built.reused_existing);
    assert_eq!(
        built.manifest.forge_target.as_ref().unwrap().active,
        RustBuildBackend::Forge
    );
    assert_eq!(built.manifest.build_settings.incremental, Some(true));
    assert!(!built.seed_dir.join("payload/data/forge").exists());
    assert!(
        fs::read_dir(built.seed_dir.join("payload/data/cargo-target/debug/incremental"))
            .unwrap()
            .next()
            .is_some()
    );
    println!("FORGE_COW publish_seed_us={}", started.elapsed().as_micros());

    let mut config = PodmanRuntimeConfig::new(&state_dir, node_image);
    config.quotafs_bin = Some(quotafs_bin);
    config.trusted_dev_projects.insert(project.clone());
    config.rust_profile = Some(RustProfileConfig {
        image: rust_image,
        policy,
        compiler_cache_enabled: false,
    });
    let runtime = Arc::new(PodmanRuntime::new(config).unwrap());
    let daemon = MitiBoxDaemon::start(
        DaemonConfig::new(tmp.path().join("sock/mitiboxd.sock")),
        runtime.clone(),
    )
    .await
    .unwrap();
    let client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let cold = RustEnvironmentConfig {
        project_id: project.clone(),
        trust_boundary: boundary,
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: Some(toolchain.toolchain),
        target: Some(toolchain.target),
        backend: RustBuildBackend::Forge,
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: None,
    };
    let mut warm = cold.clone();
    warm.warm_seed = Some(Box::new(RustWarmSeedConfig {
        seed_id: built.manifest.seed_id.clone(),
        mode: RustWarmSeedMode::Require,
        expected_base_snapshot_digest: Some(built.manifest.base_snapshot_digest.clone()),
        expected_base_revision: Some("base".into()),
        build_settings: Some(settings),
        require_cow_mechanism: None,
    }));

    Fixture {
        state_dir,
        src,
        project,
        runtime,
        daemon,
        client,
        cold,
        warm,
        built,
        bundle_dir: dep.bundle_dir,
    }
}
