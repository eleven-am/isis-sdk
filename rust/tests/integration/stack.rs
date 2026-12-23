//! The seeded world and the itstack helper that seeds it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Origins {
    pub issuer: String,
    pub envoy: String,
    pub web_redirect: String,
    pub web_post_logout: String,
    pub upstream_address: String,
    pub apps_address: String,
}

#[derive(Debug, Deserialize)]
pub struct Admin {
    pub user_key: String,
}

#[derive(Debug, Deserialize)]
pub struct HostedApplication {
    pub host: String,
}

#[derive(Debug, Deserialize)]
pub struct WebApplication {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Deserialize)]
pub struct PublicApplication {
    pub client_id: String,
}

#[derive(Debug, Deserialize)]
pub struct Applications {
    pub plain: HostedApplication,
    pub vault: HostedApplication,
    pub web: WebApplication,
    pub public: PublicApplication,
}

#[derive(Debug, Deserialize)]
pub struct Resource {
    pub uri: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Deserialize)]
pub struct Resources {
    pub vault: Resource,
    pub other: Resource,
    pub target: Resource,
}

#[derive(Debug, Deserialize)]
pub struct SecretService {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Deserialize)]
pub struct KeyService {
    pub client_id: String,
    pub key_id: String,
    pub private_key_pkcs8_pem: String,
}

#[derive(Debug, Deserialize)]
pub struct Services {
    pub secret: SecretService,
    pub key: KeyService,
}

#[derive(Debug, Deserialize)]
pub struct World {
    pub origins: Origins,
    pub admin: Admin,
    pub applications: Applications,
    pub resources: Resources,
    pub services: Services,
    pub scopes: HashMap<String, String>,
}

impl World {
    /// The scope name seeded for a short name such as `things.read`.
    pub fn scope(&self, name: &str) -> String {
        self.scopes
            .get(name)
            .unwrap_or_else(|| panic!("the seeded world declares no scope {name}"))
            .clone()
    }
}

pub struct Stack {
    pub world: World,
    pub itstack: PathBuf,
}

static STACK: OnceLock<Option<Stack>> = OnceLock::new();

fn target_directory() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"),
        PathBuf::from,
    )
}

fn build_itstack() -> PathBuf {
    let directory = target_directory();
    std::fs::create_dir_all(&directory).expect("the target directory");
    let binary = directory.join("itstack");
    let go_module = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("go");
    let built = Command::new("go")
        .args(["build", "-tags", "integration", "-o"])
        .arg(&binary)
        .arg("./integration/cmd/itstack")
        .current_dir(go_module)
        .status()
        .expect("go builds itstack");
    assert!(built.success(), "itstack did not build");
    binary
}

fn build_and_seed() -> Stack {
    let itstack = build_itstack();
    let output = Command::new(&itstack)
        .arg("seed")
        .output()
        .expect("the itstack helper runs");
    assert!(
        output.status.success(),
        "itstack seed failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Stack {
        world: serde_json::from_slice(&output.stdout).expect("the seeded world"),
        itstack,
    }
}

/// The seeded stack, or `None` when `ISIS_SDK_IT_ISSUER` is not set and the scenarios skip.
pub fn stack() -> Option<&'static Stack> {
    STACK
        .get_or_init(|| {
            std::env::var("ISIS_SDK_IT_ISSUER")
                .is_ok_and(|issuer| !issuer.is_empty())
                .then(build_and_seed)
        })
        .as_ref()
}
