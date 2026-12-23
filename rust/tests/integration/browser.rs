//! A browser session driven through the itstack helper.
//!
//! The helper signs the seeded administrator in (waiting for a fresh TOTP window), follows
//! redirects up to a prefix, and keeps its cookies in a jar file. Sign-ins are serialised across
//! scenarios because the authenticator accepts each code once.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Mutex;

use crate::stack::Stack;

static SIGN_INS: Mutex<()> = Mutex::const_new(());
static NEXT_JAR: AtomicU64 = AtomicU64::new(0);

pub struct Browser {
    itstack: PathBuf,
    jar: PathBuf,
}

impl Browser {
    pub fn new(stack: &Stack) -> Self {
        let jar = std::env::temp_dir().join(format!(
            "isis-sdk-rust-jar-{}-{}",
            std::process::id(),
            NEXT_JAR.fetch_add(1, Ordering::SeqCst)
        ));
        Self {
            itstack: stack.itstack.clone(),
            jar,
        }
    }

    async fn run(&self, arguments: Vec<String>) -> String {
        let _turn = SIGN_INS.lock().await;
        let binary = self.itstack.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(binary)
                .args(arguments)
                .output()
                .expect("the itstack helper runs")
        })
        .await
        .expect("the helper finishes");
        assert!(
            output.status.success(),
            "itstack failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("text output")
            .trim()
            .to_owned()
    }

    /// Follows `location` as the signed-in administrator until a URL starting with `stop_at`, and
    /// returns that URL.
    pub async fn browse(&self, location: &str, stop_at: &str) -> String {
        self.run(vec![
            "browse".to_owned(),
            location.to_owned(),
            "--stop-at".to_owned(),
            stop_at.to_owned(),
            "--jar".to_owned(),
            self.jar.display().to_string(),
        ])
        .await
    }

    /// Whether the issuer still considers the session signed in.
    pub async fn signed_in(&self) -> bool {
        self.run(vec![
            "signed-in".to_owned(),
            "--jar".to_owned(),
            self.jar.display().to_string(),
        ])
        .await
            == "true"
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.jar);
    }
}
