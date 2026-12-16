#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tự cập nhật agent với server giả và hệ thống giả: chữ ký, chống hạ cấp,
//! SHA-256, giới hạn thử lại, lỗi dpkg. Không cài gì thật.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use fm_agent::system::{DesktopUser, Output, Prog, Run, RunError, System};
use fm_agent::update::{self, Applied, Fetch, Updater};
use fm_proto::{AgentUpdate, AgentVersion, PackageHash, SignedManifest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[derive(Clone)]
struct FakeSystem {
    runs: Arc<Mutex<Vec<Run>>>,
    exit: i32,
}

impl System for FakeSystem {
    async fn run(&self, run: &Run) -> Result<Output, RunError> {
        self.runs.lock().unwrap().push(run.clone());
        Ok(Output {
            code: Some(self.exit),
            text: "dpkg output\n".into(),
        })
    }
    fn dpkg_locked(&self) -> bool {
        false
    }
    fn dpkg_interrupted(&self) -> bool {
        false
    }
    fn desktop_users(&self) -> Vec<DesktopUser> {
        Vec::new()
    }
}

#[derive(Clone, Default)]
struct FakeServer {
    files: Arc<Mutex<HashMap<&'static str, Vec<u8>>>>,
    gets: Arc<AtomicU32>,
}

impl Fetch for FakeServer {
    async fn get(&self, path: &'static str, max: usize) -> anyhow::Result<Vec<u8>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        let data = self
            .files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("404 {path}"))?;
        anyhow::ensure!(data.len() <= max, "too large");
        Ok(data)
    }
}

struct Setup {
    key: Ed25519KeyPair,
    server: FakeServer,
    system: FakeSystem,
    dir: PathBuf,
}

impl Setup {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fm-update-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            server: FakeServer::default(),
            system: FakeSystem {
                runs: Arc::default(),
                exit: 0,
            },
            dir,
        }
    }

    /// Đặt gói và chữ ký lên server giả; trả thông báo bản mới tương ứng.
    fn publish(&self, deb: &[u8], version: AgentVersion, signed_sha_of: &[u8]) -> AgentUpdate {
        let digest = ring::digest::digest(&ring::digest::SHA256, signed_sha_of);
        let mut sha = [0u8; 32];
        sha.copy_from_slice(digest.as_ref());
        let sha256 = PackageHash(sha);
        let sig = self
            .key
            .sign(SignedManifest::signed_text(version, &sha256).as_bytes());
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig.as_ref());
        let m = SignedManifest {
            version,
            sha256,
            signature,
        };
        let mut files = self.server.files.lock().unwrap();
        files.insert(update::SIG_PATH, m.to_text().into_bytes());
        files.insert(update::DEB_PATH, deb.to_vec());
        AgentUpdate { version, sha256 }
    }

    fn updater(&self, public_key: Option<[u8; 32]>) -> Updater<FakeSystem, FakeServer> {
        Updater {
            system: self.system.clone(),
            fetch: self.server.clone(),
            public_key,
            current: AgentVersion::new(0, 2, 0),
            state_dir: self.dir.clone(),
            busy: Arc::default(),
        }
    }

    fn trusted(&self) -> Option<[u8; 32]> {
        Some(self.key.public_key().as_ref().try_into().unwrap())
    }

    fn dpkg_runs(&self) -> usize {
        self.system
            .runs
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.prog == Prog::Dpkg)
            .count()
    }
}

const V3: AgentVersion = AgentVersion::new(0, 3, 0);

#[tokio::test]
async fn valid_newer_package_is_installed_once_per_day() {
    let s = Setup::new("ok");
    let deb = b"!<arch>\nnew";
    let offer = s.publish(deb, V3, deb);
    let u = s.updater(s.trusted());
    assert_eq!(u.consider(&offer).await.unwrap(), Applied::Installed(V3));
    assert_eq!(s.dpkg_runs(), 1);
    let run = s.system.runs.lock().unwrap()[0].clone();
    assert!(
        run.env
            .contains(&("DEBIAN_FRONTEND", "noninteractive".into()))
    );

    // Agent khởi động lại mà vẫn là bản cũ (gói lỗi): không thử lại trong 24 giờ.
    assert_eq!(
        u.consider(&offer).await.unwrap(),
        Applied::Skipped("tried in the last 24 hours")
    );
    assert_eq!(s.dpkg_runs(), 1);
    // Lần thử quá 24 giờ trước thì được thử lại.
    let old = fm_agent::unix_now() - update::RETRY_AFTER_S - 1;
    std::fs::write(s.dir.join(update::ATTEMPT_FILE), format!("0.3.0 {old}\n")).unwrap();
    assert_eq!(u.consider(&offer).await.unwrap(), Applied::Installed(V3));
}

#[tokio::test]
async fn nothing_is_fetched_without_a_key_or_a_newer_version() {
    let s = Setup::new("skip");
    let deb = b"!<arch>\nx";
    let offer = s.publish(deb, V3, deb);
    assert_eq!(
        s.updater(None).consider(&offer).await.unwrap(),
        Applied::Skipped("no update public key in this build")
    );
    let same = s.publish(deb, AgentVersion::new(0, 2, 0), deb);
    assert_eq!(
        s.updater(s.trusted()).consider(&same).await.unwrap(),
        Applied::Skipped("not newer")
    );
    assert_eq!(s.server.gets.load(Ordering::SeqCst), 0);
    assert_eq!(s.dpkg_runs(), 0);
}

#[tokio::test]
async fn bad_signature_downgrade_and_wrong_checksum_are_refused() {
    // Ký bằng khóa khác.
    let s = Setup::new("badsig");
    let deb = b"!<arch>\nx";
    let offer = s.publish(deb, V3, deb);
    let other = Setup::new("badsig-other");
    let err = s
        .updater(other.trusted())
        .consider(&offer)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("bad signature"), "{err}");

    // Server báo 0.3.0 nhưng gói ký là bản cũ hơn: không hạ cấp.
    let s = Setup::new("downgrade");
    let mut offer = s.publish(deb, AgentVersion::new(0, 1, 9), deb);
    offer.version = V3;
    let err = s.updater(s.trusted()).consider(&offer).await.unwrap_err();
    assert!(err.to_string().contains("not newer"), "{err}");

    // Gói tải về khác gói đã ký.
    let s = Setup::new("sha");
    let offer = s.publish(b"!<arch>\nswapped", V3, deb);
    let err = s.updater(s.trusted()).consider(&offer).await.unwrap_err();
    assert!(err.to_string().contains("SHA-256"), "{err}");
    assert!(!s.dir.join("fm-agent-update.deb").exists());

    // File chữ ký bị sửa (đổi phiên bản) thì chữ ký hỏng.
    let s = Setup::new("tamper");
    let offer = s.publish(deb, V3, deb);
    {
        let mut files = s.server.files.lock().unwrap();
        let text = String::from_utf8(files[update::SIG_PATH].clone()).unwrap();
        files.insert(
            update::SIG_PATH,
            text.replace("0.3.0", "0.4.0").into_bytes(),
        );
    }
    assert!(s.updater(s.trusted()).consider(&offer).await.is_err());

    assert_eq!(s.dpkg_runs(), 0);
}

#[tokio::test]
async fn dpkg_failure_is_reported_and_not_retried_immediately() {
    let mut s = Setup::new("dpkgfail");
    s.system.exit = 1;
    let deb = b"!<arch>\nx";
    let offer = s.publish(deb, V3, deb);
    let u = s.updater(s.trusted());
    let err = u.consider(&offer).await.unwrap_err();
    assert!(err.to_string().contains("dpkg -i failed"), "{err}");
    assert!(!s.dir.join("fm-agent-update.deb").exists());
    assert_eq!(
        u.consider(&offer).await.unwrap(),
        Applied::Skipped("tried in the last 24 hours")
    );
}
