//! Khóa và chữ ký gói agent cho tự cập nhật (bước 3.3). Định dạng file chữ ký
//! ở `fm_proto::update`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail, ensure};
use fm_proto::update::parse_public_key;
use fm_proto::{AgentVersion, PackageHash, SignedManifest, hex};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

const KEY_MAGIC: &str = "fm-agent-update-key v1";
const PUB_FILE: &str = "deploy/agent-update.pub";

fn root() -> anyhow::Result<PathBuf> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask has no parent directory")?
        .to_owned())
}

struct Args {
    key: Option<PathBuf>,
    version: Option<AgentVersion>,
    out: Option<PathBuf>,
    positional: Vec<String>,
}

fn parse_args(args: &[String]) -> anyhow::Result<Args> {
    let mut out = Args {
        key: None,
        version: None,
        out: None,
        positional: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--key" => out.key = Some(PathBuf::from(value()?)),
            "--version" => out.version = Some(value()?.parse().context("invalid --version")?),
            "--out" => out.out = Some(PathBuf::from(value()?)),
            s if s.starts_with("--") => bail!("unknown option {s}"),
            s => out.positional.push(s.to_owned()),
        }
    }
    Ok(out)
}

fn load_key(path: &Path) -> anyhow::Result<Ed25519KeyPair> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut lines = text.lines();
    ensure!(
        lines.next() == Some(KEY_MAGIC),
        "{} is not a signing key",
        path.display()
    );
    let der = lines
        .next()
        .and_then(|l| hex::decode(l.trim()))
        .context("key file is malformed")?;
    Ed25519KeyPair::from_pkcs8(&der).map_err(|_| anyhow::anyhow!("key file is malformed"))
}

pub fn keygen(args: &[String]) -> anyhow::Result<()> {
    let args = parse_args(args)?;
    let key_path = args.key.context("missing --key <file>")?;
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("cannot generate key"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("cannot load generated key"))?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&key_path)
        .with_context(|| format!("create {} (refusing to overwrite)", key_path.display()))?;
    writeln!(file, "{KEY_MAGIC}\n{}", hex::encode(pkcs8.as_ref()))?;
    file.sync_all()?;

    let public = hex::encode(pair.public_key().as_ref());
    let pub_path = root()?.join(PUB_FILE);
    let old = std::fs::read_to_string(&pub_path).unwrap_or_default();
    let comments: String = old
        .lines()
        .filter(|l| l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&pub_path, format!("{comments}{public}\n"))
        .with_context(|| format!("write {}", pub_path.display()))?;
    println!(
        "private key: {} (keep it offline, never commit it)",
        key_path.display()
    );
    println!("public key:  {public}");
    println!("written to {PUB_FILE}: commit it and rebuild the agent package");
    Ok(())
}

/// Phiên bản trong control của gói (`0.2.0-1` → `0.2.0`).
fn deb_version(deb: &Path) -> anyhow::Result<AgentVersion> {
    let out = Command::new("dpkg-deb")
        .arg("--field")
        .arg(deb)
        .arg("Version")
        .output()
        .context("dpkg-deb not found; pass --version X.Y.Z")?;
    ensure!(
        out.status.success(),
        "dpkg-deb failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).context("dpkg-deb output is not text")?;
    let upstream = text.trim().split('-').next().unwrap_or_default();
    upstream
        .parse()
        .with_context(|| format!("package version {:?} is not MAJOR.MINOR.PATCH", text.trim()))
}

pub fn sign(args: &[String]) -> anyhow::Result<()> {
    let args = parse_args(args)?;
    let key_path = args.key.context("missing --key <file>")?;
    let [deb] = args.positional.as_slice() else {
        bail!("give exactly one .deb file");
    };
    let deb = PathBuf::from(deb);
    let bytes = std::fs::read(&deb).with_context(|| format!("read {}", deb.display()))?;
    ensure!(
        bytes.starts_with(b"!<arch>\n"),
        "{} is not a .deb file",
        deb.display()
    );
    let version = match args.version {
        Some(v) => v,
        None => deb_version(&deb)?,
    };
    let pair = load_key(&key_path)?;

    // Khóa phải khớp khóa công khai mà agent được build kèm.
    let pub_text = std::fs::read_to_string(root()?.join(PUB_FILE))
        .with_context(|| format!("read {PUB_FILE}"))?;
    let expected = parse_public_key(&pub_text)?
        .with_context(|| format!("{PUB_FILE} has no key; run cargo xtask update-keygen first"))?;
    ensure!(
        pair.public_key().as_ref() == expected.as_slice(),
        "this key does not match {PUB_FILE}"
    );

    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest.as_ref());
    let sha256 = PackageHash(sha);
    let message = SignedManifest::signed_text(version, &sha256);
    let sig = pair.sign(message.as_bytes());
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig.as_ref());
    let manifest = SignedManifest {
        version,
        sha256,
        signature,
    };
    // Tự kiểm tra lại như agent sẽ làm.
    UnparsedPublicKey::new(&ED25519, expected)
        .verify(manifest.message().as_bytes(), &manifest.signature)
        .map_err(|_| anyhow::anyhow!("signature does not verify"))?;

    let (deb_out, sig_out) = match &args.out {
        Some(dir) => {
            std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
            let deb_out = dir.join("fm-agent.deb");
            std::fs::write(&deb_out, &bytes)
                .with_context(|| format!("write {}", deb_out.display()))?;
            (deb_out, dir.join("fm-agent.deb.sig"))
        }
        None => {
            let mut sig = deb.clone().into_os_string();
            sig.push(".sig");
            (deb.clone(), PathBuf::from(sig))
        }
    };
    std::fs::write(&sig_out, manifest.to_text())
        .with_context(|| format!("write {}", sig_out.display()))?;
    println!("signed {} version {version}", deb_out.display());
    println!("sha256 {sha256}");
    println!("signature {}", sig_out.display());
    Ok(())
}
