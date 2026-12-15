//! `/etc/fm-agent/config.toml`: địa chỉ server và đường dẫn chứng chỉ.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_DIR: &str = "/etc/fm-agent";
pub const CONFIG_FILE: &str = "config.toml";
pub const CA_FILE: &str = "ca.crt";
pub const CERT_FILE: &str = "agent.crt";
pub const KEY_FILE: &str = "agent.key";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// `host:port` của gateway, ví dụ `fm.cba-ops:8443`.
    pub server: String,
    /// CA nội bộ của server, được ghim; agent không tin CA của hệ thống.
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl AgentConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
    }

    pub fn to_toml(&self) -> anyhow::Result<String> {
        Ok(toml::to_string(self)?)
    }
}
