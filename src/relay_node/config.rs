//! Read-only checks shared by hbbr and idesk-utils check-config.
use hbb_common::{anyhow::Context, bail, ResultType};
use reqwest::Url;
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::hash::sha256;
use std::{
    fs, io::Read, net::IpAddr, path::{Path, PathBuf},
};

pub(crate) struct Settings {
    pub url: String,
    pub uid: String,
    pub token: String,
    pub dir: PathBuf,
}

impl Settings {
    pub(crate) fn from_env() -> ResultType<Self> {
        let required = |key: &str| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .with_context(|| format!("Set {key} for a managed relay"))
        };
        // Validate the destination before even opening the token file. An
        // incomplete managed deployment must never fall back to legacy mode.
        let url = validate_url(&required("IDESK_NODE_URL")?)?;
        let uid = checked_uid(&required("IDESK_NODE_UID")?)?;
        let dir = PathBuf::from(required("IDESK_NODE_DATA_DIR")?);
        let file = PathBuf::from(required("IDESK_NODE_TOKEN_FILE")?);
        for (name, value) in std::env::vars_os() {
            let name = name.to_string_lossy().to_ascii_uppercase().replace('-', "_");
            if !value.is_empty() && matches!(name.as_str(),
                "KEY" | "IDESK_NODE_TOKEN" | "IDESK_SERVER_SECRET" | "CORTENDESK_SERVER_SECRET"
                | "IDESK_PRIVATE_KEY_FILE" | "CORTENDESK_PRIVATE_KEY_FILE"
            ) {
                bail!("Do not pass {name} to a managed relay");
            }
        }
        if !dir.is_absolute() || !file.is_absolute() {
            bail!("Managed relay paths must be absolute");
        }
        if dir.try_exists()? {
            check_directory(&dir)?;
        }
        let token = String::from_utf8(read_node_file(&file, 258, FileRole::Token)?)
            .ok().context("Invalid node token file")?;
        let token = token.trim_end_matches(['\r', '\n']);
        if !(32..=256).contains(&token.len())
            || !token.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!("Invalid node token file");
        }
        Ok(Self { url, uid, dir, token: token.to_owned() })
    }
}

pub(super) fn check_directory(dir: &Path) -> ResultType<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        bail!("Node data path must be a directory, not a symlink");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o7777 != 0o700 {
            bail!("Node data directory must have mode 0700");
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum FileRole {
    Token,
    State,
}

pub(super) fn read_private(path: &Path, limit: u64) -> ResultType<Vec<u8>> {
    read_node_file(path, limit, FileRole::State)
}

fn read_node_file(path: &Path, limit: u64, role: FileRole) -> ResultType<Vec<u8>> {
    #[cfg(not(unix))]
    let _ = role;
    #[cfg(not(unix))]
    if !fs::symlink_metadata(path)?.is_file() {
        bail!("Expected a regular node file");
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use hbb_common::libc::{O_NOFOLLOW, O_NONBLOCK};
        use std::os::unix::fs::OpenOptionsExt;
        // Reject symlinks at open, and don't block on a FIFO before fstat.
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Expected a regular node file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        match role {
            FileRole::Token if !matches!(mode, 0o400 | 0o600) => bail!("Node token must have mode 0400 or 0600"),
            FileRole::State if mode != 0o600 => bail!("Node state files must have mode 0600"),
            _ => {}
        }
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("Node file exceeds size limit");
    }
    Ok(bytes)
}

pub(super) fn checked_uid(raw: &str) -> ResultType<String> {
    let uid = uuid::Uuid::parse_str(raw).ok().context("Invalid node or instance UUID")?;
    if uid.is_nil() || !raw.eq_ignore_ascii_case(&uid.to_string()) {
        bail!("Expected a non-empty hyphenated UUID");
    }
    Ok(uid.to_string())
}

/// Check the original authority too: URL parsers normalize 127.1, octal
/// addresses and other spellings to loopback before exposing the host.
pub(crate) fn validate_url(raw: &str) -> ResultType<String> {
    let invalid = "Expected an HTTPS node URL or explicit HTTP loopback";
    if raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains(['\\', '?', '#'])
    {
        bail!(invalid);
    }
    let (scheme, rest) = raw.split_once("://").context(invalid)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '%']) || authority.ends_with(':') {
        bail!(invalid);
    }
    let url = Url::parse(raw).ok().context(invalid)?;
    let host = url.host_str().context(invalid)?;
    let original_host = if authority.ends_with(']') {
        authority
    } else {
        authority.rsplit_once(':').map_or(authority, |(host, _)| host)
    };
    if url.port() == Some(0) || host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        || (host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
            && !original_host.eq_ignore_ascii_case(host))
    {
        bail!(invalid);
    }
    match scheme.to_ascii_lowercase().as_str() {
        "https" => {}
        "http" if matches!(original_host, "127.0.0.1" | "[::1]") => {}
        _ => bail!(invalid),
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn fingerprint(key: &str) -> ResultType<String> {
    let bytes = base64::decode(key).ok().context("Malformed node public key")?;
    if bytes.len() != 32 || base64::encode(&bytes) != key || bytes.iter().all(|&b| b == 0) {
        bail!("Expected a non-empty 32-byte public key");
    }
    Ok(hex(&sha256::hash(&bytes).0))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Config {
    pub schema: u32,
    pub node_uid: String,
    pub name: String,
    pub enabled: bool,
    pub config_version: u64,
    pub public_key: String,
    #[serde(default)]
    pub relay_ticket_mode: idesk_server::relay_ticket::RelayTicketMode,
    pub relay_group: String,
    pub advertise: Advertise,
    pub listen: Listen,
    pub limits: Limits,
    pub poll_interval: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Advertise {
    host: String,
    port: u16,
    ws_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Listen {
    pub host: Option<IpAddr>,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Limits {
    pub single: usize,
    pub total: usize,
    pub slow_down: bool,
    pub slow_after: usize,
    pub slow_above: usize,
    pub slow_to: usize,
}

impl Config {
    pub(super) fn validate(&self, uid: &str) -> ResultType<()> {
        if self.schema != 1 || self.node_uid != uid || self.config_version == 0
            || self.name.trim().is_empty() || self.name.chars().count() > 100
            || self.relay_group.trim().is_empty() || self.relay_group.chars().count() > 64
            || !(1..=300).contains(&self.poll_interval)
            || !(1..=65533).contains(&self.listen.port)
        {
            bail!("Invalid node configuration");
        }
        fingerprint(&self.public_key)?;
        if crate::common::relay_endpoint(&self.advertise.host, self.advertise.port).is_none() {
            bail!("Invalid node advertised address");
        }
        if let Some(ws) = &self.advertise.ws_url {
            let url = Url::parse(ws).ok().context("Invalid node WSS URL")?;
            if ws.len() > 2048 || url.scheme() != "wss" || url.host_str().is_none()
                || !url.username().is_empty() || url.password().is_some() || url.port() == Some(0)
                || url.fragment().is_some()
            {
                bail!("Invalid node WSS URL");
            }
        }
        let limits = self.limits;
        for rate in [limits.single, limits.total, limits.slow_to] {
            if !(1..=100_000).contains(&rate) || rate.checked_mul(1024 * 1024).is_none() {
                bail!("Invalid node bandwidth");
            }
        }
        if !(1..=10080).contains(&limits.slow_after) || !(1..=100).contains(&limits.slow_above) {
            bail!("Invalid node downgrade rules");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_loopback_can_use_plain_http() {
        assert_eq!(validate_url("HtTpS://A.example/").unwrap(), "https://a.example");
        assert_eq!(validate_url("HTTP://[::1]/").unwrap(), "http://[::1]");
        assert!(validate_url("Http://a.example").is_err());
        for url in ["http://127.0.0.1:80", "http://[::1]:8080/a", "https://a.example/idesk/"] {
            assert!(validate_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://localhost", "http://127.1", "http://127.0.0.2", "http://0177.0.0.1",
            "http://2130706433", "http://[::ffff:7f00:1]", "http://a.example", "http://127.0.0.1@a",
            "http://[::1]:0", "http://127.0.0.1:", "https://@a", "https://a/#", "https://a/?x",
            "https://user:pw@a", "https://a\\@b", "https://a\n", "https:///a", "ftp://a",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
        assert_eq!(validate_url("https://A.example/prefix///").unwrap(), "https://a.example/prefix");
    }

    #[cfg(unix)]
    #[test]
    fn node_files_reject_links_and_non_regular_descriptors() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        let link = dir.path().join("link");
        fs::write(&regular, b"node").unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&regular, &link).unwrap();
        for role in [FileRole::Token, FileRole::State] {
            assert_eq!(read_node_file(&regular, 4, role).unwrap(), b"node");
            assert!(read_node_file(&regular, 3, role).is_err());
            assert!(read_node_file(&link, 4, role).is_err());
            assert_eq!(read_node_file(dir.path(), 4, role).unwrap_err().to_string(),
                "Expected a regular node file");
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_only_mount_mode_is_allowed_only_for_tokens() {
        use std::os::unix::fs::PermissionsExt;
        let file = tempfile::NamedTempFile::new().unwrap();
        for mode in [0o400, 0o600, 0o640, 0o604, 0o700, 0o4600, 0o2600, 0o1600] {
            fs::set_permissions(file.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(read_node_file(file.path(), 1, FileRole::Token).is_ok(), matches!(mode, 0o400 | 0o600));
            assert_eq!(read_private(file.path(), 1).is_ok(), mode == 0o600);
        }
    }

    #[test]
    fn rejects_private_empty_and_malformed_public_keys() {
        for bad in ["", "_", "-", "ab", &base64::encode([1; 64]), &base64::encode([0; 32])] {
            assert!(fingerprint(bad).is_err());
        }
        assert_eq!(fingerprint(&base64::encode([7; 32])).unwrap().len(), 64);
    }
}
