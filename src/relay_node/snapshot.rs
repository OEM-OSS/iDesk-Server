//! The first registration and every restart must present the same instance.
use super::config::{check_directory, checked_uid, fingerprint, hex, read_private, Config, Settings};
use hbb_common::{anyhow::Context, bail, ResultType};
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::auth::hmacsha256;
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

const INSTANCE: &str = "instance_uid";
const SNAPSHOT: &str = "node_snapshot.json";
pub(super) const MAX_BODY: usize = 64 * 1024;

fn sync_directory(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn write_private(dir: &Path, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let mut file = builder.tempfile_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(super) fn instance_uid(dir: &Path) -> ResultType<String> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    check_directory(dir)?;
    let path = dir.join(INSTANCE);
    if !path.try_exists()? {
        let uid = uuid::Uuid::new_v4().to_string();
        let file = write_private(dir, uid.as_bytes())?;
        match file.persist_noclobber(&path) {
            Ok(_) => {}
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.error.into()),
        }
        sync_directory(dir)?;
    }
    let bytes = read_private(&path, 38)?;
    checked_uid(std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']))
}

fn binding(settings: &Settings, instance: &str) -> String {
    let mut state = hmacsha256::State::init(settings.token.as_bytes());
    state.update(format!("idesk-node-v1\n{}\n{instance}", settings.uid).as_bytes());
    hex(&state.finalize().0)
}

#[derive(Serialize, Deserialize)]
pub(super) struct Snapshot {
    schema: u32,
    node_uid: String,
    instance_uid: String,
    node_url: String,
    token_binding: String,
    pub key_fingerprint: String,
    pub revoked: bool,
    config_version: u64,
    pub config: Config,
}

impl Snapshot {
    pub fn new(settings: &Settings, instance: &str, config: Config) -> ResultType<Self> {
        config.validate(&settings.uid)?;
        Ok(Self {
            schema: 1,
            node_uid: settings.uid.clone(),
            instance_uid: instance.to_owned(),
            node_url: settings.url.clone(),
            token_binding: binding(settings, instance),
            key_fingerprint: fingerprint(&config.public_key)?,
            revoked: false,
            config_version: config.config_version,
            config,
        })
    }

    pub fn load(settings: &Settings, instance: &str) -> ResultType<Option<Self>> {
        let path = settings.dir.join(SNAPSHOT);
        if !path.try_exists()? {
            return Ok(None);
        }
        let data = read_private(&path, MAX_BODY as u64)?;
        let saved: Self = serde_json::from_slice(&data)?;
        if saved.schema != 1 || saved.node_uid != settings.uid
            || saved.node_url != settings.url || saved.instance_uid != instance
            || saved.config_version != saved.config.config_version
            || saved.key_fingerprint != fingerprint(&saved.config.public_key)?
            || saved.token_binding != binding(settings, instance)
        {
            bail!("The saved relay configuration does not match this deployment");
        }
        saved.config.validate(&settings.uid)?;
        Ok(Some(saved))
    }

    pub fn save(&self, dir: &Path) -> ResultType<()> {
        let data = serde_json::to_vec(self)?;
        if data.len() > MAX_BODY {
            bail!("Node snapshot exceeds size limit");
        }
        let tmp = write_private(dir, &data)?;
        tmp.persist(dir.join(SNAPSHOT)).map_err(|e| e.error)?;
        sync_directory(dir).context("Failed to sync node directory")
    }
}

// When a disabled/revoked replacement cannot be written, remove the
// previous enabled snapshot so a restart cannot silently reopen the node.
pub(super) fn invalidate(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(SNAPSHOT)) {
        Ok(()) => sync_directory(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_registration_reuses_identity_and_never_overwrites_damage() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("relay");
        let uid = instance_uid(&dir).unwrap();
        assert_eq!(instance_uid(&dir).unwrap(), uid);
        fs::write(dir.join(INSTANCE), "damaged").unwrap();
        assert!(instance_uid(&dir).is_err());
        assert_eq!(fs::read_to_string(dir.join(INSTANCE)).unwrap(), "damaged");
    }

    #[test]
    fn snapshots_are_bound_to_the_registration_and_keep_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let mut settings = Settings {
            url: "https://example.org".into(),
            uid: uuid::Uuid::new_v4().to_string(),
            dir: temp.path().join("relay"),
            token: "a".repeat(48),
        };
        let instance = instance_uid(&settings.dir).unwrap();
        let cfg = serde_json::from_value(serde_json::json!({
            "schema": 1, "node_uid": settings.uid, "name": "B", "enabled": true,
            "config_version": 3, "public_key": base64::encode([7; 32]), "relay_group": "default",
            "advertise": {"host":"relay.example.org", "port":32117},
            "listen": {"host":"0.0.0.0", "port":21117}, "poll_interval":15,
            "limits": {"single":128, "total":1024, "slowDown":true,
                       "slowAfter":30, "slowAbove":66, "slowTo":32}
        })).unwrap();
        let mut snapshot = Snapshot::new(&settings, &instance, cfg).unwrap();
        snapshot.save(&settings.dir).unwrap();
        snapshot.revoked = true;
        snapshot.save(&settings.dir).unwrap();
        assert!(Snapshot::load(&settings, &instance).unwrap().unwrap().revoked);
        let path = settings.dir.join(SNAPSHOT);
        assert!(!fs::read_to_string(&path).unwrap().contains(&settings.token));
        assert!(Snapshot::load(&settings, "different-instance").is_err());
        settings.token = "b".repeat(48);
        assert!(Snapshot::load(&settings, &instance).is_err());
        settings.token = "a".repeat(48);
        settings.url.push_str("/elsewhere");
        assert!(Snapshot::load(&settings, &instance).is_err());
        settings.url = "https://example.org".into();
        fs::write(path, "{broken").unwrap();
        assert!(Snapshot::load(&settings, &instance).is_err());
    }
}
