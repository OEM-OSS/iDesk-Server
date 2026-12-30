//! The first registration and every restart must present the same instance.
use super::config::{check_directory, checked_uid, fingerprint, hex, read_private, Config, Settings};
use hbb_common::{anyhow::Context, bail, log, ResultType};
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::{auth::hmacsha256, hash::sha256};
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
    read_instance(dir)
}

fn read_instance(dir: &Path) -> ResultType<String> {
    let bytes = read_private(&dir.join(INSTANCE), 38)?;
    checked_uid(std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']))
}

fn binding(settings: &Settings, instance: &str) -> String {
    let mut state = hmacsha256::State::init(settings.token.as_bytes());
    state.update(format!("idesk-node-v1\n{}\n{instance}", settings.uid).as_bytes());
    hex(&state.finalize().0)
}

// Only readable private files may become a recovery baseline. Never keep
// untrusted JSON or use a damaged snapshot to authorize offline operation.
pub(super) enum Observed {
    Missing,
    Valid(Snapshot),
    Unusable([u8; 32]),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Snapshot {
    schema: u32,
    node_uid: String,
    instance_uid: String,
    // Compare boots even when registration left the configuration unchanged.
    // Pre-existing schema-1 snapshots have no boot marker. It is not a credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_id: Option<String>,
    node_url: String,
    token_binding: String,
    pub key_fingerprint: String,
    pub revoked: bool,
    config_version: u64,
    pub config: Config,
}

impl Snapshot {
    pub fn new(settings: &Settings, instance: &str, boot_id: &str, config: Config) -> ResultType<Self> {
        config.validate(&settings.uid)?;
        Ok(Self {
            schema: 1,
            node_uid: settings.uid.clone(),
            instance_uid: instance.to_owned(),
            boot_id: Some(boot_id.to_owned()),
            node_url: settings.url.clone(),
            token_binding: binding(settings, instance),
            key_fingerprint: fingerprint(&config.public_key)?,
            revoked: false,
            config_version: config.config_version,
            config,
        })
    }

    #[cfg(test)]
    pub fn load(settings: &Settings, instance: &str) -> ResultType<Option<Self>> {
        match Self::read_candidate(settings, instance)? {
            Observed::Missing => Ok(None),
            Observed::Valid(saved) if saved.is_bound(settings, instance) => Ok(Some(saved)),
            _ => bail!("The saved relay configuration is unusable or not bound to this token"),
        }
    }

    pub(super) fn is_bound(&self, settings: &Settings, instance: &str) -> bool {
        self.token_binding == binding(settings, instance)
    }

    // Inspect a previous token's snapshot only to compare it across a fresh
    // registration. It is never a usable configuration without is_bound().
    pub(super) fn read_candidate(settings: &Settings, instance: &str) -> ResultType<Observed> {
        if read_instance(&settings.dir)? != instance {
            bail!("The relay instance changed on disk");
        }
        let path = settings.dir.join(SNAPSHOT);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Observed::Missing),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let data = read_private(&path, MAX_BODY as u64)?;
        Ok(match Self::decode(settings, instance, &data) {
            Ok(saved) => Observed::Valid(saved),
            Err(_) => Observed::Unusable(sha256::hash(&data).0),
        })
    }

    fn decode(settings: &Settings, instance: &str, data: &[u8]) -> ResultType<Self> {
        let saved: Self = serde_json::from_slice(data)?;
        if let Some(boot) = &saved.boot_id {
            uuid::Uuid::parse_str(boot)?;
        }
        if saved.schema != 1 || saved.node_uid != settings.uid
            || saved.node_url != settings.url || saved.instance_uid != instance
            || saved.config_version != saved.config.config_version
            || saved.key_fingerprint != fingerprint(&saved.config.public_key)?
        {
            bail!("The saved relay configuration does not match this deployment");
        }
        saved.config.validate(&settings.uid)?;
        Ok(saved)
    }

    #[cfg(test)]
    pub(super) fn save(&self, dir: &Path) -> ResultType<()> {
        Writer::acquire(dir)?.save(self)
    }
}

// A stable name shared with embedded relay bootstrap. Neither boot IDs nor
// replaceable snapshot inodes can serialize registration on a shared volume.
// Keep the empty file in place when the handle is dropped.
pub(super) fn lock_registration(dir: &Path) -> ResultType<fs::File> {
    check_directory(dir)?;
    let path = dir.join(".bootstrap.lock");
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use hbb_common::libc::{O_NOFOLLOW, O_NONBLOCK};
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(&path)?;
    file.try_lock()?;
    let meta = file.metadata()?;
    let named = path.symlink_metadata()?;
    if !meta.is_file() || !named.is_file() {
        bail!("Expected a regular relay registration lock");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1
            || (meta.dev(), meta.ino()) != (named.dev(), named.ino())
        {
            bail!("Expected a private relay registration lock");
        }
    }
    Ok(file)
}

// Keep the lock across ownership checks, atomic replacement and any
// invalidation. The snapshot and even instance_uid can change inodes.
pub(super) struct Writer<'a> {
    dir: &'a Path,
    _lock: fs::File,
}

impl<'a> Writer<'a> {
    pub(super) fn acquire(dir: &'a Path) -> ResultType<Self> {
        #[cfg(unix)]
        let file = fs::File::open(dir)?;
        // Windows file locks also block readers of the locked range.
        #[cfg(not(unix))]
        let file = fs::OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).open(dir.join("node_snapshot.lock"))?;
        // Never wait on another process while holding the node state mutex.
        file.try_lock()?;
        Ok(Self { dir, _lock: file })
    }

    pub(super) fn save(&self, snapshot: &Snapshot) -> ResultType<()> {
        let data = serde_json::to_vec(snapshot)?;
        if data.len() > MAX_BODY {
            bail!("Node snapshot exceeds size limit");
        }
        let tmp = write_private(self.dir, &data)?;
        tmp.persist(self.dir.join(SNAPSHOT)).map_err(|e| e.error)?;
        sync_directory(self.dir).context("Failed to sync node directory")
    }

    // When a disabled/revoked replacement cannot be written, remove the
    // previous enabled snapshot so a restart cannot silently reopen the node.
    pub(super) fn discard_stale(&self) -> bool {
        let result = match fs::remove_file(self.dir.join(SNAPSHOT)) {
            Ok(()) => sync_directory(self.dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        if result.is_err() {
            log::error!("Relay node: cannot invalidate previous snapshot, check storage before restart");
        } else {
            log::warn!("Relay node: invalidated previous snapshot after failed save");
        }
        result.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{relay_node::Node, relay_server::RelayControl};
    use std::sync::Arc;

    const TEST_BOOT: &str = "00000000-0000-0000-0000-000000000001";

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

    #[cfg(unix)]
    #[test]
    fn registration_lock_rejects_linked_or_public_files_without_truncation() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("relay");
        instance_uid(&dir).unwrap();
        let path = dir.join(".bootstrap.lock");
        let other = dir.join("other");
        fs::write(&other, b"untouched").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&other, &path).unwrap();
        assert!(lock_registration(&dir).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(lock_registration(&dir).is_err());
        fs::remove_file(&path).unwrap();
        assert_eq!(fs::read(other).unwrap(), b"untouched");
        drop(lock_registration(&dir).unwrap());
        assert_eq!(path.metadata().unwrap().mode() & 0o7777, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(lock_registration(&dir).is_err());
    }

    fn saved_config(temp: &tempfile::TempDir) -> (Settings, String, Snapshot) {
        let settings = Settings {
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
        let snapshot = Snapshot::new(&settings, &instance, TEST_BOOT, cfg).unwrap();
        snapshot.save(&settings.dir).unwrap();
        (settings, instance, snapshot)
    }

    #[test]
    fn snapshots_are_bound_to_the_registration_and_keep_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let (mut settings, instance, mut snapshot) = saved_config(&temp);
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

    #[test]
    fn ordinary_denial_preserves_another_token_or_instances_snapshot() {
        for rotate_instance in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (settings, instance, saved) = saved_config(&temp);
            let control = Arc::new(RelayControl::new(true));
            let node = Node::prepare(settings, None, 21117, "", control.clone()).unwrap();
            control.apply(&saved.config);
            assert!(control.accepting_new_pairs());

            let replacement = Settings {
                dir: node.settings.dir.clone(),
                url: node.settings.url.clone(),
                uid: node.settings.uid.clone(),
                token: if rotate_instance { node.settings.token.clone() } else { "b".repeat(48) },
            };
            let uid = if rotate_instance {
                fs::remove_file(replacement.dir.join(INSTANCE)).unwrap();
                instance_uid(&replacement.dir).unwrap()
            } else {
                instance
            };
            let mut cfg = saved.config;
            cfg.config_version += 1;
            Snapshot::new(&replacement, &uid, TEST_BOOT, cfg).unwrap().save(&replacement.dir).unwrap();
            let path = replacement.dir.join(SNAPSHOT);
            let before = fs::read(&path).unwrap();

            node.deny();
            assert!(!control.accepting_new_pairs());
            assert!(node.state().saved.as_ref().unwrap().revoked);
            assert_eq!(node.state().denied_generation, 1);
            assert!(node.superseded());
            assert!(node.state().ownership_conflict);
            assert_eq!(fs::read(&path).unwrap(), before);
            assert!(node.lock_owned_snapshot(&mut node.state()).is_none());
            assert_eq!(fs::read(&path).unwrap(), before);
            assert!(!Snapshot::load(&replacement, &uid).unwrap().unwrap().revoked);
        }
    }

    #[test]
    fn denial_cannot_revoke_a_rotated_key_or_newer_version_with_the_same_token() {
        for change_key in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (settings, instance, saved) = saved_config(&temp);
            let control = Arc::new(RelayControl::new(true));
            let node = Node::prepare(settings, None, 21117, "", control.clone()).unwrap();
            control.apply(&saved.config);
            let mut next = saved.config;
            if change_key {
                next.public_key = base64::encode([8; 32]);
            } else {
                next.config_version += 1;
            }
            Snapshot::new(&node.settings, &instance, TEST_BOOT, next).unwrap().save(&node.settings.dir).unwrap();
            let path = node.settings.dir.join(SNAPSHOT);
            let before = fs::read(&path).unwrap();
            node.deny();
            assert!(node.superseded());
            assert!(node.state().ownership_conflict);
            assert!(node.lock_owned_snapshot(&mut node.state()).is_none());
            assert!(!control.accepting_new_pairs());
            assert!(node.state().saved.as_ref().unwrap().revoked);
            assert_eq!(fs::read(path).unwrap(), before);
            assert!(!Snapshot::load(&node.settings, &instance).unwrap().unwrap().revoked);
        }
    }

    #[test]
    fn busy_volume_pauses_locally_then_retries_revocation_on_the_next_denial() {
        let temp = tempfile::tempdir().unwrap();
        let (settings, instance, saved) = saved_config(&temp);
        let control = Arc::new(RelayControl::new(true));
        let node = Node::prepare(settings, None, 21117, "", control.clone()).unwrap();
        control.apply(&saved.config);
        let writer = Writer::acquire(&node.settings.dir).unwrap();
        node.deny();
        assert!(!control.accepting_new_pairs());
        assert!(!Snapshot::load(&node.settings, &instance).unwrap().unwrap().revoked);
        assert!(!node.superseded());
        drop(writer);
        node.deny();
        assert!(!node.superseded());
        assert!(Snapshot::load(&node.settings, &instance).unwrap().unwrap().revoked);
    }
}
