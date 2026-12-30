// Modified by the CortenDesk Server project on 2026-11-04: `delete_peer`, for
// releasing an ID; sqlx 0.8. See CHANGES.md. This file is part of a modified version of
// rustdesk-server, distributed under the AGPL-3.0 like the original.

use async_trait::async_trait;
use hbb_common::{log, tokio::time::timeout, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr, time::Duration};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;
// Bound connection queueing and SQLite lock contention separately. Never
// cancel a dispatched write: it can still commit on SQLx's worker thread.
const DB_WAIT: Duration = Duration::from_secs(5);

pub struct DbPool {
    url: String,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let mut opt = SqliteConnectOptions::from_str(&self.url)?
            .busy_timeout(DB_WAIT)
            .log_statements(log::LevelFilter::Debug);
        // Let SQLite create the decoded file. Respect explicit open modes,
        // including mode=rw (the database must already exist).
        let explicit_mode = self.url.split_once('?').is_some_and(|(_, query)| {
            query.split('&').any(|pair| {
                let key = pair.split('=').next().unwrap_or_default();
                // Leave encoded option names to SQLx rather than overriding them.
                matches!(key, "mode" | "immutable") || key.contains('%')
            })
        });
        if !explicit_mode {
            opt = opt.create_if_missing(true);
        }
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

fn database_connections(value: &str) -> usize {
    value.parse::<usize>().unwrap_or(1).max(1)
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        let n = database_connections(&crate::common::get_arg_or(
            "MAX_DATABASE_CONNECTIONS", "1".to_owned(),
        ));
        log::debug!("MAX_DATABASE_CONNECTIONS={}", n);
        let pool = Pool::new(
            DbPool {
                url: url.to_owned(),
            },
            n,
        );
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        Ok(db)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        "
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        let mut db = timeout(DB_WAIT, self.pool.get()).await??;
        let read = sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer where id = ?",
            id
        )
        .fetch_optional(db.deref_mut());
        Ok(timeout(DB_WAIT, read).await??)
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(timeout(DB_WAIT, self.pool.get()).await??.deref_mut())
        .await?;
        Ok(guid)
    }

    /// Delete the peer that owns `id`. Whether there was one.
    pub async fn delete_peer(&self, id: &str) -> ResultType<bool> {
        let done = sqlx::query("delete from peer where id = ?")
            .bind(id)
            .execute(timeout(DB_WAIT, self.pool.get()).await??.deref_mut())
            .await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query!(
            "update peer set id=?, pk=?, info=? where guid=?",
            id,
            pk,
            info,
            guid
        )
        .execute(timeout(DB_WAIT, self.pool.get()).await??.deref_mut())
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod upgrade_tests {
    use super::*;
    use deadpool::managed::Manager;
    use hbb_common::tokio;

    #[hbb_common::tokio::test]
    async fn first_start_uses_the_decoded_sqlite_path_and_preserves_existing_peers() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("peer data.sqlite");
        let uri = format!("sqlite://{}?cache=private", file.to_str().unwrap().replace(' ', "%20"));
        let db = Database::new(&uri).await.unwrap();
        let guid = db.insert_peer("123456789", b"uuid", &[1; 32], "{}").await.unwrap();
        assert!(file.is_file());
        drop(db);
        let reopened = Database::new(file.to_str().unwrap()).await.unwrap();
        assert_eq!(reopened.get_peer("123456789").await.unwrap().unwrap().guid, guid);
    }

    #[hbb_common::tokio::test]
    async fn sqlite_create_respects_explicit_modes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("peers.sqlite");
        let uri = format!("sqlite://{}", file.display());
        for query in ["mode=ro", "cache=private&mode=rw", "mode=invalid"] {
            assert!(Database::new(&format!("{uri}?{query}")).await.is_err());
            assert!(!file.exists());
        }
        Database::new(&uri).await.unwrap();
        assert!(file.is_file());
        Database::new(&format!("{uri}?mode=rw")).await.unwrap();
    }

    /// A database written by CortenDesk Server 1.3.0 (sqlx 0.6) opens, reads,
    /// updates and deletes with sqlx 0.8 (issue #14). The fixture holds two
    /// peers, 123456781 and 123456782, registered through 1.3.0's UDP path.
    #[hbb_common::tokio::test]
    async fn a_1_3_0_database_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db_v2.sqlite3");
        std::fs::copy(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/peers-1.3.0.sqlite3"),
            &path,
        )
        .unwrap();
        let db = Database::new(path.to_str().unwrap()).await.unwrap();
        let old = db.get_peer("123456781").await.unwrap().expect("1.3.0 peer");
        assert_eq!(old.uuid, b"machine-one");
        assert_eq!(old.pk, vec![7; 32]);
        db.update_pk(&old.guid, "123456781", &[3; 32], "{\"ip\":\"192.0.2.9\"}")
            .await
            .unwrap();
        let updated = db.get_peer("123456781").await.unwrap().unwrap();
        assert_eq!((updated.guid, updated.pk), (old.guid, vec![3; 32]));
        let guid = db.insert_peer("123456783", b"new", &[1; 32], "{}").await.unwrap();
        assert_eq!(db.get_peer("123456783").await.unwrap().unwrap().guid, guid);
        assert!(db.delete_peer("123456782").await.unwrap());
        assert!(db.get_peer("123456782").await.unwrap().is_none());
    }

    #[hbb_common::tokio::test]
    async fn invalid_connection_options_are_an_error() {
        let manager = DbPool {
            url: "sqlite://unused?mode=invalid".to_owned(),
        };
        assert!(manager.create().await.is_err());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn database_pool_never_has_zero_slots() {
        assert_eq!(super::database_connections("0"), 1);
        assert_eq!(super::database_connections("bad"), 1);
        assert_eq!(super::database_connections("4"), 4);
    }

    use hbb_common::tokio;
    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let db = super::Database::new("test.sqlite3").await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        hbb_common::futures::future::join_all(jobs).await;
    }
}
