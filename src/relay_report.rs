// Added by the CortenDesk Server project on 2026-11-03. See CHANGES.md.
// This file is part of a modified version of rustdesk-server, distributed under
// the AGPL-3.0 like the original.

//! Relay sessions reported to an iDesk console (issue #130).
//!
//! A device's connection audit does not say how the session got through, and
//! a punch hole can still end up here. This relay is the only place that
//! knows a session ran through it, so it tells the console when a pair opens
//! and when it closes, with the bytes it carried. The console matches that to
//! the device's own record of the connection.
//!
//! Reports are queued and sent in batches every few seconds, so relaying never
//! waits on HTTP. Managed nodes use their own identity and endpoint. Legacy
//! relays keep using the console link.

use crate::common::report::{self, Outcome};
use crate::relay_node::{Node, MAX_BACKOFF};
use hbb_common::{log, tokio};
use serde_derive::Serialize;
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const EVERY: Duration = Duration::from_secs(5);
const FINAL_BUDGET: Duration = Duration::from_secs(5);
/// Reports kept while the console is unreachable. The oldest go first.
const MAX_PENDING: usize = 5000;

static ON: AtomicBool = AtomicBool::new(false);

lazy_static::lazy_static! {
    static ref PENDING: Mutex<Vec<Session>> = Default::default();
}

/// One relayed session. Sent once when it opens and again, with `ended_at`
/// and `bytes`, when it closes. The console keys both on `uuid`.
#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub uuid: String,
    /// The device being connected to, from the controller's request.
    pub id: String,
    /// RustDesk's ConnType: 0 remote, 1 file transfer, 2 port forward,
    /// 3 RDP, 4 view camera, 5 terminal.
    pub conn_type: i32,
    pub controller_ip: String,
    pub device_ip: String,
    pub started_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<u64>,
    pub bytes: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

pub fn start() {
    let Some((url, secret)) = crate::common::console_link() else {
        return;
    };
    ON.store(true, Ordering::SeqCst);
    log::info!("Console link: relay sessions reported every {}s", EVERY.as_secs());
    tokio::spawn(run(url, secret, None, None));
}

pub(crate) fn start_node(
    url: String,
    token: String,
    instance_uid: String,
    node: Arc<Node>,
) -> Worker {
    ON.store(true, Ordering::SeqCst);
    Worker(tokio::spawn(run(url, token, Some(instance_uid), Some(node))))
}

/// A pair just formed. Whichever side named a device is the controller: the
/// device's own request carries only the uuid. None when neither did (a
/// client too old to send it), as there is nothing to match it to.
pub fn opened(
    uuid: &str,
    this: (&str, i32, SocketAddr),
    waiting: (&str, i32, SocketAddr),
) -> Option<Session> {
    if !ON.load(Ordering::SeqCst) {
        return None;
    }
    let (controller, device) = if !this.0.is_empty() {
        (this, waiting)
    } else if !waiting.0.is_empty() {
        (waiting, this)
    } else {
        return None;
    };
    // Skip only the report. The already paired streams can still relay.
    if !valid_report(uuid, controller.0, controller.1) {
        return None;
    }
    let session = Session {
        uuid: uuid.to_owned(),
        id: controller.0.to_owned(),
        conn_type: controller.1,
        // hbbr listens on IPv6, so IPv4 peers arrive as ::ffff:a.b.c.d.
        controller_ip: hbb_common::try_into_v4(controller.2).ip().to_string(),
        device_ip: hbb_common::try_into_v4(device.2).ip().to_string(),
        started_at: now_secs(),
        ended_at: None,
        bytes: 0,
    };
    queue(session.clone());
    Some(session)
}

fn valid_report(uuid: &str, id: &str, conn_type: i32) -> bool {
    report::valid_field(uuid, 64) && report::valid_field(id, 100) && u8::try_from(conn_type).is_ok()
}

pub fn closed(mut session: Session, bytes: usize) {
    session.ended_at = Some(now_secs());
    session.bytes = bytes as u64;
    queue(session);
}

fn queue(session: Session) {
    let Ok(mut pending) = PENDING.lock() else { return };
    if pending.len() >= MAX_PENDING {
        pending.remove(0);
    }
    pending.push(session);
}

pub(crate) struct Worker(tokio::task::JoinHandle<Option<Reporter>>);

struct Reporter {
    client: reqwest::Client,
    endpoint: String,
    secret: String,
    // Owned outside the cancellable HTTP future. A supersession in the
    // middle of a batch must not lose closes already taken from PENDING.
    batch: Vec<Session>,
}

impl Reporter {
    async fn send(&self) -> Vec<Outcome> {
        report::send(&self.client, &self.endpoint, &self.secret, "sessions", &self.batch).await
    }
}

impl Worker {
    /// Only after the last ActivePair guard has dropped, including its close report.
    pub(crate) async fn finish(self) {
        ON.store(false, Ordering::SeqCst);
        self.flush(&PENDING, FINAL_BUDGET).await;
    }

    async fn flush(mut self, pending: &Mutex<Vec<Session>>, budget: Duration) {
        let final_send = async {
            let Ok(Some(mut reporter)) = (&mut self.0).await else {
                log::warn!("Relay node: session reporter unavailable for final delivery");
                return;
            };
            if let Ok(mut remaining) = pending.lock() {
                reporter.batch.append(&mut remaining);
            }
            // Close rows are self-contained. Replaying an interrupted open
            // after the replacement has taken over could leave a ghost session.
            reporter.batch.retain(|row| row.ended_at.is_some());
            if reporter.batch.is_empty() {
                return;
            }
            // The old boot's headers stay on this client. There is no Node
            // here to revoke or re-register on a final 401/403.
            let failed = reporter.send().await.into_iter()
                .filter(|result| *result != Outcome::Sent).count();
            if failed > 0 {
                log::warn!("Relay node: {failed} session closes not acknowledged on final delivery");
            }
        };
        if tokio::time::timeout(budget, final_send).await.is_err() {
            self.0.abort();
            log::warn!("Relay node: final session delivery timed out");
        }
    }
}

async fn run(
    url: String,
    secret: String,
    instance_uid: Option<String>,
    node: Option<Arc<Node>>,
) -> Option<Reporter> {
    let mut headers = reqwest::header::HeaderMap::new();
    let endpoint = if let Some(uid) = instance_uid {
        let Ok(instance) = reqwest::header::HeaderValue::from_str(&uid) else {
            log::error!("Relay node: invalid instance header");
            return None;
        };
        headers.insert("x-idesk-instance", instance);
        if let Some(node) = &node {
            let Ok(boot) = reqwest::header::HeaderValue::from_str(&node.boot_id) else {
                log::error!("Relay node: invalid boot header");
                return None;
            };
            headers.insert("x-idesk-boot-id", boot);
        }
        format!("{url}/api/relay-node/relay-sessions")
    } else {
        format!("{url}/api/server/relay-sessions")
    };
    let client = match crate::common::console_client(&url, headers) {
        Ok(c) => c,
        Err(err) => {
            log::error!("Console link: no HTTP client: {err}");
            return None;
        }
    };
    let mut reporter = Reporter { client, endpoint, secret, batch: Vec::new() };
    if let Some(node) = node.as_deref() {
        tokio::select! {
            biased;
            _ = node.wait_for_supersession() => {}
            _ = send_reports(&mut reporter, Some(node)) => {}
        }
        Some(reporter)
    } else {
        send_reports(&mut reporter, None).await;
        None
    }
}

async fn send_reports(reporter: &mut Reporter, node: Option<&Node>) {
    let mut failing = false;
    let mut delay = EVERY;
    loop {
        tokio::time::sleep(delay).await;
        let generation = if let Some(node) = node {
            let Some(generation) = node.report_generation() else {
                // Leave the bounded queue intact while revoked or rebinding.
                delay = EVERY;
                continue;
            };
            generation
        } else {
            0
        };
        reporter.batch = match PENDING.lock() {
            Ok(mut p) => std::mem::take(&mut *p),
            Err(_) => continue,
        };
        if reporter.batch.is_empty() {
            continue;
        }
        let results = reporter.send().await;
        if node.is_some() && results.contains(&Outcome::Denied) {
            if let Some(node) = node {
                if !node.superseded() {
                    node.report_denied(generation);
                }
            }
            delay = (delay * 2).min(Duration::from_secs(MAX_BACKOFF));
        } else {
            delay = EVERY;
        }
        let mut kept: Vec<_> = std::mem::take(&mut reporter.batch)
            .into_iter()
            .zip(results)
            .filter_map(|(row, result)| result.retryable().then_some(row))
            .collect();
        if kept.is_empty() {
            if failing {
                log::info!("Console link: relay session report backlog cleared");
            }
            failing = false;
            continue;
        }
        if !failing {
            log::warn!("Console link: relay session reports pending, retrying");
        }
        failing = true;
        // Retry in order ahead of newer reports, keeping the existing cap.
        if let Ok(mut p) = PENDING.lock() {
            kept.append(&mut p);
            if kept.len() > MAX_PENDING {
                kept.drain(..kept.len() - MAX_PENDING);
            }
            *p = kept;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supersession_releases_the_node_while_reporting_is_paused() {
        use crate::{relay_node::config::Settings, relay_server::RelayControl};
        use hbb_common::futures_util::poll;

        let temp = tempfile::tempdir().unwrap();
        let control = Arc::new(RelayControl::new(true));
        let settings = Settings {
            url: "https://console.example".into(),
            uid: uuid::Uuid::from_u128(1).to_string(),
            token: "x".repeat(48),
            dir: temp.path().join("relay"),
        };
        let node = Node::prepare(settings, None, 21117, "", control.clone()).unwrap();
        assert!(node.report_generation().is_none());
        let worker = run(
            "https://console.example".into(),
            "x".repeat(48),
            Some(uuid::Uuid::from_u128(2).to_string()),
            Some(node.clone()),
        );
        tokio::pin!(worker);
        assert!(poll!(&mut worker).is_pending());
        control.supersede();
        let reporter = hbb_common::timeout(1000, worker).await.unwrap().unwrap();
        assert!(reporter.batch.is_empty());
        assert_eq!(Arc::strong_count(&node), 1);
    }

    #[tokio::test]
    async fn final_delivery_recovers_interrupted_closes_and_skips_open_rows() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        use serde_json::Value;
        use tokio::sync::{mpsc, oneshot};

        let (tx, mut requests) = mpsc::unbounded_channel();
        let app = Router::new().route("/", post(move |Json(body): Json<Value>| {
            let tx = tx.clone();
            async move {
                let (reply, wait) = oneshot::channel::<StatusCode>();
                tx.send((body, reply)).unwrap();
                wait.await.unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
            }
        }));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        let server = axum::Server::from_tcp(listener).unwrap().serve(app.into_make_service());
        let server = tokio::spawn(server);
        let row = Session {
            uuid: "interrupted".into(), id: "123456789".into(), conn_type: 0,
            controller_ip: "192.0.2.1".into(), device_ip: "192.0.2.2".into(),
            started_at: 10, ended_at: Some(11), bytes: 42,
        };
        let reporter = Reporter {
            client: crate::common::console_client(&endpoint, Default::default()).unwrap(),
            endpoint, secret: "test-token".into(), batch: vec![row.clone()],
        };
        let mut sending = Box::pin(reporter.send());
        let (first, _withheld) = tokio::select! {
            _ = &mut sending => panic!("first request should still be in flight"),
            req = hbb_common::timeout(2000, requests.recv()) => req.unwrap().unwrap(),
        };
        assert_eq!(first["sessions"][0]["uuid"], "interrupted");
        drop(sending);
        let pending = Mutex::new(vec![
            Session { uuid: "last".into(), ended_at: None, bytes: 0, ..row.clone() },
            Session { uuid: "last".into(), ended_at: Some(12), bytes: 73, ..row },
        ]);
        let worker = Worker(tokio::spawn(async move { Some(reporter) }));
        let deny = async {
            let (body, reply) = hbb_common::timeout(2000, requests.recv()).await.unwrap().unwrap();
            reply.send(StatusCode::FORBIDDEN).unwrap();
            body
        };
        let (_, body) = tokio::join!(worker.flush(&pending, FINAL_BUDGET), deny);
        let sessions = body["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0], first["sessions"][0]);
        assert_eq!(sessions[1]["uuid"], "last");
        assert_eq!(sessions[1]["ended_at"], 12);
        assert_eq!(sessions[1]["bytes"], 73);
        assert!(pending.lock().unwrap().is_empty());
        assert!(requests.try_recv().is_err());
        server.abort();
    }

    #[tokio::test]
    async fn final_budget_also_bounds_a_stuck_worker_and_cancels_it() {
        let (held, dropped) = tokio::sync::oneshot::channel::<()>();
        let worker = Worker(tokio::spawn(async move {
            let _held = held;
            std::future::pending().await
        }));
        let pending = Mutex::new(Vec::new());
        hbb_common::timeout(1000, worker.flush(&pending, Duration::from_millis(10))).await.unwrap();
        assert!(hbb_common::timeout(1000, dropped).await.unwrap().is_err());
    }

    #[test]
    fn reports_obey_console_limits() {
        assert!(valid_report(&"u".repeat(64), &"d".repeat(100), 255));
        assert!(!valid_report(&"u".repeat(65), "device", 0));
        assert!(!valid_report("uuid", &"d".repeat(101), 0));
        assert!(!valid_report("uuid", " ", 0));
        assert!(!valid_report("", "device", 0));
        assert!(!valid_report("uuid", "device", -1));
        assert!(!valid_report("uuid", "device", 256));
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv4_mapped_addresses_are_reported_as_ipv4() {
        ON.store(true, Ordering::SeqCst);
        let s = opened(
            "m1",
            ("123456789", 0, addr("[::ffff:10.0.0.1]:5000")),
            ("", 0, addr("[2001:db8::2]:6000")),
        )
        .expect("reported");
        assert_eq!(s.controller_ip, "10.0.0.1");
        assert_eq!(s.device_ip, "2001:db8::2");
        PENDING.lock().unwrap().clear();
    }

    #[test]
    fn the_side_that_names_a_device_is_the_controller() {
        ON.store(true, Ordering::SeqCst);
        let s = opened(
            "u1",
            ("", 0, addr("10.0.0.2:5000")),
            ("123456789", 1, addr("10.0.0.1:6000")),
        )
        .expect("reported");
        assert_eq!(s.id, "123456789");
        assert_eq!(s.conn_type, 1);
        assert_eq!(s.controller_ip, "10.0.0.1");
        assert_eq!(s.device_ip, "10.0.0.2");

        let s = opened(
            "u2",
            ("987654321", 5, addr("10.0.0.3:5000")),
            ("", 0, addr("10.0.0.4:6000")),
        )
        .expect("reported");
        assert_eq!((s.id.as_str(), s.conn_type), ("987654321", 5));
        assert_eq!(s.controller_ip, "10.0.0.3");

        assert!(opened("u3", ("", 0, addr("10.0.0.5:1")), ("", 0, addr("10.0.0.6:1"))).is_none());
        PENDING.lock().unwrap().clear();
    }
}
