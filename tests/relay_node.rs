//! Managed relay contract against a loopback console and the real binary.
use axum::{
    extract::Extension,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{
    futures_util::{sink::SinkExt, stream::StreamExt},
    protobuf::Message as _,
    rendezvous_proto::{RendezvousMessage, RequestRelay},
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{sleep, timeout},
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

const NODE: &str = "1b8017c5-b60d-4770-927c-4d135b526ceb";
const TOKEN: &str = "test-only-managed-relay-token-00001";

fn public_key() -> String {
    base64::encode([7u8; 32])
}

fn config(port: u16, version: u64, enabled: bool, total: usize) -> Value {
    json!({
        "schema": 1, "node_uid": NODE, "name": "test", "enabled": enabled,
        "config_version": version, "public_key": public_key(), "relay_group": "default",
        "advertise": {"host": "relay.example.com", "port": 32117},
        "listen": {"host": "127.0.0.1", "port": port},
        "limits": {"single": 128, "total": total, "slowDown": true,
                   "slowAfter": 30, "slowAbove": 66, "slowTo": 32},
        "poll_interval": 1
    })
}

struct Console {
    status: StatusCode,
    body: Value,
    registrations: Vec<Value>,
    applied: Option<u64>,
    reports: Vec<Value>,
    deny_reports: bool,
}

type State = Arc<Mutex<Console>>;

fn authenticated(headers: &HeaderMap, console: &Console, registration: bool) -> bool {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    get("authorization") == Some(format!("Bearer {TOKEN}").as_str())
        && (registration || get("x-idesk-instance").is_some_and(|v| {
            console.registrations.last().and_then(|r| r["instance_uid"].as_str()) == Some(v)
        }))
}

async fn register(
    Extension(state): Extension<State>, headers: HeaderMap, Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut c = state.lock().unwrap();
    if !authenticated(&headers, &c, true) {
        return (StatusCode::UNAUTHORIZED, Json(Value::Null));
    }
    c.registrations.push(body);
    (c.status, Json(c.body.clone()))
}

async fn poll(
    Extension(state): Extension<State>, headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let mut c = state.lock().unwrap();
    if !authenticated(&headers, &c, false) {
        return (StatusCode::FORBIDDEN, Json(Value::Null));
    }
    c.applied = headers.get("x-idesk-applied-version")
        .and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    (c.status, Json(c.body.clone()))
}

async fn report(
    Extension(state): Extension<State>, headers: HeaderMap, Json(body): Json<Value>,
) -> StatusCode {
    let mut c = state.lock().unwrap();
    if !authenticated(&headers, &c, false) {
        return StatusCode::FORBIDDEN;
    }
    c.reports.push(body);
    if c.deny_reports {
        // Configuration is unavailable after this response. Only the POST
        // can tell this process to stop accepting new pairs.
        c.status = StatusCode::SERVICE_UNAVAILABLE;
        return StatusCode::UNAUTHORIZED;
    }
    StatusCode::OK
}

fn console(body: Value) -> (String, State) {
    let state = Arc::new(Mutex::new(Console {
        status: StatusCode::OK, body, registrations: Vec::new(), applied: None,
        reports: Vec::new(), deny_reports: false,
    }));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/desk", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/desk/api/relay-node/register", post(register))
        .route("/desk/api/relay-node/config", get(poll))
        .route("/desk/api/relay-node/relay-sessions", post(report))
        .layer(Extension(state.clone()));
    tokio::spawn(async move {
        axum::Server::from_tcp(listener).unwrap().serve(app.into_make_service()).await.unwrap();
    });
    (url, state)
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("node_token");
    fs::write(&token, format!("{TOKEN}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // A node must never import an old link secret, database or private key.
    fs::write(dir.path().join(".env"), "KEY=_\nDB_URL=old.sqlite3\nIDESK_SERVER_SECRET=old\n").unwrap();
    dir
}

fn command(binary: &str, dir: &Path, url: &str) -> Command {
    let mut cmd = Command::new(binary);
    cmd.current_dir(dir).env_clear()
        .env("IDESK_NODE_UID", NODE)
        .env("IDESK_NODE_URL", url)
        .env("IDESK_NODE_TOKEN_FILE", dir.join("node_token"))
        .env("IDESK_NODE_DATA_DIR", dir.join("data"));
    cmd
}

#[test]
fn preflight_is_read_only_and_checks_the_selected_role() {
    let dir = fixture();
    let check = |url| {
        let mut cmd = command(env!("CARGO_BIN_EXE_idesk-utils"), dir.path(), url);
        cmd.arg("check-config");
        cmd
    };
    let url = "https://desk.example.com";
    assert!(check(url).output().unwrap().status.success());
    assert!(check(url).arg("hbbr").output().unwrap().status.success());
    assert!(!dir.path().join("data").exists());
    assert!(!check(url).arg("hbbs").env("IDESK_MANAGED_SERVER", "1")
        .env("IDESK_SERVER_SECRET", "new").env("IDESK_CONSOLE_URL", url)
        .output().unwrap().status.success());
    for mut invalid in [
        check("http://desk.example.com"),
        check("http://localhost"),
        { let mut cmd = check(url); cmd.env_remove("IDESK_NODE_UID"); cmd },
        { let mut cmd = check(url); cmd.env("CORTENDESK_SERVER_SECRET", TOKEN); cmd },
    ] {
        let out = invalid.output().unwrap();
        assert!(!out.status.success());
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains(TOKEN));
        }
    }
}

struct Relay(Child);
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, url: &str, port: u16) -> Relay {
    Relay(command(env!("CARGO_BIN_EXE_idesk-hbbr"), dir, url)
        .args(["-b", "127.0.0.1", "-p", &port.to_string()])
        .stdout(Stdio::null()).spawn().unwrap())
}

async fn until(condition: impl Fn() -> bool) {
    timeout(Duration::from_secs(18), async {
        while !condition() {
            sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("node state did not converge");
}

async fn listening(port: u16) {
    timeout(Duration::from_secs(16), async {
        for target in [port, port + 2] {
            while TcpStream::connect(("127.0.0.1", target)).await.is_err() {
                sleep(Duration::from_millis(50)).await;
            }
        }
    }).await.expect("both listeners should be ready");
}

fn snapshot(dir: &Path) -> Value {
    fs::read(dir.join("data/node_snapshot.json")).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default()
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn join(port: u16, pair: &str, id: &str) -> Ws {
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{}", port + 2)).await.unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        uuid: pair.to_owned(), id: id.to_owned(), licence_key: public_key(),
        ..Default::default()
    });
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
    ws
}

async fn transfer(a: &mut Ws, b: &mut Ws) {
    a.send(Message::Binary(vec![42u8; 32].into())).await.unwrap();
    let frame = timeout(Duration::from_secs(3), b.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(frame.into_data().as_ref(), &[42u8; 32]);
}

async fn refuses_new_pairs(port: u16) {
    // Either reject the upgrade or close the first unpaired leg promptly.
    let rejected = async {
        if let Ok((mut ws, _)) = connect_async(format!("ws://127.0.0.1:{}", port + 2)).await {
            let mut msg = RendezvousMessage::new();
            msg.set_request_relay(RequestRelay {
                uuid: "blocked".into(), licence_key: public_key(), ..Default::default()
            });
            let _ = ws.send(Message::Binary(msg.write_to_bytes().unwrap().into())).await;
            assert!(matches!(ws.next().await, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
        }
    };
    timeout(Duration::from_secs(3), rejected).await.expect("new leg still waiting");
}

#[tokio::test]
async fn identity_precedes_registration_and_offline_restart_requires_valid_snapshot() {
    let port = 31526;
    let dir = fixture();
    let root = dir.path();
    let mut invalid = config(port, 1, true, 512);
    invalid["public_key"] = json!("");
    let (url, state) = console(invalid);
    let mut relay = start(root, &url, port);
    until(|| !state.lock().unwrap().registrations.is_empty()).await;
    let uid = fs::read_to_string(root.join("data/instance_uid")).unwrap();
    let first = state.lock().unwrap().registrations[0].clone();
    assert_eq!(first["instance_uid"], uid.trim());
    assert_eq!(first["node_uid"], NODE);
    assert_eq!(first["listen_port"], port);
    assert_eq!(first["ws_listen_port"], port + 2);
    sleep(Duration::from_millis(200)).await;
    assert!(relay.0.try_wait().unwrap().is_none());
    for p in [port, port + 2] {
        assert!(TcpStream::connect(("127.0.0.1", p)).await.is_err());
    }
    drop(relay);

    state.lock().unwrap().body = config(port, 1, true, 512);
    let relay = start(root, &url, port);
    listening(port).await;
    assert_eq!(state.lock().unwrap().registrations.last().unwrap()["instance_uid"], uid.trim());
    let saved = snapshot(root);
    assert_eq!(saved["config_version"], 1);
    assert!(!saved.to_string().contains(TOKEN));
    assert!(!root.join("id_ed25519").exists());
    drop(relay);

    state.lock().unwrap().status = StatusCode::SERVICE_UNAVAILABLE;
    let _offline = start(root, &url, port);
    listening(port).await;
    let mut a = join(port, "offline", "").await;
    let mut b = join(port, "offline", "123456789").await;
    transfer(&mut a, &mut b).await;
}

#[tokio::test]
async fn live_policy_drains_instead_of_dropping_sessions() {
    let port = 31536;
    let dir = fixture();
    let root = dir.path();
    let (url, state) = console(config(port, 1, true, 512));
    let _relay = start(root, &url, port);
    listening(port).await;
    let mut a = join(port, "live", "").await;
    let mut b = join(port, "live", "123456789").await;
    transfer(&mut a, &mut b).await;
    let mut unpaired = join(port, "waiting", "").await;
    state.lock().unwrap().body = config(port, 2, false, 256);
    until(|| state.lock().unwrap().applied == Some(2)).await;
    let closed = timeout(Duration::from_secs(3), unpaired.next()).await.unwrap();
    assert!(matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
    refuses_new_pairs(port).await;
    transfer(&mut b, &mut a).await;
    let mut admin = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    admin.write_all(b"tb").await.unwrap();
    let mut reply = String::new();
    timeout(Duration::from_secs(3), admin.read_to_string(&mut reply)).await.unwrap().unwrap();
    assert_eq!(reply.trim(), "256Mb/s");
    state.lock().unwrap().body = config(port, 3, true, 256);
    until(|| state.lock().unwrap().applied == Some(3)).await;
    let mut c = join(port, "resumed", "").await;
    let mut d = join(port, "resumed", "123456789").await;
    transfer(&mut c, &mut d).await;
    state.lock().unwrap().status = StatusCode::FORBIDDEN;
    until(|| snapshot(root)["revoked"] == true).await;
    refuses_new_pairs(port).await;
    transfer(&mut a, &mut b).await;
}

#[tokio::test]
async fn report_denial_revokes_node_even_if_config_is_unreachable() {
    let port = 31546;
    let dir = fixture();
    let root = dir.path();
    let (url, state) = console(config(port, 1, true, 512));
    state.lock().unwrap().deny_reports = true;
    let relay = start(root, &url, port);
    listening(port).await;
    let mut a = join(port, "report", "").await;
    let mut b = join(port, "report", "123456789").await;
    transfer(&mut a, &mut b).await;
    until(|| snapshot(root)["revoked"] == true).await;
    assert_eq!(state.lock().unwrap().reports[0]["sessions"][0]["uuid"], "report");
    refuses_new_pairs(port).await;
    transfer(&mut b, &mut a).await;
    drop(relay);
    let before = state.lock().unwrap().registrations.len();
    let _offline = start(root, &url, port);
    until(|| state.lock().unwrap().registrations.len() > before).await;
    for p in [port, port + 2] {
        assert!(TcpStream::connect(("127.0.0.1", p)).await.is_err());
    }
}
