//! End-to-end tests of the console device policy against a real hbbs process
//! and a fake console: refused and admitted initiators, refused targets,
//! incoming-only devices, token and web ticket identity, snapshot refresh,
//! outage behaviour, and LAN address reports.
//!
//! Every peer here registers from 127.0.0.1, so the IP match always finds
//! them; the tests pick who registers to decide what the match sees.

mod support;

#[path = "support/device_registration.rs"]
mod device_registration;

use axum::{
    extract::Extension,
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::{get, post},
    Router,
};
use hbb_common::{
    bytes::Bytes,
    bytes_codec::BytesCodec,
    futures_util::{sink::SinkExt, stream::StreamExt},
    protobuf::Message as _,
    rendezvous_proto::*,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
        time::{sleep, timeout},
    },
    tokio_util::codec::Framed,
    AddrMangle,
};
use sodiumoxide::crypto::{auth::hmacsha256, hash::sha256};
use std::{
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// One port per test: each starts its own hbbs, which also claims port-1
// (admin commands) and port+2 (websocket). Clear of signalling_handshake.rs.
const PORT_OPEN: i32 = 31146;
const PORT_APPROVE: i32 = 31156;
const PORT_TARGET: i32 = 31166;
const PORT_INCOMING: i32 = 31176;
const PORT_TOKEN: i32 = 31186;
const PORT_OUTAGE: i32 = 31196;
const PORT_LAN: i32 = 31206;
const PORT_LAN_WS: i32 = 31216;
const PORT_WS_PROXY: i32 = 31226;
const PORT_CONFIG: i32 = 31336;
const PORT_EMPTY_CONFIG: i32 = 31356;
const PORT_STRICT: i32 = 31366;
const PORT_RETRY: i32 = 31376;
const PORT_COLD: i32 = 31386;
const PORT_POOL: i32 = 31406;
const PORT_PROBES: i32 = 31416;
const PORT_ROTATION: i32 = 31426;

const SECRET: &str = "test-link-secret";

const DENY_UNAPPROVED: &str = "This device is not approved on this server";
const DENY_INCOMING_ONLY: &str = "This device is set to incoming only";
const DENY_TARGET: &str = "The remote device is not approved on this server.";
const NO_RELAY: &str = "No relay server is available";

// ---- a fake console ---------------------------------------------------------

#[derive(Default)]
struct Console {
    body: String,
    version: u32,
    fail: bool,
    pulls: Vec<(Instant, HeaderMap)>,
    not_modified: usize,
    reports: Vec<serde_json::Value>,
}

type Shared = Arc<Mutex<Console>>;

fn authorized(headers: &HeaderMap) -> bool {
    headers.get("accept").and_then(|v| v.to_str().ok()) == Some("application/json")
        && headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {SECRET}"))
        && headers.get("user-agent").and_then(|v| v.to_str().ok())
            == Some(concat!("idesk-server/", env!("CARGO_PKG_VERSION")))
}

async fn policy(Extension(st): Extension<Shared>, mut headers: HeaderMap) -> (StatusCode, HeaderMap, String) {
    let mut c = st.lock().unwrap();
    let mut out = HeaderMap::new();
    if !authorized(&headers) {
        return (StatusCode::UNAUTHORIZED, out, String::new());
    }
    if c.fail {
        return (StatusCode::INTERNAL_SERVER_ERROR, out, String::new());
    }
    let etag = format!("\"v{}\"", c.version);
    out.insert("etag", HeaderValue::from_str(&etag).unwrap());
    let unchanged = headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str());
    headers.remove("authorization");
    c.pulls.push((Instant::now(), headers));
    if unchanged {
        c.not_modified += 1;
        return (StatusCode::NOT_MODIFIED, out, String::new());
    }
    (StatusCode::OK, out, c.body.clone())
}

async fn local_addrs(Extension(st): Extension<Shared>, headers: HeaderMap, body: String) -> StatusCode {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    st.lock().unwrap().reports.push(v);
    StatusCode::OK
}

fn set_policy(st: &Shared, body: serde_json::Value) {
    let mut c = st.lock().unwrap();
    c.body = body.to_string();
    c.version += 1;
}

async fn wait_pull(st: &Shared, index: usize) -> (Instant, HeaderMap) {
    timeout(Duration::from_secs(15), async {
        loop {
            if let Some(request) = st.lock().unwrap().pulls.get(index).cloned() {
                return request;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing policy request {index}"))
}

/// Start a fake console on a free port. Returns its URL and its state.
fn start_console(body: serde_json::Value) -> (String, Shared) {
    let st: Shared = Default::default();
    set_policy(&st, body);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/api/server/policy", get(policy))
        .route("/api/server/local-addrs", post(local_addrs))
        .layer(Extension(st.clone()));
    tokio::spawn(async move {
        axum::Server::from_tcp(listener)
            .unwrap()
            .serve(app.into_make_service())
            .await
            .ok();
    });
    (url, st)
}

// ---- hbbs -------------------------------------------------------------------

struct Hbbs(Child);

impl Drop for Hbbs {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start hbbs in `dir`, linked to `console` when given. Returns its key.
fn spawn_hbbs(dir: &std::path::Path, port: i32, console: Option<&str>) -> (Hbbs, String) {
    spawn_hbbs_env(dir, port, console, &[])
}

fn hbbs_command(dir: &std::path::Path, port: i32) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_idesk-hbbs"));
    cmd.current_dir(dir)
        .args(["-p", &port.to_string(), "-k", "_"])
        .env("TEST_HBBS", "no")
        .env_remove("IDESK_CONSOLE_URL")
        .env_remove("IDESK_SERVER_SECRET")
        .env_remove("IDESK_POLICY_INTERVAL")
        .env_remove("IDESK_POLICY_FAIL_CLOSED")
        .env_remove("IDESK_REGISTER_AUTH_MODE")
        .env_remove("IDESK_REGISTER_AUTH_BOOT")
        .env_remove("CORTENDESK_CONSOLE_URL")
        .env_remove("CORTENDESK_SERVER_SECRET")
        .env_remove("CORTENDESK_POLICY_INTERVAL");
    cmd
}

fn spawn_hbbs_env(
    dir: &std::path::Path,
    port: i32,
    console: Option<&str>,
    env: &[(&str, &str)],
) -> (Hbbs, String) {
    let mut cmd = hbbs_command(dir, port);
    cmd.envs(env.iter().copied());
    if let Some(url) = console {
        cmd.env("IDESK_CONSOLE_URL", url)
            .env("IDESK_SERVER_SECRET", SECRET)
            .env("IDESK_POLICY_INTERVAL", "1");
    }
    launch_hbbs(cmd, dir, port)
}

fn launch_hbbs(mut cmd: Command, dir: &std::path::Path, port: i32) -> (Hbbs, String) {
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut hbbs = Hbbs(cmd.spawn().expect("hbbs starts"));
    let key = support::wait_hbbs(&mut hbbs.0, dir, port);
    (hbbs, key)
}

/// Run an hbbs admin command on its loopback port - 1.
async fn admin(port: i32, cmd: &str) -> String {
    let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{}", port - 1)).await else {
        return String::new();
    };
    s.write_all(cmd.as_bytes()).await.ok();
    let mut out = String::new();
    timeout(Duration::from_secs(2), s.read_to_string(&mut out)).await.ok();
    out
}

/// Wait until hbbs reports a policy containing `needle`.
async fn wait_policy(port: i32, needle: &str) {
    let mut last = String::new();
    for _ in 0..100 {
        last = admin(port, "pol").await;
        if last.contains(needle) {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("policy never showed {needle:?}, last: {last:?}");
}

// ---- peers ------------------------------------------------------------------

/// A registered device: its UDP socket is where hbbs forwards requests for it.
struct Peer {
    sock: UdpSocket,
    id: String,
}

impl Peer {
    async fn register(port: i32, id: &str) -> Peer {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut msg = RendezvousMessage::new();
        msg.set_register_pk(RegisterPk {
            id: id.to_owned(),
            uuid: format!("uuid-{id}").into_bytes().into(),
            pk: vec![7u8; 32].into(),
            ..Default::default()
        });
        let bytes = msg.write_to_bytes().unwrap();
        let mut buf = [0u8; 1024];
        for _ in 0..50 {
            sock.send_to(&bytes, format!("127.0.0.1:{port}")).await.ok();
            if let Ok(Ok((n, _))) = timeout(Duration::from_millis(200), sock.recv_from(&mut buf)).await {
                let res = RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap();
                match res.union {
                    Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                        assert_eq!(
                            r.result.enum_value(),
                            Ok(register_pk_response::Result::OK),
                            "{id} registers"
                        );
                        return Peer { sock, id: id.to_owned() };
                    }
                    other => panic!("unexpected reply to RegisterPk: {other:?}"),
                }
            }
        }
        panic!("hbbs never answered RegisterPk for {id}");
    }

    /// What hbbs forwarded to this peer, if anything, within `ms`. Skips late
    /// answers to a retried registration.
    async fn forwarded(&self, ms: u64) -> Option<RendezvousMessage> {
        let mut buf = [0u8; 1024];
        let deadline = hbb_common::tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(hbb_common::tokio::time::Instant::now());
            let (n, _) = timeout(left, self.sock.recv_from(&mut buf)).await.ok()?.ok()?;
            let msg = RendezvousMessage::parse_from_bytes(&buf[..n]).ok()?;
            if !matches!(msg.union, Some(rendezvous_message::Union::RegisterPkResponse(_))) {
                return Some(msg);
            }
        }
    }
}

type Conn = Framed<TcpStream, BytesCodec>;

async fn connect(port: i32) -> Conn {
    for _ in 0..100 {
        if let Ok(s) = TcpStream::connect(format!("127.0.0.1:{port}")).await {
            return Framed::new(s, BytesCodec::new());
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("hbbs never accepted a connection on {port}");
}

async fn send(conn: &mut Conn, msg: RendezvousMessage) {
    conn.send(Bytes::from(msg.write_to_bytes().unwrap()))
        .await
        .expect("request sent");
}

/// The next reply that is not the unsolicited key exchange offer.
async fn reply(conn: &mut Conn, ms: u64) -> Option<RendezvousMessage> {
    loop {
        let bytes = match timeout(Duration::from_millis(ms), conn.next()).await {
            Ok(Some(Ok(b))) => b,
            _ => return None,
        };
        let msg = RendezvousMessage::parse_from_bytes(&bytes).expect("reply parses");
        if !matches!(msg.union, Some(rendezvous_message::Union::KeyExchange(_))) {
            return Some(msg);
        }
    }
}

async fn punch(port: i32, key: &str, target: &str, token: &str) -> Conn {
    punch_with_mode(port, key, target, token, false).await
}

async fn punch_with_mode(port: i32, key: &str, target: &str, token: &str, force_relay: bool) -> Conn {
    let mut conn = connect(port).await;
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: target.to_owned(),
        token: token.to_owned(),
        licence_key: key.to_owned(),
        force_relay,
        version: "1.4.3".to_owned(),
        ..Default::default()
    });
    send(&mut conn, msg).await;
    conn
}

async fn request_relay(port: i32, target: &str, token: &str) -> Conn {
    request_relay_at(port, target, token, "").await
}

async fn request_relay_at(port: i32, target: &str, token: &str, address: &str) -> Conn {
    request_relay_with_key(port, target, token, address, "").await
}

async fn request_relay_with_key(
    port: i32, target: &str, token: &str, address: &str, key: &str,
) -> Conn {
    let mut conn = connect(port).await;
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        id: target.to_owned(),
        uuid: "5c8a1d9e-relay-test".to_owned(),
        licence_key: key.to_owned(),
        token: token.to_owned(),
        relay_server: address.to_owned(),
        ..Default::default()
    });
    send(&mut conn, msg).await;
    conn
}

/// Assert the punch was refused with a message containing `text`.
async fn assert_refused(conn: &mut Conn, text: &str, failure: punch_hole_response::Failure) {
    match reply(conn, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::PunchHoleResponse(ph))) => {
            assert!(ph.socket_addr.is_empty(), "a refusal carries no address");
            assert!(
                ph.other_failure.contains(text),
                "expected {text:?}, got {:?}",
                ph.other_failure
            );
            assert_eq!(ph.failure.enum_value(), Ok(failure));
        }
        _ => panic!("expected a refusal"),
    }
}

async fn assert_relay_refused(conn: &mut Conn, text: &str) {
    match reply(conn, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::RelayResponse(rr))) => assert!(
            rr.refuse_reason.contains(text),
            "expected {text:?}, got {:?}",
            rr.refuse_reason
        ),
        _ => panic!("expected a relay refusal"),
    }
}

/// Assert hbbs passed the punch on: the target is asked for its local
/// address (both ends share 127.0.0.1) and the initiator is not refused.
async fn assert_forwarded(conn: &mut Conn, target: &Peer) -> FetchLocalAddr {
    let msg = target.forwarded(3000).await;
    let fla = match msg.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::FetchLocalAddr(fla))) => fla,
        _ => panic!("{} should have been asked for its local address", target.id),
    };
    assert!(reply(conn, 300).await.is_none(), "the initiator must not be refused");
    // The device echoes this in its connection audit (issue #130).
    assert_eq!(fla.controlled_context.conn_audit_ref, "cd1/lan");
    fla
}

fn sha256_hex(s: &str) -> String {
    sha256::hash(s.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn ticket(expires_in: i64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let signed = format!("cdw1.{}.web-1", now + expires_in);
    let mut st = hmacsha256::State::init(SECRET.as_bytes());
    st.update(signed.as_bytes());
    let sig: String = st.finalize().0.iter().map(|b| format!("{b:02x}")).collect();
    format!("{signed}.{sig}")
}

// ---- tests ------------------------------------------------------------------

#[tokio::test]
async fn console_aliases_respect_the_priority_of_each_source() {
    let (url, _console) = start_console(serde_json::json!({ "mode": "approved" }));
    let dir = tempfile::tempdir().unwrap();
    // Both files must win over the new environment names. The explicit file
    // also overrides the working directory's secret.
    std::fs::write(
        dir.path().join(".env"),
        format!("CORTENDESK_CONSOLE_URL={url}\nIDESK_SERVER_SECRET=overridden\n"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("settings.ini"),
        format!("cortendesk-server-secret={SECRET}\nIDESK_SERVER_SECRET=\n"),
    )
    .unwrap();
    let mut cmd = hbbs_command(dir.path(), PORT_CONFIG);
    cmd.args(["-c", "settings.ini"])
        .env("IDESK_CONSOLE_URL", "http://127.0.0.1:1")
        .env("IDESK_SERVER_SECRET", "inherited");
    let (_hbbs, _) = launch_hbbs(cmd, dir.path(), PORT_CONFIG);
    wait_policy(PORT_CONFIG, "mode=approved").await;
}

#[test]
fn hbbs_preflight_checks_the_effective_listeners_without_starting_them() {
    let dir = tempfile::tempdir().unwrap();
    for (bind, port, valid) in [
        ("::1", "3", true), ("127.0.0.1", "65533", true),
        ("localhost", "21116", false), ("", "2", false),
        ("", "65534", false), ("", "not-a-number", false),
    ] {
        std::fs::write(dir.path().join(".env"), format!("BIND={bind}\nPORT={port}\n")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_idesk-utils"))
            .current_dir(dir.path()).env_clear().args(["check-config", "hbbs"])
            .env("BIND", "0.0.0.0").env("PORT", "21116").output().unwrap();
        assert_eq!(out.status.success(), valid, "{bind} {port}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn managed_server_and_node_roles_cannot_be_combined() {
    let dir = tempfile::tempdir().unwrap();
    let check = env!("CARGO_BIN_EXE_idesk-utils");
    for (program, args) in [
        (check, &["check-config"][..]),
        (check, &["check-config", "hbbs"][..]),
        (check, &["check-config", "hbbr"][..]),
        (env!("CARGO_BIN_EXE_idesk-hbbr"), &["-p", "0"][..]),
        (env!("CARGO_BIN_EXE_idesk-hbbs"), &["-p", "0"][..]),
    ] {
        let out = Command::new(program).current_dir(dir.path()).env_clear()
            .env("IDESK_MANAGED_SERVER", "1").env("IDESK_NODE_UID", "node1")
            .env("IDESK_CONSOLE_URL", "http://127.0.0.1:8080")
            .env("IDESK_SERVER_SECRET", SECRET).args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("IDESK_NODE_"), "{program} {args:?}");
        assert!(!err.contains(SECRET));
    }
}

#[test]
fn managed_server_checks_file_overrides_in_both_daemons_and_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(".env");
    let preflight = env!("CARGO_BIN_EXE_idesk-utils");
    for program in [
        preflight,
        env!("CARGO_BIN_EXE_idesk-hbbs"),
        env!("CARGO_BIN_EXE_idesk-hbbr"),
    ] {
        let mut cmd = Command::new(program);
        cmd.current_dir(dir.path())
            .env("IDESK_MANAGED_SERVER", "1")
            .env("IDESK_POLICY_FAIL_CLOSED", "Y")
            .env("IDESK_CONSOLE_URL", "http://127.0.0.1:8080")
            .env("IDESK_SERVER_SECRET", SECRET)
            .env_remove("CORTENDESK_CONSOLE_URL")
            .env_remove("CORTENDESK_SERVER_SECRET")
            .env_remove("KEY");
        if program == preflight {
            cmd.arg("check-config");
        } else {
            // An invalid port prevents a long-running child if validation regresses.
            cmd.args(["-p", "0", "-k", "_"]);
        }
        for (line, field) in [
            ("db-url=previous.sqlite", "DB_URL"),
            ("IDESK_POLICY_FAIL_CLOSED=off", "IDESK_POLICY_FAIL_CLOSED"),
            ("CORTENDESK_CONSOLE_URL=http://previous.invalid", "IDESK_CONSOLE_URL"),
            ("cortendesk-server-secret=previous-secret", "IDESK_SERVER_SECRET"),
            ("IDESK_SERVER_SECRET=previous-secret", "IDESK_SERVER_SECRET"),
            ("KEY=previous-key", "KEY"),
        ] {
            std::fs::write(&file, format!("IDESK_MANAGED_SERVER=0\n{line}\n")).unwrap();
            let output = cmd.output().unwrap();
            assert!(!output.status.success());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(field), "{field} was not rejected by {program}");
            for log in [&output.stdout, &output.stderr] {
                let log = String::from_utf8_lossy(log);
                assert!(!log.contains(SECRET) && !log.contains("previous"));
            }
        }
        if program == preflight {
            for db in ["", "db_v2.sqlite3", "./db_v2.sqlite3"] {
                std::fs::write(
                    &file,
                    format!("DB_URL={db}\nCORTENDESK_CONSOLE_URL=http://127.0.0.1:8080/\n\
                             IDESK_SERVER_SECRET=\nCORTENDESK_SERVER_SECRET={SECRET}\n\
                             RELAY_SERVERS=relay.example.org\nSINGLE_BANDWIDTH=50\nKEY=_\n"),
                )
                .unwrap();
                assert!(cmd.output().unwrap().status.success());
            }
            // The explicit Web marker is never taken from a standalone server file.
            std::fs::write(&file, "IDESK_MANAGED_SERVER=1\nDB_URL=custom.sqlite\nKEY=custom\n").unwrap();
            cmd.env_remove("IDESK_MANAGED_SERVER");
            assert!(cmd.output().unwrap().status.success());
        }
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn fail_closed_requires_a_valid_setting_and_console_link() {
    let dir = tempfile::tempdir().unwrap();
    for value in ["Y", "unknown"] {
        let output = hbbs_command(dir.path(), 1)
            .env("IDESK_POLICY_FAIL_CLOSED", value)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("IDESK_POLICY_FAIL_CLOSED"));
    }
}

#[test]
fn a_standalone_file_key_flag_cannot_hide_a_legacy_key() {
    let dir = tempfile::tempdir().unwrap();
    let output = hbbs_command(dir.path(), 0)
        .env("KEY", "old-deployment-key")
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && error.contains("conflicts with KEY"));
    assert!(!error.contains("old-deployment-key"));
    assert!(!dir.path().join("id_ed25519").exists());
}

#[test]
fn startup_does_not_log_key_material_or_update_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("startup.log");
    let log = std::fs::File::create(&path).unwrap();
    let port = 31646;
    let mut server = Hbbs(hbbs_command(dir.path(), port)
        .env("SOFTWARE_URL", "https://update.invalid/client-1.2.3.exe")
        .env("RUST_LOG", "debug")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn().unwrap());
    let key = support::wait_hbbs(&mut server.0, dir.path(), port);
    drop(server);
    let output = std::fs::read_to_string(&path).unwrap();
    let private = std::fs::read_to_string(dir.path().join("id_ed25519")).unwrap();
    assert!(!output.contains(&key) && !output.contains(private.trim()));
    assert!(!output.contains("update.invalid") && !output.contains("Key: "));
}

#[test]
fn conflicting_or_incomplete_console_settings_stop_startup_without_logging_values() {
    let dir = tempfile::tempdir().unwrap();
    for conflict in [true, false] {
        // Even if validation regresses, port 1 will stop startup immediately.
        let mut cmd = hbbs_command(dir.path(), 1);
        cmd.env("IDESK_SERVER_SECRET", SECRET);
        if conflict {
            cmd.env("CORTENDESK_SERVER_SECRET", "different-value")
                .env("IDESK_CONSOLE_URL", "http://127.0.0.1:1");
        }
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("IDESK_SERVER_SECRET"));
        assert_eq!(error.contains("Conflicting aliases"), conflict);
        for log in [&output.stdout, &output.stderr] {
            let log = String::from_utf8_lossy(log);
            assert!(!log.contains(SECRET) && !log.contains("different-value"));
        }
    }
}

#[tokio::test]
async fn empty_console_placeholders_do_not_disable_an_inherited_policy() {
    let (url, _console) = start_console(serde_json::json!({ "mode": "approved" }));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "CORTENDESK_CONSOLE_URL=\nIDESK_SERVER_SECRET=\n",
    )
    .unwrap();
    let (_hbbs, _) = spawn_hbbs(dir.path(), PORT_EMPTY_CONFIG, Some(&url));
    wait_policy(PORT_EMPTY_CONFIG, "mode=approved").await;
}

/// No console link: hbbs behaves exactly as before, and anyone may connect.
#[tokio::test]
async fn without_a_console_link_nothing_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_OPEN, None);
    wait_policy(PORT_OPEN, "console link off").await;

    let target = Peer::register(PORT_OPEN, "open-target").await;
    let mut conn = punch(PORT_OPEN, &key, &target.id, "").await;
    assert_forwarded(&mut conn, &target).await;
}

#[tokio::test]
async fn cold_start_is_open_by_default_when_the_console_is_down() {
    let (url, console) = start_console(serde_json::json!({"mode": "open"}));
    console.lock().unwrap().fail = true;
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_COLD, Some(&url));
    wait_policy(PORT_COLD, "every device allowed").await;
    let target = Peer::register(PORT_COLD, "cold-target").await;
    for token in ["", "unrecognized"] {
        let mut denied = request_relay(PORT_COLD, &target.id, token).await;
        assert_relay_refused(&mut denied, NO_RELAY).await;
    }
    let mut conn = punch(PORT_COLD, &key, &target.id, "").await;
    assert_forwarded(&mut conn, &target).await;
}

#[tokio::test]
async fn strict_start_allows_registration_but_waits_for_a_valid_policy() {
    let (url, console) = start_console(serde_json::json!({"mode": "approved"}));
    console.lock().unwrap().fail = true;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "IDESK_POLICY_FAIL_CLOSED=\n").unwrap();
    let (_hbbs, key) = spawn_hbbs_env(
        dir.path(),
        PORT_STRICT,
        Some(&url),
        &[("IDESK_POLICY_FAIL_CLOSED", "Y")],
    );
    wait_policy(PORT_STRICT, "new sessions blocked").await;
    let target = Peer::register(PORT_STRICT, "strict-target").await;
    let mut conn = punch(PORT_STRICT, &key, &target.id, &ticket(60)).await;
    assert_refused(&mut conn, "policy is unavailable", punch_hole_response::Failure::LICENSE_MISMATCH).await;
    let mut conn = request_relay(PORT_STRICT, &target.id, "").await;
    assert_relay_refused(&mut conn, "policy is unavailable").await;
    console.lock().unwrap().fail = false;
    wait_policy(PORT_STRICT, "mode=approved").await;
    let mut conn = punch(PORT_STRICT, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
    set_policy(&console, serde_json::json!({"mode": "open"}));
    wait_policy(PORT_STRICT, "mode=open").await;
    let mut conn = punch(PORT_STRICT, &key, &target.id, "").await;
    assert_forwarded(&mut conn, &target).await;
}

#[tokio::test]
async fn failed_cache_writes_retry_the_latest_policy_even_after_304_and_outage() {
    let (url, console) = start_console(serde_json::json!({"mode": "open"}));
    let dir = tempfile::tempdir().unwrap();
    // Let hbbs initialize its identity first. A snapshot without a private
    // key correctly triggers the existing-volume guard on a fresh start.
    console.lock().unwrap().fail = true;
    let (_hbbs, _) = spawn_hbbs(dir.path(), PORT_RETRY, Some(&url));
    wait_policy(PORT_RETRY, "every device allowed").await;
    // A directory at the file path prevents atomic replacement, even as root.
    let path = dir.path().join("policy_snapshot.json");
    std::fs::create_dir(&path).unwrap();
    console.lock().unwrap().fail = false;
    wait_policy(PORT_RETRY, "mode=open").await;
    set_policy(&console, serde_json::json!({
        "mode": "approved", "allow": ["current"],
        "relay_pool": {"schema": 1, "version": 7, "nodes": []},
        "relay_runtime": {
            "schema": 1, "pool_version": 7, "ttl_seconds": 30, "web_blocked": false, "nodes": []
        }
    }));
    wait_policy(PORT_RETRY, "mode=approved allow=1").await;
    let before = console.lock().unwrap().not_modified;
    for _ in 0..100 {
        if console.lock().unwrap().not_modified > before {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(console.lock().unwrap().not_modified > before);
    console.lock().unwrap().fail = true;
    std::fs::remove_dir(&path).unwrap();
    for _ in 0..100 {
        if let Ok(data) = std::fs::read_to_string(&path) {
            let saved: serde_json::Value = serde_json::from_str(&data).unwrap();
            assert_eq!(saved["mode"], "approved");
            assert_eq!(saved["allow"], serde_json::json!(["current"]));
            assert_eq!(saved["relay_pool"]["version"], 7);
            assert_eq!(saved["relay_pool"]["nodes"], serde_json::json!([]));
            assert!(saved.get("relay_runtime").is_none());
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("policy cache did not recover after the write error");
}

/// Approved-only mode: a pending device is refused; approving it in the
/// console lets it through on the next refresh.
#[tokio::test]
async fn pending_initiator_is_refused_until_approved() {
    let (url, console) = start_console(serde_json::json!({
        "mode": "approved", "allow": ["appr-target"], "incoming_only": [], "tokens": {}
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_APPROVE, Some(&url));
    wait_policy(PORT_APPROVE, "mode=approved allow=1").await;

    let target = Peer::register(PORT_APPROVE, "appr-target").await;
    let _initiator = Peer::register(PORT_APPROVE, "appr-pending").await;

    let mut conn = punch(PORT_APPROVE, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
    let mut conn = request_relay(PORT_APPROVE, &target.id, "").await;
    assert_relay_refused(&mut conn, DENY_UNAPPROVED).await;
    assert!(target.forwarded(300).await.is_none(), "nothing reaches the target");

    // Approved, but signed out: without IP matching nothing identifies it.
    set_policy(&console, serde_json::json!({
        "mode": "approved", "allow": ["appr-target", "appr-pending"], "incoming_only": [], "tokens": {}
    }));
    wait_policy(PORT_APPROVE, "allow=2").await;

    let mut conn = punch(PORT_APPROVE, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;

    // With IP matching on, the registration from this IP identifies it.
    set_policy(&console, serde_json::json!({
        "mode": "approved", "allow": ["appr-target", "appr-pending"], "incoming_only": [], "tokens": {},
        "ip_match": true
    }));
    wait_policy(PORT_APPROVE, "ip_match=true").await;

    let mut conn = punch(PORT_APPROVE, &key, &target.id, "").await;
    assert_forwarded(&mut conn, &target).await;

    let _conn = request_relay(PORT_APPROVE, &target.id, "").await;
    match target.forwarded(3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::RequestRelay(rr))) => {
            assert_eq!(rr.controlled_context.conn_audit_ref, "cd1/relay");
        }
        _ => panic!("expected the relay request at the target"),
    }
}

/// Approved-only mode: an approved device cannot reach an unapproved one.
#[tokio::test]
async fn unapproved_target_is_refused() {
    let (url, _console) = start_console(serde_json::json!({
        "mode": "approved", "allow": ["tgt-desk"], "incoming_only": [], "tokens": {},
        "ip_match": true
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_TARGET, Some(&url));
    wait_policy(PORT_TARGET, "mode=approved").await;

    let _desk = Peer::register(PORT_TARGET, "tgt-desk").await;
    let stranger = Peer::register(PORT_TARGET, "tgt-stranger").await;

    let mut conn = punch(PORT_TARGET, &key, &stranger.id, "").await;
    assert_refused(&mut conn, DENY_TARGET, punch_hole_response::Failure::ID_NOT_EXIST).await;
    // A denied target must produce the same refusal even without a peer record.
    let mut conn = punch(PORT_TARGET, &key, "tgt-absent", "").await;
    assert_refused(&mut conn, DENY_TARGET, punch_hole_response::Failure::ID_NOT_EXIST).await;
    let mut conn = request_relay(PORT_TARGET, &stranger.id, "").await;
    assert_relay_refused(&mut conn, DENY_TARGET).await;
    assert!(stranger.forwarded(300).await.is_none());
}

/// Incoming-only is enforced in open mode too: the device can be reached but
/// cannot start a session.
#[tokio::test]
async fn incoming_only_device_receives_but_cannot_start() {
    let (url, _console) = start_console(serde_json::json!({
        "mode": "open", "allow": ["io-desk", "io-kiosk"], "incoming_only": ["io-kiosk"], "tokens": {}
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_INCOMING, Some(&url));
    wait_policy(PORT_INCOMING, "mode=open").await;

    let desk = Peer::register(PORT_INCOMING, "io-desk").await;
    let kiosk = Peer::register(PORT_INCOMING, "io-kiosk").await;

    // kiosk -> desk: the only other peer at this IP is the kiosk itself.
    let mut conn = punch(PORT_INCOMING, &key, &desk.id, "").await;
    assert_refused(&mut conn, DENY_INCOMING_ONLY, punch_hole_response::Failure::LICENSE_MISMATCH).await;
    let mut conn = request_relay(PORT_INCOMING, &desk.id, "").await;
    assert_relay_refused(&mut conn, DENY_INCOMING_ONLY).await;

    // desk -> kiosk works.
    for token in ["cdw1.invalid", "cdw2.invalid"] {
        let mut refused = punch(PORT_INCOMING, &key, &kiosk.id, token).await;
        assert_refused(&mut refused, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
        let mut refused = request_relay(PORT_INCOMING, &kiosk.id, token).await;
        assert_relay_refused(&mut refused, DENY_UNAPPROVED).await;
    }
    let mut conn = punch(PORT_INCOMING, &key, &kiosk.id, "").await;
    assert_forwarded(&mut conn, &kiosk).await;
}

/// A signed-in client is identified by its access token, ahead of the IP
/// match; the console's web client by its signed ticket.
#[tokio::test]
async fn access_token_and_web_ticket_identify_the_initiator() {
    let (url, _console) = start_console(serde_json::json!({
        "mode": "approved",
        "allow": ["tok-target", "tok-approved"],
        "incoming_only": [],
        "tokens": {
            sha256_hex("token-of-approved"): "tok-approved",
            sha256_hex("token-of-pending"): "tok-pending",
        },
        "ip_match": true
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_TOKEN, Some(&url));
    wait_policy(PORT_TOKEN, "tokens=2").await;
    let target = Peer::register(PORT_TOKEN, "tok-target").await;

    // Nobody else is registered here, so without identity: refused.
    let mut conn = punch(PORT_TOKEN, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;

    // Test console credentials before any successful punch could grant a fallback.
    // Relay admission needs the original credential, but the target must never receive it.
    let mut denied = request_relay(PORT_TOKEN, &target.id, "token-of-pending").await;
    assert_relay_refused(&mut denied, DENY_UNAPPROVED).await;
    let mut wrong = request_relay_with_key(PORT_TOKEN, &target.id, "token-of-approved", "", "wrong").await;
    assert_relay_refused(&mut wrong, NO_RELAY).await;
    for token in ["token-of-approved".to_owned(), ticket(600)] {
        let _conn = request_relay(PORT_TOKEN, &target.id, &token).await;
        let forwarded = target.forwarded(3000).await.expect("relay request");
        assert!(forwarded.has_request_relay());
        let relay = forwarded.request_relay();
        assert!(relay.token.is_empty());
        assert!(relay.control_permissions.is_none());
        assert_eq!(relay.controlled_context.conn_audit_ref, "cd1/relay");
    }

    let mut conn = punch(PORT_TOKEN, &key, &target.id, "token-of-approved").await;
    assert_forwarded(&mut conn, &target).await;

    let mut conn = punch(PORT_TOKEN, &key, &target.id, &ticket(600)).await;
    assert_forwarded(&mut conn, &target).await;
    let mut conn = punch(PORT_TOKEN, &key, &target.id, &ticket(-5)).await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;

    // The token decides even when the IP match would let it through.
    let _approved = Peer::register(PORT_TOKEN, "tok-approved").await;
    for token in ["unknown-token", "cdw1.invalid", "cdw2.invalid"] {
        let mut refused = punch(PORT_TOKEN, &key, &target.id, token).await;
        assert_refused(&mut refused, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
    }
    let mut conn = punch(PORT_TOKEN, &key, &target.id, "token-of-pending").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
    let mut conn = punch(PORT_TOKEN, &key, &target.id, "").await;
    assert_forwarded(&mut conn, &target).await;
}

/// The last good policy survives a console outage and a restart. A valid
/// runtime permits an unchanged policy to be renewed by 304.
#[tokio::test]
async fn console_outage_keeps_the_last_policy() {
    let (url, console) = start_console(serde_json::json!({
        "mode": "approved", "allow": ["out-target"], "incoming_only": [], "tokens": {},
        "relay_pool": {"schema": 1, "version": 1, "nodes": []},
        "relay_runtime": {
            "schema": 1, "pool_version": 1, "ttl_seconds": 30, "web_blocked": false, "nodes": []
        }
    }));
    let dir = tempfile::tempdir().unwrap();
    let (hbbs, key) = spawn_hbbs_env(
        dir.path(),
        PORT_OUTAGE,
        None,
        &[
            ("CORTENDESK_CONSOLE_URL", &url),
            ("CORTENDESK_SERVER_SECRET", SECRET),
            ("CORTENDESK_POLICY_INTERVAL", "1"),
        ],
    );
    wait_policy(PORT_OUTAGE, "mode=approved").await;
    sleep(Duration::from_millis(2500)).await;
    assert!(console.lock().unwrap().not_modified > 0, "an unchanged policy answers 304");
    assert!(dir.path().join("policy_snapshot.json").exists());

    console.lock().unwrap().fail = true;
    sleep(Duration::from_millis(2500)).await;
    let target = Peer::register(PORT_OUTAGE, "out-target").await;
    let mut conn = punch(PORT_OUTAGE, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;

    // Restart under the new names with the console down. Keep the same
    // identity and enforce the snapshot written under the legacy names.
    drop(hbbs);
    sleep(Duration::from_millis(500)).await;
    let (_hbbs, restarted_key) = spawn_hbbs(dir.path(), PORT_OUTAGE, Some(&url));
    assert_eq!(restarted_key, key);
    wait_policy(PORT_OUTAGE, "mode=approved").await;
    let target = Peer::register(PORT_OUTAGE, "out-target").await;
    let mut conn = punch(PORT_OUTAGE, &key, &target.id, "").await;
    assert_refused(&mut conn, DENY_UNAPPROVED, punch_hole_response::Failure::LICENSE_MISMATCH).await;
}

#[tokio::test]
async fn managed_empty_pool_survives_bad_and_legacy_updates_and_an_offline_restart() {
    let (url, console) = start_console(serde_json::json!({"mode": "open"}));
    let dir = tempfile::tempdir().unwrap();
    let cache = || -> serde_json::Value {
        let bytes = std::fs::read(dir.path().join("policy_snapshot.json")).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };
    let legacy = [("RELAY_SERVERS", "old.example.org:21117")];
    let (hbbs, _) = spawn_hbbs_env(dir.path(), PORT_POOL, Some(&url), &legacy);
    wait_policy(PORT_POOL, "mode=open").await;
    assert_eq!(admin(PORT_POOL, "rs").await.trim(), "old.example.org:21117");

    set_policy(&console, serde_json::json!({
        "mode": "approved", "allow": ["desk"],
        "relay_pool": {"schema": 1, "version": 17, "nodes": []},
        "relay_runtime": {
            "schema": 1, "pool_version": 17, "ttl_seconds": 1, "web_blocked": false, "nodes": []
        }
    }));
    wait_policy(PORT_POOL, "mode=approved allow=1").await;
    assert!(admin(PORT_POOL, "rs").await.trim().is_empty());
    // The one-second poll sleeps after installing the one-second runtime.
    // Even an unchanged ETag must not renew an expired decision.
    let next = console.lock().unwrap().pulls.len();
    let (_, expired) = wait_pull(&console, next).await;
    assert_eq!(expired["x-idesk-relay-applied-version"], "17");
    assert!(!expired.contains_key("if-none-match"));

    // A broken pool must neither restore old.example.org nor block revocation.
    set_policy(&console, serde_json::json!({"mode": "approved", "relay_pool": null}));
    wait_policy(PORT_POOL, "mode=approved allow=0").await;
    let next = console.lock().unwrap().pulls.len();
    let (_, retry) = wait_pull(&console, next).await;
    assert!(!retry.contains_key("if-none-match"));
    assert_eq!(retry["x-idesk-relay-applied-version"], "17");
    assert!(!retry.contains_key("x-idesk-relay-probe-result"));
    let revoked = cache();
    assert_eq!(revoked["allow"], serde_json::json!([]));
    assert_eq!(revoked["relay_pool"]["version"], 17);

    set_policy(&console, serde_json::json!({"mode": "open", "incoming_only": ["desk"]}));
    wait_policy(PORT_POOL, "mode=open allow=0 incoming_only=1").await;
    let next = console.lock().unwrap().pulls.len();
    let (_, legacy_ack) = wait_pull(&console, next).await;
    assert!(!legacy_ack.contains_key("if-none-match"), "legacy response has no runtime");
    assert_eq!(legacy_ack["x-idesk-relay-applied-version"], "17");
    let retained = cache();
    assert_eq!(retained["relay_pool"]["version"], 17);
    assert_eq!(retained["relay_pool"]["nodes"], serde_json::json!([]));
    assert_eq!(retained["incoming_only"], serde_json::json!(["desk"]));

    console.lock().unwrap().fail = true;
    drop(hbbs);
    let (_hbbs, _) = spawn_hbbs_env(dir.path(), PORT_POOL, Some(&url), &legacy);
    wait_policy(PORT_POOL, "mode=open allow=0 incoming_only=1").await;
    assert!(admin(PORT_POOL, "rs").await.trim().is_empty());
}

#[tokio::test]
async fn probes_wake_a_slow_policy_poll_and_report_the_full_ordered_bitmap() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let web = "8e29806d-5c03-4656-b8bd-20752d3ca214";
    let tcp = "7f68babe-bc20-4c06-b14a-adc658854355";
    let (url, console) = start_console(serde_json::json!({
        "mode": "open",
        "relay_pool": {
            "schema": 1, "version": 13, "web_node_uid": web,
            "nodes": [
                {
                    "uid": web, "group": "default", "host": "web.example.org", "port": 21117,
                    "native_enabled": false, "native_ws_enabled": false,
                    "probe_host": "127.0.0.2", "probe_port": port
                },
                {
                    "uid": tcp, "group": "default",
                    "host": "tcp.example.org", "port": 32117,
                    "native_enabled": true, "native_ws_enabled": false,
                    "probe_host": "127.0.0.1", "probe_port": port
                }
            ]
        },
        "relay_runtime": {
            "schema": 1, "pool_version": 13, "ttl_seconds": 30, "web_blocked": false,
            "nodes": [
                {"uid": web, "load_band": "normal", "weight": 100},
                {"uid": tcp, "load_band": "high", "weight": 10}
            ]
        }
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, _) = spawn_hbbs_env(dir.path(), PORT_PROBES, None, &[
        ("IDESK_CONSOLE_URL", &url),
        ("IDESK_SERVER_SECRET", SECRET),
        ("IDESK_POLICY_INTERVAL", "300"),
    ]);
    let (_, initial) = wait_pull(&console, 0).await;
    assert_eq!(initial["x-idesk-relay-capability"], "1");
    assert_eq!(initial["x-idesk-relay-runtime"], "1");
    assert!(!initial.contains_key("if-none-match"));
    assert_eq!(initial["x-idesk-policy-interval"], "300");
    assert!(!initial.contains_key("x-idesk-relay-applied-version"));

    // The first node is web-only and unreachable. It still occupies bit 0.
    let (_, first) = wait_pull(&console, 1).await;
    assert_eq!(first["x-idesk-relay-applied-version"], "13");
    assert_eq!(first["x-idesk-relay-probe-version"], "13");
    assert_eq!(first["x-idesk-relay-probe-result"], "01");
    assert_eq!(console.lock().unwrap().not_modified, 1);
    assert_eq!(admin(PORT_PROBES, "rs").await.trim(), "tcp.example.org:32117");

    // A change in reachability wakes the same GET. Its response publishes
    // an empty pool, which in turn needs a prompt, throttled acknowledgement.
    set_policy(&console, serde_json::json!({
        "mode": "open", "relay_pool": {"schema": 1, "version": 14, "nodes": []}
    }));
    drop(listener);
    let (changed_at, failed) = wait_pull(&console, 2).await;
    assert_eq!(failed["x-idesk-relay-probe-version"], "13");
    assert_eq!(failed["x-idesk-relay-probe-result"], "00");
    let (ack_at, empty) = wait_pull(&console, 3).await;
    // Timestamps are sampled on receipt, allowing some loopback scheduling jitter.
    assert!(ack_at.duration_since(changed_at) >= Duration::from_millis(2800));
    assert_eq!(empty["x-idesk-relay-applied-version"], "14");
    assert!(!empty.contains_key("if-none-match"), "v13 runtime cannot renew v14");
    assert!(!empty.contains_key("x-idesk-relay-probe-version"));
    assert!(!empty.contains_key("x-idesk-relay-probe-result"));
}

async fn wait_for_relays(port: i32, expected: &str) {
    for _ in 0..100 {
        if admin(port, "rs").await.trim() == expected {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("expected active relays {expected:?}");
}

/// A device opens a separate signalling connection to answer hbbs.
async fn relay_round_trip(port: i32, controller: &mut Conn, answer: RelayResponse) -> RelayResponse {
    let mut responder = connect(port).await;
    let mut message = RendezvousMessage::new();
    message.set_relay_response(answer);
    send(&mut responder, message).await;
    match reply(controller, 3000).await.and_then(|message| message.union) {
        Some(rendezvous_message::Union::RelayResponse(response)) => response,
        _ => panic!("expected a relay response"),
    }
}

fn valid_relay_ticket(key: &str, uid: &str, uuid: &str, ticket: &str) -> bool {
    use idesk_server::relay_ticket::{accepts, RelayTicketMode};
    accepts(RelayTicketMode::Required, key, Some(uid), uuid, ticket, idesk_server::common::now())
}

fn offered_uuid(key: &str, uid: &str, ticket: &str) -> String {
    let payload = ticket.split('.').nth(1).unwrap();
    let bytes = base64::decode_config(payload, base64::URL_SAFE_NO_PAD).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let uuid = claims["u"].as_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(uuid).unwrap().get_version_num(), 4);
    assert!(valid_relay_ticket(key, uid, uuid, ticket));
    uuid.to_owned()
}

async fn assert_forced_relay(port: i32, key: &str, target: &Peer, expected: &str, uid: &str) {
    let mut controller = punch_with_mode(port, key, &target.id, "", true).await;
    let message = target.forwarded(3000).await.expect("forced punch reaches the device");
    assert!(message.has_punch_hole());
    let punch = message.punch_hole();
    assert!(punch.force_relay);
    assert_eq!(punch.relay_server, expected);
    // Legacy devices mint a fresh UUID even when a ticket was offered.
    let _ = offered_uuid(key, uid, &punch.relay_ticket);
    let uuid = uuid::Uuid::new_v4().to_string();
    let mut answer = RelayResponse {
        socket_addr: punch.socket_addr.clone(),
        relay_server: punch.relay_server.clone(),
        uuid: uuid.clone(),
        version: "1.5.5".to_owned(),
        ..Default::default()
    };
    answer.set_id(target.id.clone());
    let received = relay_round_trip(port, &mut controller, answer).await;
    assert!(received.refuse_reason.is_empty());
    assert_eq!(received.relay_server, expected);
    assert_eq!(received.uuid, uuid);
    assert!(valid_relay_ticket(key, uid, &uuid, &received.relay_ticket));
}

#[tokio::test]
async fn managed_relays_rotate_on_forced_punch_and_stop_routing_removed_nodes() {
    // Keep both listeners reachable even after administrative removal.
    let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let c = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let node = |uid: &str, listener: &std::net::TcpListener| serde_json::json!({
        "uid": uid, "host": "127.0.0.1", "port": listener.local_addr().unwrap().port(),
        "group": "default", "native_enabled": true, "native_ws_enabled": false
    });
    let node_b = node("b1d11341-d938-4598-88d3-157aeac83fd4", &b);
    let node_c = node("c48f7056-26e3-42fb-8696-271a8c6bc7d7", &c);
    let addr_b = b.local_addr().unwrap().to_string();
    let addr_c = c.local_addr().unwrap().to_string();
    let (url, console) = start_console(serde_json::json!({
        "mode": "open", "relay_pool": {"schema": 1, "version": 1, "nodes": [node_b, node_c]}
    }));
    let dir = tempfile::tempdir().unwrap();
    let port = PORT_ROTATION;
    let (_hbbs, key) = spawn_hbbs_env(
        dir.path(), port, Some(&url), &[("MASK", "127.0.0.0/8"), ("LOCAL_IP", "127.0.0.9")],
    );
    wait_for_relays(port, &format!("{addr_b}\n{addr_c}")).await;
    let mut unauthenticated = request_relay_at(port, "absent-target", "", &addr_b).await;
    assert_relay_refused(&mut unauthenticated, NO_RELAY).await;
    let mut offline = request_relay_with_key(port, "absent-target", "", &addr_b, &key).await;
    assert_relay_refused(&mut offline, "Remote desktop is offline").await;
    let target = Peer::register(port, "pool-target").await;
    for (token, supplied) in [("", ""), ("", "wrong"), ("unknown", "")] {
        let mut denied = request_relay_with_key(port, &target.id, token, &addr_b, supplied).await;
        assert_relay_refused(&mut denied, NO_RELAY).await;
    }
    assert!(target.forwarded(300).await.is_none());
    let b_uid = node_b["uid"].as_str().unwrap();
    let c_uid = node_c["uid"].as_str().unwrap();
    for (address, uid) in [(&addr_b, b_uid), (&addr_c, c_uid), (&addr_b, b_uid)] {
        assert_forced_relay(port, &key, &target, address, uid).await;
    }

    // An explicit RequestRelay already names its relay and UUID. The real
    // device acknowledges it without echoing either field.
    let mut controller = request_relay_at(port, &target.id, "", &addr_b).await;
    let message = target.forwarded(3000).await.expect("relay request reaches the device");
    assert!(message.has_request_relay());
    let request = message.request_relay();
    assert_eq!(request.relay_server, addr_b);
    assert_eq!(request.uuid, "5c8a1d9e-relay-test");
    assert!(valid_relay_ticket(&key, b_uid, &request.uuid, &request.relay_ticket));
    assert!(!valid_relay_ticket(&key, c_uid, &request.uuid, &request.relay_ticket));
    let ack = RelayResponse {
        socket_addr: request.socket_addr.clone(), relay_ticket: "untrusted".into(), ..Default::default()
    };
    let received = relay_round_trip(port, &mut controller, ack).await;
    assert!(received.refuse_reason.is_empty() && received.uuid.is_empty() && received.relay_server.is_empty());
    assert!(received.relay_ticket == request.relay_ticket);

    // The controller prefers C alone, but B has the lowest total RTT.
    let hints = |x, y| serde_json::json!({
        "schema": 1, "pool_version": 1,
        "samples": [[b_uid, x, true, 0], [c_uid, y, true, 0]]
    }).to_string().into_bytes();
    let mut registration = RendezvousMessage::new();
    registration.set_register_peer(RegisterPeer {
        id: target.id.clone(), relay_hints: hints(10, 180).into(), ..Default::default()
    });
    target.sock.send_to(&registration.write_to_bytes().unwrap(), format!("127.0.0.1:{port}")).await.unwrap();
    assert!(target.forwarded(3000).await.unwrap().has_register_peer_response());
    let mut controller = connect(port).await;
    let mut start = RendezvousMessage::new();
    start.set_punch_hole_request(PunchHoleRequest {
        id: target.id.clone(), licence_key: key.clone(), force_relay: true,
        relay_hints: hints(30, 8).into(), ..Default::default()
    });
    send(&mut controller, start).await;
    let offer = target.forwarded(3000).await.unwrap();
    assert_eq!(offer.punch_hole().relay_server, addr_b);
    let original = offered_uuid(&key, b_uid, &offer.punch_hole().relay_ticket);
    let received = relay_round_trip(port, &mut controller, RelayResponse {
        socket_addr: offer.punch_hole().socket_addr.clone(), relay_server: addr_b.clone(),
        uuid: original.clone(), relay_ticket: "untrusted".into(), ..Default::default()
    }).await;
    assert_eq!(received.relay_uid, b_uid);
    assert_eq!(received.uuid, original);
    assert!(valid_relay_ticket(&key, b_uid, &original, &received.relay_ticket));
    let mut next = connect(port).await;
    let new_uuid = uuid::Uuid::new_v4().to_string();
    let mut retry = RendezvousMessage::new();
    retry.set_request_relay(RequestRelay {
        id: target.id.clone(), uuid: new_uuid.clone(), relay_server: addr_b.clone(),
        relay_ticket: "untrusted".into(),
        relay_hints: serde_json::json!({
            "schema":1, "pool_version":1, "excluded_relays":[b_uid]
        }).to_string().into_bytes().into(), ..Default::default()
    });
    send(&mut next, retry).await;
    let routed = target.forwarded(3000).await.unwrap();
    let forwarded = routed.request_relay();
    assert!(forwarded.relay_hints.is_empty());
    assert_eq!(forwarded.uuid, new_uuid);
    assert_eq!(forwarded.relay_server, addr_c);
    assert!(valid_relay_ticket(&key, c_uid, &new_uuid, &forwarded.relay_ticket));
    let confirmed = relay_round_trip(port, &mut next, RelayResponse {
        socket_addr: forwarded.socket_addr.clone(), ..Default::default()
    }).await;
    assert_eq!(confirmed.uuid, new_uuid);
    assert_eq!(confirmed.relay_uid, c_uid);
    assert_eq!(confirmed.relay_server, addr_c);
    assert!(confirmed.relay_ticket == forwarded.relay_ticket);

    set_policy(&console, serde_json::json!({
        "mode": "open", "relay_pool": {"schema": 1, "version": 2, "nodes": [node_c]}
    }));
    wait_for_relays(port, &addr_c).await;
    let mut removed = request_relay_at(port, &target.id, "", &addr_b).await;
    assert_relay_refused(&mut removed, NO_RELAY).await;
    assert_forced_relay(port, &key, &target, &addr_c, c_uid).await;
    let mut local = punch(port, &key, &target.id, "").await;
    let fetch = assert_forwarded(&mut local, &target).await;
    assert_eq!(fetch.relay_server, addr_c);
    let uuid = offered_uuid(&key, c_uid, &fetch.relay_ticket);
    let response = relay_round_trip(port, &mut local, RelayResponse {
        socket_addr: fetch.socket_addr, relay_server: addr_c.clone(),
        uuid: uuid.clone(), ..Default::default()
    }).await;
    assert!(valid_relay_ticket(&key, c_uid, &uuid, &response.relay_ticket));

    set_policy(&console, serde_json::json!({
        "mode": "open", "relay_pool": {"schema": 1, "version": 3, "nodes": []}
    }));
    wait_for_relays(port, "").await;
    let mut forced = punch_with_mode(port, &key, &target.id, "", true).await;
    assert_refused(&mut forced, NO_RELAY, punch_hole_response::Failure::OFFLINE).await;
    let mut direct = punch(port, &key, &target.id, "").await;
    let fetch = assert_forwarded(&mut direct, &target).await;
    assert!(fetch.relay_server.is_empty() && fetch.relay_ticket.is_empty());
}

/// The LAN address a peer gives when asked for its local address reaches the
/// console, once.
#[tokio::test]
async fn lan_address_is_reported_to_the_console() {
    let (url, console) = start_console(serde_json::json!({
        "mode": "open", "allow": [], "incoming_only": [], "tokens": {}
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_LAN, Some(&url));
    wait_policy(PORT_LAN, "mode=open").await;
    let target = Peer::register(PORT_LAN, "lan-target").await;

    for _ in 0..2 {
        let mut conn = punch(PORT_LAN, &key, &target.id, "").await;
        let fla = assert_forwarded(&mut conn, &target).await;

        // The target answers the way the RustDesk client does.
        let mut answer = connect(PORT_LAN).await;
        let mut msg = RendezvousMessage::new();
        msg.set_local_addr(LocalAddr {
            socket_addr: fla.socket_addr,
            local_addr: AddrMangle::encode("192.168.77.20:50123".parse().unwrap()).into(),
            id: target.id.clone(),
            version: "1.4.3".to_owned(),
            ..Default::default()
        });
        send(&mut answer, msg).await;

        match reply(&mut conn, 3000).await.map(|m| m.union) {
            Some(Some(rendezvous_message::Union::PunchHoleResponse(ph))) => {
                assert!(ph.is_local(), "the initiator gets the local address");
            }
            _ => panic!("expected the local address"),
        }
        sleep(Duration::from_millis(1500)).await;
    }

    let all: Vec<serde_json::Value> = console
        .lock()
        .unwrap()
        .reports
        .iter()
        .flat_map(|r| r["addrs"].as_array().cloned().unwrap_or_default())
        .collect();
    assert_eq!(all.len(), 1, "an unchanged address is reported once: {all:?}");
    assert_eq!(all[0]["id"], "lan-target");
    assert_eq!(all[0]["ip"], "192.168.77.20");
    assert!(all[0]["seen_at"].as_u64().unwrap() > 0);
}

/// A LAN address sent over WebSocket is attributed to the TCP peer, not to the
/// X-Real-IP header, which any client reaching the port can set. The answer
/// comes from 127.0.0.1, where the target registered, while the header claims
/// another address: the report must still arrive.
#[tokio::test]
async fn lan_address_over_websocket_ignores_forwarded_headers() {
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{client::IntoClientRequest, Message},
    };

    let (url, console) = start_console(serde_json::json!({
        "mode": "open", "allow": [], "incoming_only": [], "tokens": {}
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) = spawn_hbbs(dir.path(), PORT_LAN_WS, Some(&url));
    wait_policy(PORT_LAN_WS, "mode=open").await;
    let target = Peer::register(PORT_LAN_WS, "lan-ws-target").await;

    let mut conn = punch(PORT_LAN_WS, &key, &target.id, "").await;
    let fla = assert_forwarded(&mut conn, &target).await;

    let mut req = format!("ws://127.0.0.1:{}", PORT_LAN_WS + 2)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("X-Real-IP", tokio_tungstenite::tungstenite::http::HeaderValue::from_static("203.0.113.9"));
    let (mut ws, _) = connect_async(req).await.expect("websocket connects");
    let mut msg = RendezvousMessage::new();
    msg.set_local_addr(LocalAddr {
        socket_addr: fla.socket_addr,
        local_addr: AddrMangle::encode("192.168.77.30:50123".parse().unwrap()).into(),
        id: target.id.clone(),
        version: "1.4.3".to_owned(),
        ..Default::default()
    });
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into()))
        .await
        .expect("answer sent");

    match reply(&mut conn, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::PunchHoleResponse(ph))) => {
            assert!(ph.is_local(), "the initiator gets the local address");
        }
        _ => panic!("expected the local address"),
    }

    let mut all = vec![];
    for _ in 0..30 {
        all = console
            .lock()
            .unwrap()
            .reports
            .iter()
            .flat_map(|r| r["addrs"].as_array().cloned().unwrap_or_default())
            .collect();
        if !all.is_empty() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(all.len(), 1, "the report arrives once: {all:?}");
    assert_eq!(all[0]["id"], "lan-ws-target");
    assert_eq!(all[0]["ip"], "192.168.77.30");
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// A WebSocket connection arriving through a reverse proxy on 127.0.0.1 that
/// sends this `X-Forwarded-For`.
async fn ws_via_proxy(port: i32, xff: &str) -> Ws {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://127.0.0.1:{}", port + 2).into_client_request().unwrap();
    req.headers_mut().insert("X-Forwarded-For", xff.parse().unwrap());
    tokio_tungstenite::connect_async(req).await.expect("websocket connects").0
}

async fn ws_send(ws: &mut Ws, msg: RendezvousMessage) {
    use tokio_tungstenite::tungstenite::Message;
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into())).await.expect("sent");
}

/// The next message within `ms`, answering heartbeats on the way.
async fn ws_reply(ws: &mut Ws, ms: u64) -> Option<RendezvousMessage> {
    use tokio_tungstenite::tungstenite::Message;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) if b.is_empty() => {
                ws.send(Message::Binary(Vec::new().into())).await.ok();
            }
            Ok(Some(Ok(Message::Binary(b)))) => {
                return Some(RendezvousMessage::parse_from_bytes(&b).expect("parses"))
            }
            Ok(Some(Ok(_))) => {}
            _ => return None,
        }
    }
}

async fn ws_register(port: i32, xff: &str, id: &str) -> Ws {
    let mut ws = ws_via_proxy(port, xff).await;
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(RegisterPk {
        id: id.to_owned(),
        uuid: format!("uuid-{id}").into_bytes().into(),
        pk: vec![7u8; 32].into(),
        ..Default::default()
    });
    ws_send(&mut ws, msg).await;
    match ws_reply(&mut ws, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::RegisterPkResponse(r))) => {
            assert!(r.relay_reporting, "negotiated stream reporting");
            assert_eq!(r.result.enum_value(), Ok(register_pk_response::Result::OK), "{id} registers")
        }
        other => panic!("unexpected reply to RegisterPk: {other:?}"),
    }
    let mut report = RendezvousMessage::new();
    report.set_register_peer(RegisterPeer {
        id: id.to_owned(),
        relay_hints: br#"{"schema":1,"samples":[]}"#.to_vec().into(),
        ..Default::default()
    });
    ws_send(&mut ws, report).await;
    ws
}

async fn ws_punch_refused(port: i32, xff: &str, key: &str, target: &str) {
    let mut ws = ws_via_proxy(port, xff).await;
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: target.to_owned(),
        licence_key: key.to_owned(),
        ..Default::default()
    });
    ws_send(&mut ws, msg).await;
    match ws_reply(&mut ws, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::PunchHoleResponse(ph))) => {
            assert!(ph.other_failure.contains(DENY_INCOMING_ONLY), "got {:?}", ph.other_failure)
        }
        _ => panic!("expected a refusal"),
    }
    let mut ws = ws_via_proxy(port, xff).await;
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        id: target.to_owned(),
        uuid: "u".into(),
        ..Default::default()
    });
    ws_send(&mut ws, msg).await;
    match ws_reply(&mut ws, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::RelayResponse(rr))) => {
            assert!(rr.refuse_reason.contains(DENY_INCOMING_ONLY), "got {:?}", rr.refuse_reason)
        }
        _ => panic!("expected a relay refusal"),
    }
}

/// WebSocket clients behind a trusted proxy are identified by the address the
/// proxy names, for registration and for the policy check alike, so an
/// incoming-only device cannot start sessions over WebSocket either, even after
/// its single registration is older than the 30 second match window.
#[tokio::test]
async fn incoming_only_is_enforced_for_websocket_clients_behind_a_proxy() {
    let (url, _console) = start_console(serde_json::json!({
        "mode": "open", "allow": [], "incoming_only": ["wsp-kiosk"], "tokens": {}
    }));
    let dir = tempfile::tempdir().unwrap();
    let (_hbbs, key) =
        spawn_hbbs_env(dir.path(), PORT_WS_PROXY, Some(&url), &[("TRUSTED_PROXIES", "127.0.0.1/32")]);
    wait_policy(PORT_WS_PROXY, "mode=open").await;

    let mut kiosk = ws_register(PORT_WS_PROXY, "198.51.100.10", "wsp-kiosk").await;
    let mut desk = ws_register(PORT_WS_PROXY, "198.51.100.20", "wsp-desk").await;

    ws_punch_refused(PORT_WS_PROXY, "198.51.100.10", &key, "wsp-desk").await;
    // A forged entry on the left does not help: the proxy's own is used.
    ws_punch_refused(PORT_WS_PROXY, "198.51.100.20, 198.51.100.10", &key, "wsp-desk").await;

    // desk -> kiosk is allowed and reaches the kiosk's registered stream.
    let mut ws = ws_via_proxy(PORT_WS_PROXY, "198.51.100.20").await;
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: "wsp-kiosk".into(),
        licence_key: key.clone(),
        ..Default::default()
    });
    ws_send(&mut ws, msg).await;
    let ph = match ws_reply(&mut kiosk, 3000).await.map(|m| m.union) {
        Some(Some(rendezvous_message::Union::PunchHole(ph))) => ph,
        _ => panic!("kiosk should get the punch hole"),
    };
    assert_eq!(ph.controlled_context.conn_audit_ref, "cd1/punch");
    assert_eq!(AddrMangle::decode(&ph.socket_addr).ip().to_string(), "198.51.100.20");

    // Heartbeats keep both registrations, and the kiosk's address match, alive.
    let until = tokio::time::Instant::now() + Duration::from_secs(35);
    while tokio::time::Instant::now() < until {
        for ws in [&mut kiosk, &mut desk] {
            let m = ws_reply(ws, 1000).await;
            assert!(m.is_none(), "unexpected signalling reply");
        }
    }
    ws_punch_refused(PORT_WS_PROXY, "198.51.100.10", &key, "wsp-desk").await;
}
