use super::*;
use hbb_common::protobuf::Message as _;
use register_pk_response::Result::{NOT_DEPLOYED, OK};
use serde_json::json;

const ID: &str = "123456789";
const UUID: &str = "binary\0uuid";
const QUERY_IP: &str = "203.0.113.42";

fn issue(id: &str, uuid: &str, rev: u32, offset: i64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let claims = json!({"v":1,"id":id,"u":sha256_hex(uuid),"rev":rev,"exp":now + offset});
    let body = base64::encode_config(claims.to_string(), base64::URL_SAFE_NO_PAD);
    let mut state = hmacsha256::State::init(SECRET.as_bytes());
    state.update(b"idesk-device-ticket-v1\0");
    state.update(body.as_bytes());
    let tag = base64::encode_config(state.finalize().0, base64::URL_SAFE_NO_PAD);
    format!("idt1.{body}.{tag}")
}

fn register(id: &str, uuid: &str, ticket: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(RegisterPk {
        id: id.into(),
        uuid: uuid.as_bytes().to_vec().into(),
        pk: vec![7; 32].into(),
        device_ticket: ticket.into(),
        ..Default::default()
    });
    msg
}

async fn udp(port: i32, socket: &UdpSocket, msg: RendezvousMessage) -> register_pk_response::Result {
    let mut buf = [0; 1024];
    socket.send_to(&msg.write_to_bytes().unwrap(), format!("127.0.0.1:{port}")).await.unwrap();
    let (len, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf)).await.unwrap().unwrap();
    RendezvousMessage::parse_from_bytes(&buf[..len]).unwrap()
        .register_pk_response().result.enum_value().unwrap()
}

fn online_request(owner: &str, ticket: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_online_request(OnlineRequest {
        id: owner.into(),
        device_ticket: ticket.into(),
        peers: vec![ID.into()],
        ..Default::default()
    });
    msg
}

async fn online(port: i32, ticket: &str) -> Vec<u8> {
    let mut ws = ws_via_proxy(port, QUERY_IP).await;
    ws_send(&mut ws, online_request(ID, ticket)).await;
    ws_reply(&mut ws, 3000).await.unwrap().online_response().states.to_vec()
}

async fn assert_online_listeners(port: i32, host: std::net::IpAddr, owner: &str, bearer: &str, expected: u8) {
    let mut tcp = connect(port).await;
    send(&mut tcp, online_request(owner, bearer)).await;
    assert_eq!(reply(&mut tcp, 3000).await.unwrap().online_response().states.to_vec(), [expected]);

    let stream = TcpStream::connect((host, (port - 1) as u16)).await.unwrap();
    let mut nat = Framed::new(stream, BytesCodec::new());
    send(&mut nat, online_request(owner, bearer)).await;
    assert_eq!(reply(&mut nat, 3000).await.unwrap().online_response().states.to_vec(), [expected]);

    let ws_url = format!("ws://127.0.0.1:{}/ws/id", port + 2);
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url.as_str()).await.unwrap();
    ws_send(&mut ws, online_request(owner, bearer)).await;
    assert_eq!(ws_reply(&mut ws, 3000).await.unwrap().online_response().states.to_vec(), [expected]);
}

#[tokio::test]
async fn strict_registration_never_shares_online_access_with_another_socket() {
    const VIEWER: &str = "123456790";
    let port = 32636;
    let dir = tempfile::tempdir().unwrap();
    let (url, console) = start_console(json!({
        "mode":"open","register_auth_mode":"strict","allow":[ID, VIEWER]
    }));
    let (_hbbs, _) = spawn_hbbs_env(dir.path(), port, Some(&url), &[
        ("TRUSTED_PROXIES", "127.0.0.1/32"),
        ("IDESK_ONLINE_QUERY_POLICY", "registered"),
    ]);
    wait_policy(port, "allow=2").await;

    // Prime both source IPs. Loopback on the NAT listener is reserved for admin commands.
    let host = local_ip_address::local_ip().unwrap();
    assert!(!host.is_loopback());
    let target_ticket = issue(ID, UUID, 1, 3600);
    let mut target = ws_via_proxy(port, &host.to_string()).await;
    ws_send(&mut target, register(ID, UUID, &target_ticket)).await;
    let res = ws_reply(&mut target, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(OK));

    let ticket = issue(VIEWER, "viewer-uuid", 1, 3600);
    let mut bound = connect(port).await;
    send(&mut bound, register(VIEWER, "viewer-uuid", &ticket)).await;
    let res = reply(&mut bound, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(OK));
    send(&mut bound, online_request(VIEWER, "")).await;
    assert_eq!(reply(&mut bound, 3000).await.unwrap().online_response().states.to_vec(), [0x80]);

    for (bearer, expected) in [
        ("", 0), (ticket.as_str(), 0x80), (target_ticket.as_str(), 0), ("bad", 0),
    ] {
        assert_online_listeners(port, host, VIEWER, bearer, expected).await;
    }

    // Only the viewer is revoked. The target must still be observable with a valid ticket.
    set_policy(&console, json!({
        "mode":"open","register_auth_mode":"strict","allow":[ID],"incoming_only":[VIEWER],
        "device_min_rev":{(VIEWER):2}
    }));
    wait_policy(port, "allow=1 incoming_only=1").await;
    send(&mut bound, online_request(VIEWER, "")).await;
    assert_eq!(reply(&mut bound, 3000).await.unwrap().online_response().states.to_vec(), [0]);
    assert_online_listeners(port, host, VIEWER, &ticket, 0).await;
    assert_eq!(online(port, &target_ticket).await, [0x80]);

    // Outside strict mode the ordinary registered-IP policy still applies.
    set_policy(&console, json!({
        "mode":"open","register_auth_mode":"approved","allow":[ID, VIEWER],
        "device_min_rev":{(VIEWER):2}
    }));
    wait_policy(port, "allow=2 incoming_only=0").await;
    assert_online_listeners(port, host, VIEWER, "", 0x80).await;
    assert_eq!(online(port, "").await, [0]);
}

#[tokio::test]
async fn all_registration_transports_and_roaming_queries_observe_live_revocation() {
    let port = 32616;
    let dir = tempfile::tempdir().unwrap();
    let (url, console) = start_console(json!({
        "mode":"open","register_auth_mode":"strict","incoming_only":[ID]
    }));
    let (_hbbs, _) = spawn_hbbs_env(dir.path(), port, Some(&url), &[
        ("TRUSTED_PROXIES", "127.0.0.1/32"),
        ("IDESK_ONLINE_QUERY_POLICY", "registered"),
    ]);
    wait_policy(port, "incoming_only=1").await;
    let token = issue(ID, UUID, 1, 3600);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(udp(port, &socket, register(ID, "other", "")).await, NOT_DEPLOYED);
    let mut ws = ws_via_proxy(port, QUERY_IP).await;
    ws_send(&mut ws, register(ID, "other", &token)).await;
    let res = ws_reply(&mut ws, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(NOT_DEPLOYED));
    let mut tcp = connect(port).await;
    send(&mut tcp, register(ID, "other", "")).await;
    let res = reply(&mut tcp, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(NOT_DEPLOYED));

    // A rejected UUID never claims the row or authorizes the proxy IP.
    assert_eq!(udp(port, &socket, register(ID, UUID, &token)).await, OK);
    assert_eq!(online(port, "").await, [0]);
    assert_eq!(online(port, &token).await, [128]);
    assert_eq!(online(port, "").await, [0]);
    assert_eq!(online(port, "idt1.forged").await, [0]);
    assert_eq!(online(port, &issue(ID, "other", 1, 3600)).await, [0]);
    assert_eq!(online(port, &issue(ID, UUID, 1, -60)).await, [0]);

    send(&mut tcp, register(ID, UUID, &token)).await;
    let res = reply(&mut tcp, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(OK));
    set_policy(&console, json!({
        "mode":"open","register_auth_mode":"strict","allow":[ID],
        "device_min_rev":{(ID):2}
    }));
    wait_policy(port, "allow=1 incoming_only=0").await;
    let fresh = issue(ID, UUID, 2, 3600);
    assert_eq!(online(port, &fresh).await, [0]);
    assert_eq!(udp(port, &socket, register(ID, UUID, &token)).await, NOT_DEPLOYED);
    let mut ws = ws_via_proxy(port, "203.0.113.60").await;
    ws_send(&mut ws, register(ID, UUID, &fresh)).await;
    let res = ws_reply(&mut ws, 3000).await.unwrap();
    assert_eq!(res.register_pk_response().result.enum_value(), Ok(OK));
    assert_eq!(online(port, &token).await, [0]);
    assert_eq!(online(port, &fresh).await, [128]);
}

#[tokio::test]
async fn optional_tickets_cannot_bypass_approval_or_downgrade_bad_signatures() {
    let port = 32626;
    let dir = tempfile::tempdir().unwrap();
    let (url, console) = start_console(json!({"mode":"open"}));
    let (_hbbs, _) = spawn_hbbs(dir.path(), port, Some(&url));
    wait_policy(port, "mode=open").await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for bad in ["bad".to_owned(), issue(ID, UUID, 1, -60), issue(ID, "other", 1, 3600)] {
        assert_eq!(udp(port, &socket, register(ID, UUID, &bad)).await, NOT_DEPLOYED);
    }
    assert_eq!(udp(port, &socket, register(ID, UUID, "")).await, OK);
    set_policy(&console, json!({
        "mode":"open","register_auth_mode":"approved","allow":["allowed"],"incoming_only":["kiosk-1"]
    }));
    wait_policy(port, "allow=1 incoming_only=1").await;
    let token = issue(ID, UUID, 1, 3600);
    assert_eq!(udp(port, &socket, register(ID, UUID, &token)).await, NOT_DEPLOYED);
    for id in ["allowed", "kiosk-1"] {
        assert_eq!(udp(port, &socket, register(id, UUID, "")).await, OK);
    }
}
