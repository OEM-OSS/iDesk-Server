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

async fn online(port: i32, ticket: &str) -> Vec<u8> {
    let mut ws = ws_via_proxy(port, QUERY_IP).await;
    let mut msg = RendezvousMessage::new();
    msg.set_online_request(OnlineRequest {
        id: ID.into(),
        device_ticket: ticket.into(),
        peers: vec![ID.into()],
        ..Default::default()
    });
    ws_send(&mut ws, msg).await;
    ws_reply(&mut ws, 3000).await.unwrap().online_response().states.to_vec()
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
