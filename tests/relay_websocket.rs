//! hbbr relaying over WebSocket against a real hbbr process. The console's
//! in-browser client always reaches the relay over WebSocket (/ws/relay) and
//! the desktop peer usually over plain TCP, so both pairings must carry bytes
//! both ways, and the relay key must still be enforced on WebSocket.

use hbb_common::{
    bytes::Bytes,
    bytes_codec::BytesCodec,
    futures_util::{sink::SinkExt, stream::StreamExt},
    protobuf::Message as _,
    rendezvous_proto::*,
    tokio::{
        self,
        net::TcpStream,
        time::{sleep, timeout},
    },
    tokio_util::codec::Framed,
};
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio_tungstenite::{connect_async, tungstenite::Message};

// hbbr listens on PORT (TCP) and PORT + 2 (WebSocket). Clear of the other
// test files' ports.
const PORT: i32 = 31236;
const PORT_RACE: i32 = 31276;
const PORT_LIMITS: i32 = 31296;
const PORT_PROXY: i32 = 31346;
const PORT_TICKETS: i32 = 31946;
const KEY: &str = "relay-test-key";

struct Hbbr(Child);

impl Drop for Hbbr {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn spawn_hbbr(dir: &std::path::Path) -> Hbbr {
    spawn_hbbr_on(dir, PORT).await
}

async fn spawn_hbbr_on(dir: &std::path::Path, port: i32) -> Hbbr {
    spawn_with_proxies(dir, port, "").await
}

async fn spawn_with_proxies(dir: &std::path::Path, port: i32, proxies: &str) -> Hbbr {
    spawn_configured(dir, port, proxies, "").await
}

async fn spawn_configured(dir: &std::path::Path, port: i32, proxies: &str, reject: &str) -> Hbbr {
    spawn_with_tickets(dir, port, proxies, reject, KEY, "").await
}

async fn spawn_with_tickets(
    dir: &std::path::Path, port: i32, proxies: &str, reject: &str, key: &str, mode: &str,
) -> Hbbr {
    let child = Command::new(env!("CARGO_BIN_EXE_idesk-hbbr"))
        .current_dir(dir)
        .args(["-p", &port.to_string(), "-k", key])
        .env_remove("KEY")
        .env_remove("PORT")
        .env("TRUSTED_PROXIES", proxies)
        .env("IDESK_RELAY_REJECT_ANONYMOUS", reject)
        .env("IDESK_RELAY_TICKET_MODE", mode)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("hbbr starts");
    for _ in 0..100 {
        if TcpStream::connect(format!("127.0.0.1:{}", port + 2)).await.is_ok() {
            return Hbbr(child);
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("hbbr never listened on {}", port + 2);
}

#[tokio::test]
async fn relay_rechecks_the_first_proxied_client_and_skips_non_data_frames() {
    use hbb_common::tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let dir = tempfile::tempdir().unwrap();
    let _hbbr = spawn_with_proxies(dir.path(), PORT_PROXY, "127.0.0.1/32").await;
    let mut request = format!("ws://127.0.0.1:{}", PORT_PROXY + 2)
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "x-forwarded-for",
        "::ffff:192.0.2.9".parse().unwrap(),
    );
    let (mut a, _) = connect_async(request).await.unwrap();
    // The first receive, like all subsequent receives, must wait for data.
    a.send(Message::Ping(Bytes::new())).await.unwrap();
    a.send(Message::Text("ignored".into())).await.unwrap();
    a.send(Message::Binary(request_relay("proxy", KEY).into())).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    let mut b = ws_join_on(PORT_PROXY, "proxy", KEY).await;
    b.send(Message::Binary(Bytes::from_static(b"data"))).await.unwrap();
    assert_eq!(ws_recv(&mut a).await.as_deref(), Some(&b"data"[..]));

    let mut admin = TcpStream::connect(("127.0.0.1", PORT_PROXY as u16)).await.unwrap();
    admin.write_all(b"Ba 192.0.2.9").await.unwrap();
    admin.read_to_end(&mut Vec::new()).await.unwrap();
    // The second leg still has its own, unblocked address. A timeout here
    // must fail the test instead of being mistaken for a closed connection.
    let closed = timeout(Duration::from_secs(8), b.next()).await.unwrap();
    assert!(matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
}

fn request_relay(uuid: &str, key: &str) -> Vec<u8> {
    request_with_id(uuid, key, "")
}

fn request_with_id(uuid: &str, key: &str, id: &str) -> Vec<u8> {
    request_with_ticket(uuid, key, id, "")
}

fn request_with_ticket(uuid: &str, key: &str, id: &str, ticket: &str) -> Vec<u8> {
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        id: id.to_owned(),
        uuid: uuid.to_owned(),
        licence_key: key.to_owned(),
        relay_ticket: ticket.to_owned(),
        ..Default::default()
    });
    msg.write_to_bytes().unwrap()
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn ws_join(uuid: &str, key: &str) -> Ws {
    ws_join_on(PORT, uuid, key).await
}

async fn ws_join_on(port: i32, uuid: &str, key: &str) -> Ws {
    ws_join_with_id(port, uuid, key, "").await
}

async fn ws_join_with_id(port: i32, uuid: &str, key: &str, id: &str) -> Ws {
    ws_join_with_ticket(port, uuid, key, id, "").await
}

async fn ws_join_with_ticket(port: i32, uuid: &str, key: &str, id: &str, ticket: &str) -> Ws {
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{}", port + 2))
        .await
        .expect("websocket connects");
    ws.send(Message::Binary(request_with_ticket(uuid, key, id, ticket).into()))
        .await
        .unwrap();
    ws
}

async fn ws_recv(ws: &mut Ws) -> Option<Vec<u8>> {
    loop {
        match timeout(Duration::from_secs(3), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => return Some(b.to_vec()),
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

#[tokio::test]
async fn bad_tickets_can_neither_create_nor_consume_a_waiter() {
    use idesk_server::relay_ticket::issue;
    sodiumoxide::init().unwrap();
    let (pk, sk) = sodiumoxide::crypto::sign::gen_keypair();
    let key = base64::encode(pk.0);
    for (port, mode) in [(PORT_TICKETS, "required"), (PORT_TICKETS + 10, "optional")] {
        let dir = tempfile::tempdir().unwrap();
        let _hbbr = spawn_with_tickets(dir.path(), port, "", "", &key, mode).await;
        let now = idesk_server::common::now();
        let valid = issue(&sk, "pair", "", now).unwrap();
        let wrong = issue(&sk, "other", "", now).unwrap();
        let expired = issue(&sk, "pair", "", now - 180).unwrap();
        for ticket in ["", "invalid", &wrong, &expired] {
            if ticket.is_empty() && mode == "optional" {
                continue;
            }
            let mut denied = ws_join_with_ticket(port, "pair", &key, "", ticket).await;
            let closed = timeout(Duration::from_secs(2), denied.next()).await
                .expect("invalid first leg must close before the waiting timeout");
            assert!(matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
        }
        let mut first = ws_join_with_ticket(port, "pair", &key, "device", &valid).await;
        assert!(timeout(Duration::from_millis(200), first.next()).await.is_err());
        let invalid = if mode == "required" { "" } else { "invalid" };
        let mut denied = ws_join_with_ticket(port, "pair", &key, "", invalid).await;
        let closed = timeout(Duration::from_secs(2), denied.next()).await.unwrap();
        assert!(matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
        let ticket = if mode == "required" { valid.as_str() } else { "" };
        let mut second = ws_join_with_ticket(port, "pair", &key, "", ticket).await;
        second.send(Message::Binary(Bytes::from_static(b"paired"))).await.unwrap();
        assert_eq!(ws_recv(&mut first).await.as_deref(), Some(&b"paired"[..]));
    }
}

/// hbbr treats TCP from loopback as its admin channel, so a relay client has
/// to come in over another address of this machine.
fn non_loopback_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

async fn tcp_join(ip: std::net::IpAddr, uuid: &str) -> Framed<TcpStream, BytesCodec> {
    tcp_join_on(PORT, ip, uuid).await
}

async fn tcp_join_on(port: i32, ip: std::net::IpAddr, uuid: &str) -> Framed<TcpStream, BytesCodec> {
    let stream = TcpStream::connect((ip, port as u16)).await.unwrap();
    let mut framed = Framed::new(stream, BytesCodec::new());
    framed
        .send(Bytes::from(request_relay(uuid, KEY)))
        .await
        .unwrap();
    framed
}

#[tokio::test]
async fn strict_relay_consumes_both_anonymous_legs_but_allows_either_side_to_name_the_device() {
    let dir = tempfile::tempdir().unwrap();
    let port = 31656;
    let _hbbr = spawn_configured(dir.path(), port, "", "true").await;
    let mut first = ws_join_on(port, "anonymous", KEY).await;
    let mut second = ws_join_on(port, "anonymous", KEY).await;
    for leg in [&mut first, &mut second] {
        let result = timeout(Duration::from_secs(3), leg.next()).await.unwrap();
        assert!(matches!(result, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
    }
    // The refused pair leaves no waiting leg behind under the same UUID.
    for (uuid, a, b) in [
        ("anonymous", "123456789", ""),
        ("device-first", "", "123456789"),
        ("both", "123456789", "123456789"),
    ] {
        let mut sender = ws_join_with_id(port, uuid, KEY, a).await;
        let mut receiver = ws_join_with_id(port, uuid, KEY, b).await;
        sender.send(Message::Binary(Bytes::from_static(b"data"))).await.unwrap();
        assert_eq!(ws_recv(&mut receiver).await.as_deref(), Some(&b"data"[..]));
    }
}

#[tokio::test]
async fn relay_websocket_pairs_and_carries_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let _hbbr = spawn_hbbr(dir.path()).await;

    // A malformed ID must close the first leg instead of leaving it waiting
    // for a partner. Both transports go through the same pairing gate.
    let mut invalid = ws_join("not a relay id", KEY).await;
    assert!(matches!(
        timeout(Duration::from_secs(3), invalid.next()).await,
        Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_))))
    ));

    // WebSocket to WebSocket.
    let mut a = ws_join("ws-ws", KEY).await;
    sleep(Duration::from_millis(300)).await;
    let mut b = ws_join("ws-ws", KEY).await;
    sleep(Duration::from_millis(300)).await;
    a.send(Message::Binary(b"from a".to_vec().into())).await.unwrap();
    assert_eq!(ws_recv(&mut b).await.as_deref(), Some(&b"from a"[..]));
    b.send(Message::Binary(b"from b".to_vec().into())).await.unwrap();
    assert_eq!(ws_recv(&mut a).await.as_deref(), Some(&b"from b"[..]));

    // WebSocket (the browser) to TCP (a desktop peer).
    let ip = non_loopback_ip().expect("a non-loopback address to reach hbbr over TCP");
    let mut invalid_tcp = tcp_join(ip, &"x".repeat(129)).await;
    assert!(matches!(
        timeout(Duration::from_secs(3), invalid_tcp.next()).await,
        Ok(None | Some(Err(_)))
    ));
    let boundary = "ab-1_".repeat(25) + "123";
    assert_eq!(boundary.len(), 128);
    let mut browser = ws_join(&boundary, KEY).await;
    sleep(Duration::from_millis(300)).await;
    let mut desktop = tcp_join(ip, &boundary).await;
    sleep(Duration::from_millis(300)).await;
    browser
        .send(Message::Binary(b"to desktop".to_vec().into()))
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(3), desktop.next())
        .await
        .expect("desktop gets bytes")
        .expect("stream open")
        .expect("frame");
    assert_eq!(&got[..], b"to desktop");
    desktop.send(Bytes::from_static(b"to browser")).await.unwrap();
    assert_eq!(ws_recv(&mut browser).await.as_deref(), Some(&b"to browser"[..]));

    // A wrong key is refused on WebSocket too: the pair never forms.
    let mut x = ws_join("bad-key", "wrong").await;
    sleep(Duration::from_millis(300)).await;
    let mut y = ws_join("bad-key", "wrong").await;
    sleep(Duration::from_millis(300)).await;
    let _ = x.send(Message::Binary(b"leak".to_vec().into())).await;
    assert_eq!(ws_recv(&mut y).await, None, "no relay without the key");
}

/// Both legs of each session arrive at the same moment. hbbr must pair them
/// every time (issue #3): before, each could miss the other and the second
/// replaced the first.
#[tokio::test]
async fn relay_pairs_legs_that_arrive_together() {
    let dir = tempfile::tempdir().unwrap();
    let _hbbr = spawn_hbbr_on(dir.path(), PORT_RACE).await;
    let mut pairs = Vec::new();
    for round in 0..4 {
        let joins = (0..16).map(|i| {
            let uuid = format!("race-{round}-{i}");
            async move {
                tokio::join!(
                    ws_join_on(PORT_RACE, &uuid, KEY),
                    ws_join_on(PORT_RACE, &uuid, KEY)
                )
            }
        });
        pairs.extend(hbb_common::futures::future::join_all(joins).await);
    }
    sleep(Duration::from_millis(300)).await;
    for (i, (a, b)) in pairs.iter_mut().enumerate() {
        a.send(Message::Binary(b"ping".to_vec().into())).await.unwrap();
        assert_eq!(ws_recv(b).await.as_deref(), Some(&b"ping"[..]), "pair {i}");
    }
}


/// Write, under `ws`, the start of a masked binary frame that announces
/// `announced` bytes, and `sent` of them. A server without a limit waits for
/// the rest.
async fn partial_ws_frame(ws: &mut Ws, announced: u64, sent: usize) -> &mut TcpStream {
    use hbb_common::tokio::io::AsyncWriteExt;
    let tokio_tungstenite::MaybeTlsStream::Plain(sock) = ws.get_mut() else {
        panic!("plain socket")
    };
    let mut frame = vec![0x82, 0xff];
    frame.extend_from_slice(&announced.to_be_bytes());
    frame.extend_from_slice(&[1, 2, 3, 4]);
    frame.resize(frame.len() + sent, 0);
    let _ = sock.write_all(&frame).await;
    sock
}

/// Whether the server closes `stream` within 3 seconds.
async fn tcp_closed(stream: &mut TcpStream) -> bool {
    use hbb_common::tokio::io::AsyncReadExt;
    let mut buf = [0u8; 1024];
    loop {
        match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => continue,
        }
    }
}

/// Before pairing a connection may send at most 64 KB; a paired one any
/// amount (issue #7).
#[tokio::test]
async fn relay_limits_size_before_pairing_only() {
    use hbb_common::tokio::io::AsyncWriteExt;
    let dir = tempfile::tempdir().unwrap();
    let _hbbr = spawn_hbbr_on(dir.path(), PORT_LIMITS).await;
    let big = vec![7u8; 2 * 1024 * 1024];

    // Unpaired WebSocket: 100 KB of a 10 MB message closes the connection.
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{}", PORT_LIMITS + 2))
        .await
        .unwrap();
    let sock = partial_ws_frame(&mut ws, 10 << 20, 100 << 10).await;
    assert!(tcp_closed(sock).await, "oversized WebSocket message before pairing");

    // Unpaired TCP: a frame header announcing 1 MB closes the connection.
    let ip = non_loopback_ip().expect("a non-loopback address to reach hbbr over TCP");
    let mut tcp = TcpStream::connect((ip, PORT_LIMITS as u16)).await.unwrap();
    tcp.write_all(&(((1u32 << 20) << 2) | 3).to_le_bytes()).await.unwrap();
    assert!(tcp_closed(&mut tcp).await, "oversized TCP frame before pairing");

    // Paired WebSocket to WebSocket: 2 MB goes through.
    let mut a = ws_join_on(PORT_LIMITS, "big-ws", KEY).await;
    sleep(Duration::from_millis(300)).await;
    let mut b = ws_join_on(PORT_LIMITS, "big-ws", KEY).await;
    sleep(Duration::from_millis(300)).await;
    a.send(Message::Binary(big.clone().into())).await.unwrap();
    assert_eq!(ws_recv(&mut b).await.map(|m| m.len()), Some(big.len()));

    // Paired TCP (framed, as it is opposite a WebSocket) to WebSocket.
    let mut browser = ws_join_on(PORT_LIMITS, "big-tcp", KEY).await;
    sleep(Duration::from_millis(300)).await;
    let mut desktop = tcp_join_on(PORT_LIMITS, ip, "big-tcp").await;
    sleep(Duration::from_millis(300)).await;
    desktop.send(Bytes::from(big.clone())).await.unwrap();
    assert_eq!(ws_recv(&mut browser).await.map(|m| m.len()), Some(big.len()));
    browser.send(Message::Binary(big.clone().into())).await.unwrap();
    let got = timeout(Duration::from_secs(3), desktop.next())
        .await
        .expect("desktop gets bytes")
        .expect("stream open")
        .expect("frame");
    assert_eq!(got.len(), big.len());
}
