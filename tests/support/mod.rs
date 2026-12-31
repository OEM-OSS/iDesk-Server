use std::{
    net::{SocketAddr, TcpStream},
    path::Path,
    process::Child,
    time::{Duration, Instant},
};

pub fn wait_hbbs(child: &mut Child, dir: &Path, port: i32) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    let addr = SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap()));
    let path = dir.join("id_ed25519.pub");
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("hbbs exited before it was ready: {status}");
        }
        if let Ok(key) = std::fs::read_to_string(&path) {
            let key = key.trim();
            if base64::decode(key).is_ok_and(|bytes| bytes.len() == 32)
                && TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
            {
                return key.to_owned();
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("hbbs did not publish a key and listen on port {port}");
}
