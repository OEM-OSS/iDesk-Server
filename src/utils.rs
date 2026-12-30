use dns_lookup::{lookup_addr, lookup_host};
use hbb_common::{bail, ResultType};
use idesk_server::common;
use sodiumoxide::crypto::sign;
use std::{
    env,
    net::{IpAddr, TcpStream},
    process, str,
};

// Share validation with hbbr without starting its runtime, reading its
// snapshot or creating an instance identity.
#[allow(dead_code)]
#[path = "relay_node/config.rs"]
mod node_config;

fn check_config(args: &[String]) -> ResultType<()> {
    let managed = matches!(env::var("IDESK_MANAGED_SERVER").as_deref(), Ok("1"));
    common::check_server_mode()?;
    let node = match args {
        [] => !managed && common::node_configured(),
        [role] if role == "hbbs" => false,
        [role] if role == "hbbr" => true,
        _ => bail!("Expected check-config [hbbs|hbbr]"),
    };
    if node {
        node_config::Settings::from_env()?;
        if let Some(port) = common::get_arg_opt("PORT") {
            if !(1..=65532).contains(&port.parse::<i32>()?) {
                bail!("Shared PORT must be in 1..=65532 for the relay");
            }
        }
    } else {
        common::load_config(None)?;
        let port = common::get_arg_or("PORT", hbb_common::config::RENDEZVOUS_PORT.to_string());
        common::validate_port(port.parse::<i32>()?, 3)?;
        if managed {
            common::check_key_override(Some("_"))?;
        }
    }
    common::parse_bind_address(&common::get_arg("BIND"))?;
    common::parse_trusted_proxies(&common::get_arg("TRUSTED-PROXIES"))?;
    Ok(())
}

fn print_help() {
    println!(
        "Usage:
    idesk-utils [command]\n
Available Commands:
    check-config [hbbs|hbbr]                     Check server .env or managed relay environment
    genkeypair                                   Generate a new keypair
    validatekeypair [public key] [secret key]    Validate an existing keypair
    doctor host[:port]                           Check default TCP ports or one explicit endpoint"
    );
    process::exit(0x0001);
}

fn error_then_help(msg: &str) {
    println!("ERROR: {msg}\n");
    print_help();
}

fn gen_keypair() {
    let (pk, sk) = sign::gen_keypair();
    let public_key = base64::encode(pk);
    let secret_key = base64::encode(sk);
    println!("Public Key:  {public_key}");
    println!("Secret Key:  {secret_key}");
}

fn validate_keypair(pk: &str, sk: &str) -> ResultType<()> {
    let sk1 = base64::decode(sk);
    if sk1.is_err() {
        bail!("Invalid secret key");
    }
    let sk1 = sk1.unwrap();

    let secret_key = sign::SecretKey::from_slice(sk1.as_slice());
    if secret_key.is_none() {
        bail!("Invalid Secret key");
    }
    let secret_key = secret_key.unwrap();

    let pk1 = base64::decode(pk);
    if pk1.is_err() {
        bail!("Invalid public key");
    }
    let pk1 = pk1.unwrap();

    let public_key = sign::PublicKey::from_slice(pk1.as_slice());
    if public_key.is_none() {
        bail!("Invalid Public key");
    }
    let public_key = public_key.unwrap();

    let random_data_to_test = b"This is meh.";
    let signed_data = sign::sign(random_data_to_test, &secret_key);
    let verified_data = sign::verify(&signed_data, &public_key);
    if verified_data.is_err() {
        bail!("Key pair is INVALID");
    }
    let verified_data = verified_data.unwrap();

    if random_data_to_test != &verified_data[..] {
        bail!("Key pair is INVALID");
    }

    Ok(())
}

const DEFAULT_PORTS: &[(u16, &str)] = &[
    (21115, "NAT test"),
    (21116, "idesk-hbbs"),
    (21117, "idesk-hbbr"),
];

fn doctor_target(input: &str) -> ResultType<(&str, Option<u16>)> {
    let input = input.trim();
    if input.parse::<IpAddr>().is_ok() {
        return Ok((input, None));
    }
    let (host, port) = if let Some(rest) = input.strip_prefix('[') {
        let Some((host, suffix)) = rest.split_once(']') else {
            bail!("Expected a closing IPv6 bracket");
        };
        host.parse::<std::net::Ipv6Addr>()?;
        if suffix.is_empty() {
            return Ok((host, None));
        }
        let Some(port) = suffix.strip_prefix(':') else {
            bail!("Expected [IPv6]:port");
        };
        (host, Some(port))
    } else {
        match input.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (input, None),
        }
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) || host.contains('/') {
        bail!("Expected a hostname or IP address");
    }
    let port = port.map(str::parse::<u16>).transpose()?;
    if port == Some(0) {
        bail!("Port must be in 1..=65535");
    }
    Ok((host, port))
}

fn doctor_ip(address: IpAddr, host: &str, port: Option<u16>) {
    println!("\nChecking IP address: {address}");
    match lookup_addr(&address) {
        Ok(reverse) if reverse.eq_ignore_ascii_case(host) => println!("Reverse DNS: {reverse} (matches)"),
        Ok(reverse) => println!("Reverse DNS: {reverse}"),
        Err(_) => println!("Reverse DNS unavailable"),
    }
    let single;
    let ports = if let Some(port) = port {
        single = [(port, "requested TCP port")];
        &single[..]
    } else {
        DEFAULT_PORTS
    };
    for &(port, desc) in ports {
        let start = std::time::Instant::now();
        let target = std::net::SocketAddr::new(address, port);
        match TcpStream::connect_timeout(&target, std::time::Duration::from_secs(3)) {
            Ok(_) => println!("TCP {port} ({desc}): OK in {} ms", start.elapsed().as_millis()),
            Err(err) => println!("TCP {port} ({desc}): {err}"),
        }
    }
}

fn doctor(input: &str) -> ResultType<()> {
    let (host, port) = doctor_target(input)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        doctor_ip(ip, host, port);
    } else {
        let addresses = lookup_host(host)?;
        if addresses.is_empty() {
            bail!("No addresses found for server");
        }
        for ip in addresses {
            doctor_ip(ip, host, port);
        }
    }
    Ok(())
}

#[test]
fn parses_doctor_targets_without_network_access() {
    assert_eq!(doctor_target("host.test:21116").unwrap(), ("host.test", Some(21116)));
    assert_eq!(doctor_target("192.0.2.1").unwrap(), ("192.0.2.1", None));
    assert_eq!(doctor_target("[::1]:80").unwrap(), ("::1", Some(80)));
    assert_eq!(doctor_target("::1").unwrap(), ("::1", None));
    for input in ["", ":80", "host:0", "host:65536", "host:", "[::1", "a:b:c", "http://host"] {
        assert!(doctor_target(input).is_err(), "{input}");
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.len() <= 1 {
        print_help();
    }

    let command = args[1].to_lowercase();
    match command.as_str() {
        "check-config" => {
            if let Err(err) = check_config(&args[2..]) {
                eprintln!("Server configuration error: {err}");
                process::exit(1);
            }
        }
        "genkeypair" => gen_keypair(),
        "validatekeypair" => {
            if args.len() <= 3 {
                error_then_help("You must supply both the public and the secret key");
            }
            let res = validate_keypair(args[2].as_str(), args[3].as_str());
            if let Err(e) = res {
                println!("{e}");
                process::exit(0x0001);
            }
            println!("Key pair is VALID");
        }
        "doctor" => {
            if args.len() <= 2 {
                error_then_help("You must supply the server address");
            }
            if let Err(err) = doctor(&args[2]) {
                eprintln!("Server check failed: {err}");
                process::exit(1);
            }
        }
        _ => print_help(),
    }
}
