use clap::App;
mod common;
mod relay_node;
mod relay_report;
mod relay_server;
use flexi_logger::*;
use hbb_common::{config::RELAY_PORT, ResultType};
use relay_server::*;
mod version;

fn relay_port(explicit: Option<&str>, shared: Option<&str>) -> ResultType<i32> {
    let port = if let Some(value) = explicit {
        value.parse::<i32>()?
    } else if let Some(value) = shared {
        // PORT names the ID service port, whereas -p is the actual relay port.
        let base = value.parse::<i32>()?;
        if !(1..=65532).contains(&base) {
            hbb_common::bail!("Shared PORT must be in 1..=65532 for the relay");
        }
        base + 1
    } else {
        RELAY_PORT
    };
    common::validate_port(port, 1)?;
    Ok(port)
}

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    let args = format!(
        "-b, --bind=[IP] 'Sets the IP address to bind to (default: all interfaces)'
        -p, --port=[NUMBER(default={RELAY_PORT})] 'Sets the listening port'
        , --trusted-proxies=[CIDRS] 'Comma-separated CIDRs of reverse proxies whose X-Forwarded-For is used (default: none)'
        -k, --key=[KEY] 'Only allow the client with the same key'
        ",
    );
    let matches = App::new("idesk-hbbr")
        .version(version::VERSION)
        .author("iDesk")
        .about("iDesk Server — relay service")
        .args_from_usage(&args)
        .get_matches();
    common::check_server_mode()?;
    let node = if common::node_configured() {
        // The relay's working directory may once have belonged to hbbs.
        // Never import its .env, shared console secret, or identity.
        Some(relay_node::config::Settings::from_env()?)
    } else {
        common::load_config(None)?;
        common::check_key_override(matches.value_of("key"))?;
        None
    };
    if let Some(proxies) = matches.value_of("trusted-proxies") {
        common::set_arg("TRUSTED-PROXIES", proxies);
    }
    common::init_trusted_proxies()?;
    let port = relay_port(matches.value_of("port"), common::get_arg_opt("PORT").as_deref())?;
    let bind = matches
        .value_of("bind")
        .map(str::to_owned)
        .unwrap_or_else(|| common::get_arg("BIND"));
    let bind_addr = common::parse_bind_address(&bind)?;
    let key = matches
        .value_of("key")
        .map(str::to_owned)
        .unwrap_or_else(|| common::get_arg("KEY"));
    start_with_bind(bind_addr, &port.to_string(), &key, node)?;
    Ok(())
}

#[test]
fn explicit_and_shared_ports_have_distinct_limits() {
    assert_eq!(relay_port(None, None).unwrap(), RELAY_PORT);
    assert_eq!(relay_port(None, Some("65532")).unwrap(), 65533);
    assert_eq!(relay_port(Some("65533"), Some("invalid")).unwrap(), 65533);
    for bad in ["0", "-1", "bad", "65534", "2147483647"] {
        assert!(relay_port(None, Some(bad)).is_err());
        assert!(relay_port(Some(bad), None).is_err());
    }
    assert!(relay_port(None, Some("65533")).is_err());
}
