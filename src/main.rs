use std::{
    env, fmt, fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    process,
    str::FromStr as _,
    sync::Arc,
};

use log::info;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::signal;
use tokio_rustls::rustls;

mod fortivpn;
mod http;
mod ikev2;
mod ip;
mod l2gateway;
mod logger;
mod pcap;
mod ppp;
mod uplink;

enum Action {
    IkeV2(Ikev2Config),
    L2Gateway(L2GatewayConfig),
}

#[derive(Eq, PartialEq)]
enum ActionType {
    IkeV2,
    L2Gateway,
}

struct Args {
    log_level: log::LevelFilter,
    action: Action,
}

const USAGE_INSTRUCTIONS: &str = "Usage:\n\n\
> pterodapter [OPTIONS] ikev2\n\
Options:\
\n      --log-level=<LOG_LEVEL>         Log level [default: info]\
\n      --listen-ip=<IP>                Listen IP address, multiple options can be provided [default: ::]\
\n      --ike-port=<PORT>               IKEv2 port [default: 500]\
\n      --nat-port=<PORT>               NAT port for IKEv2 and ESP [default: 4500]\
\n      --fortivpn=<HOSTPORT>           Destination FortiVPN address, e.g. sslvpn.example.com:443\
\n      --tunnel-domain=<DOMAIN>        (Optional) Only forward domain to VPN through split routing; can be specified multiple times\
\n      --nat64-prefix=<IP6>            (Optional) Enable NAT64 mode and use the specified /96 IPv6 prefix to remap IPv4 addresses, e.g. 64:ff9b::\
\n      --dns64-tunnel-suffix=<DOMAIN>  (Optional) Forward specified domain and subdomains through NAT64; can be specified multiple times\
\n      --id-hostname=<FQDN>            Hostname for identification [default: pterodapter]\
\n      --cacert=<FILENAME>             Path to root CA certificate (in PKCS 8 PEM format)\
\n      --cert=<FILENAME>               Path to public certificate (in PKCS 8 PEM format)\
\n      --key=<FILENAME>                Path to private key (in PKCS 8 PEM format)\
\n      --pcap=<FILENAME>               (Optional) Enable packet capture into the specified tcpdump file\
\n\n\
> pterodapter [OPTIONS] l2gateway\n\
Options:\
\n      --log-level=<LOG_LEVEL>         Log level [default: info]\
\n      --listen-interface=<IFACE>      Listen interface, e.g. eth0 (not required in macOS)\
\n      --fix-mtu                       Increase MTU of the listen interface (enabled by default in macOS)\
\n      --process-tso                   Apply TSO processing: fragment TCP and calculate checksums (not needed in macOS)\
\n      --fortivpn=<HOSTPORT>           Destination FortiVPN address, e.g. sslvpn.example.com:443\
\n      --nat64-prefix=<IP6>            Specify NAT64 prefix and use the specified /96 IPv6 prefix to remap IPv4 addresses, e.g. 64:ff9b::\
\n      --dns64-tunnel-suffix=<DOMAIN>  (Optional) Forward specified domain and subdomains through NAT64; can be specified multiple times\
\n      --pcap=<FILENAME>               (Optional) Enable packet capture into the specified tcpdump file\
\n\n\
> pretodapter help";

struct Ikev2Config {
    ikev2: ikev2::Config,
    uplink: uplink::Config,
    pcap: Option<String>,
}

struct L2GatewayConfig {
    l2gateway: l2gateway::Config,
    uplink: uplink::Config,
    pcap: Option<String>,
}

impl Args {
    fn parse() -> Args {
        let action_type = match env::args().next_back().as_deref() {
            Some("ikev2") => ActionType::IkeV2,
            Some("l2gateway") => ActionType::L2Gateway,
            Some("help") => {
                println!("{USAGE_INSTRUCTIONS}");
                process::exit(0);
            }
            _ => {
                eprintln!("No action specified");
                println!("{USAGE_INSTRUCTIONS}");
                process::exit(2);
            }
        };

        let fail_with_error = |name: &str, value: &str, err: fmt::Arguments| -> ! {
            eprintln!("Argument {name} has an unsupported value {value}: {err}");
            println!("{USAGE_INSTRUCTIONS}");
            process::exit(2);
        };

        let mut log_level = log::LevelFilter::Info;

        let mut tunnel_domains: Vec<String> = vec![];

        let mut fortivpn_addr = None;
        let mut fortivpn_hostport = None;

        let mut listen_ips = vec![];
        let mut listen_interface = None;
        let mut fix_mtu = cfg!(target_os = "macos");
        let mut process_tso = false;
        let mut ike_port = 500u16;
        let mut nat_port = 4500u16;
        let mut id_hostname: Option<String> = None;
        let mut root_ca = None;
        let mut private_key = None;
        let mut public_cert = None;
        let mut nat64_prefix = None;
        let mut dns64_domains: Vec<String> = vec![];

        let mut pcap_file: Option<String> = None;

        let tls_config = {
            let crypto_provider = match rustls::crypto::CryptoProvider::get_default() {
                Some(crypto_provider) => crypto_provider.clone(),
                None => {
                    eprintln!("No default crypto provider is set, this should never happen");
                    process::exit(1);
                }
            };
            let config_builder = match rustls::ClientConfig::builder_with_provider(crypto_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
            {
                Ok(builder) => builder,
                Err(err) => {
                    eprintln!("Failed to build TLS client config: {err}");
                    process::exit(2);
                }
            };
            let tls_config = match config_builder.with_platform_verifier() {
                Ok(builder) => builder.with_no_client_auth(),
                Err(err) => {
                    eprintln!("Failed to init platform verifier: {err}");
                    process::exit(2);
                }
            };
            Arc::new(tls_config)
        };

        for arg in env::args()
            .take(env::args().len().saturating_sub(1))
            .skip(1)
        {
            if action_type == ActionType::L2Gateway && arg == "--fix-mtu" {
                fix_mtu = true;
                continue;
            }
            if action_type == ActionType::L2Gateway && arg == "--process-tso" {
                process_tso = true;
                continue;
            }

            let (name, value) = if let Some(arg) = arg.split_once('=') {
                arg
            } else {
                eprintln!("Option flag {arg} has no value");
                println!("{USAGE_INSTRUCTIONS}");
                process::exit(2);
            };

            if name == "--log-level" {
                log_level = match value.to_uppercase().as_str() {
                    "TRACE" => log::LevelFilter::Trace,
                    "DEBUG" => log::LevelFilter::Debug,
                    "INFO" => log::LevelFilter::Info,
                    "WARN" => log::LevelFilter::Warn,
                    "ERROR" => log::LevelFilter::Error,
                    "OFF" => log::LevelFilter::Off,
                    _ => fail_with_error(name, value, format_args!("Unsupported log level")),
                };
            } else if name == "--fortivpn" {
                match value.to_socket_addrs() {
                    Ok(mut addr) => {
                        fortivpn_addr = addr.next();
                        fortivpn_hostport = Some(value.to_string());
                    }
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to parse destination fortivpn address: {err}"),
                    ),
                };
            } else if action_type == ActionType::IkeV2 && name == "--tunnel-domain" {
                // Domains should be in DNS IDNA A-label format for Unicode strings.
                // All further processing assumes the domain is an ASCII UTF-8 string.
                if !value.is_ascii() {
                    fail_with_error(
                        name,
                        value,
                        format_args!("Domain is not a valid ASCII string"),
                    );
                }
                tunnel_domains.push(value.into());
            } else if name == "--dns64-tunnel-suffix" {
                // Domains should be in DNS IDNA A-label format for Unicode strings.
                // All further processing assumes the domain is an ASCII UTF-8 string.
                if !value.is_ascii() {
                    fail_with_error(
                        name,
                        value,
                        format_args!("Domain is not a valid ASCII string"),
                    );
                }
                dns64_domains.push(value.into());
            } else if action_type == ActionType::IkeV2 && name == "--listen-ip" {
                match IpAddr::from_str(value) {
                    Ok(ip) => {
                        listen_ips.push(ip);
                    }
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to parse IP address: {err}"),
                    ),
                };
            } else if action_type == ActionType::L2Gateway
                && name == "--listen-interface"
                && cfg!(target_os = "linux")
            {
                listen_interface = Some(value.to_string());
            } else if action_type == ActionType::IkeV2 && name == "--ike-port" {
                match u16::from_str(value) {
                    Ok(port) => ike_port = port,
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to parse IKEv2 port: {err}"),
                    ),
                };
            } else if action_type == ActionType::IkeV2 && name == "--nat-port" {
                match u16::from_str(value) {
                    Ok(port) => nat_port = port,
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to parse NAT port for IKEv2: {err}"),
                    ),
                };
            } else if name == "--nat64-prefix" {
                let ip = match IpAddr::from_str(value) {
                    Ok(IpAddr::V4(_)) => fail_with_error(
                        name,
                        value,
                        format_args!("NAT64 doesn't support IPv4 prefixes"),
                    ),
                    Ok(IpAddr::V6(ip)) => ip,
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to parse NAT64 prefix: {err}"),
                    ),
                };
                nat64_prefix = Some(ip);
            } else if action_type == ActionType::IkeV2 && name == "--id-hostname" {
                id_hostname = Some(value.into());
            } else if action_type == ActionType::IkeV2 && name == "--cacert" {
                match fs::read_to_string(value) {
                    Ok(cert) => root_ca = Some(cert),
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to read root CA cert: {err}"),
                    ),
                };
            } else if action_type == ActionType::IkeV2 && name == "--cert" {
                match fs::read_to_string(value) {
                    Ok(cert) => public_cert = Some(cert),
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to read root CA cert: {err}"),
                    ),
                };
            } else if action_type == ActionType::IkeV2 && name == "--key" {
                match fs::read_to_string(value) {
                    Ok(cert) => private_key = Some(cert),
                    Err(err) => fail_with_error(
                        name,
                        value,
                        format_args!("Failed to read root CA cert: {err}"),
                    ),
                };
            } else if name == "--pcap" {
                pcap_file = Some(value.into());
            } else {
                eprintln!("Unsupported argument {arg}");
            }
        }
        let cookie_listen_address = match action_type {
            // Assume IKEv2 is running locally, or is getting redirected.
            ActionType::IkeV2 => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8020),
            // Gateway mode uses the cookie sender address to get the client IP.
            ActionType::L2Gateway => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8020),
        };
        let uplink_config = match (fortivpn_addr, fortivpn_hostport) {
            (Some(fortivpn_addr), Some(fortivpn_hostport)) => {
                uplink::Config::FortiVPN(fortivpn::Config {
                    destination_addr: fortivpn_addr,
                    destination_hostport: fortivpn_hostport,
                    tls_config,
                    cookie_listen_address,
                })
            }
            _ => {
                eprintln!("No destination fortivpn specified");
                println!("{USAGE_INSTRUCTIONS}");
                process::exit(2);
            }
        };
        if nat64_prefix.is_none() && !dns64_domains.is_empty() {
            eprintln!("--dns64-tunnel-suffix should only be used when --nat64-prefix is specified");
            println!("{USAGE_INSTRUCTIONS}");
            process::exit(2);
        }

        match action_type {
            ActionType::IkeV2 => {
                let server_cert = match (public_cert, private_key) {
                    (Some(public_cert), Some(private_key)) => Some((public_cert, private_key)),
                    _ => None,
                };
                if listen_ips.is_empty() {
                    listen_ips = vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
                }

                let ikev2_config = ikev2::Config {
                    hostname: id_hostname.clone(),
                    listen_ips: listen_ips.clone(),
                    port: ike_port,
                    nat_port,
                    root_ca,
                    server_cert,
                    tunnel_domains,
                    nat64_prefix,
                    dns64_domains,
                };
                let action = Action::IkeV2(Ikev2Config {
                    ikev2: ikev2_config,
                    uplink: uplink_config,
                    pcap: pcap_file,
                });
                Args { log_level, action }
            }
            ActionType::L2Gateway => {
                let nat64_prefix = match nat64_prefix {
                    Some(nat64_prefix) => nat64_prefix,
                    None => {
                        eprintln!("--nat64-prefix is required when using l2gateway mode");
                        println!("{USAGE_INSTRUCTIONS}");
                        process::exit(2);
                    }
                };
                let listen_interface = match listen_interface {
                    Some(listen_interface) => listen_interface,
                    None => {
                        if cfg!(target_os = "linux") {
                            eprintln!("--listen-interface is required when using l2gateway mode");
                            println!("{USAGE_INSTRUCTIONS}");
                            process::exit(2);
                        } else {
                            String::new()
                        }
                    }
                };

                let l2gateway_config = l2gateway::Config {
                    listen_interface,
                    fix_mtu,
                    process_tso,
                    nat64_prefix,
                    dns64_domains,
                };
                let action = Action::L2Gateway(L2GatewayConfig {
                    l2gateway: l2gateway_config,
                    uplink: uplink_config,
                    pcap: pcap_file,
                });
                Args { log_level, action }
            }
        }
    }
}

fn serve_ikev2(config: Ikev2Config) -> Result<(), i32> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| {
            eprintln!("Failed to start runtime: {err}");
            1
        })?;
    let mut server = match ikev2::Server::new(config.ikev2) {
        Ok(server) => server,
        Err(err) => {
            eprintln!("Failed to create server: {err}");
            std::process::exit(1)
        }
    };

    let shutdown_receiver = shutdown_listener(rt.handle());
    let pcap_sender = if let Some(pcap_file) = config.pcap {
        match rt.block_on(pcap::PcapWriter::new(pcap_file)) {
            Ok(pcap_writer) => {
                let pcap_sender = pcap_writer.create_sender();
                rt.spawn(pcap_writer.run());
                Some(pcap_sender)
            }
            Err(err) => {
                eprintln!("Failed to create PCAP writer: {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let uplink = uplink::UplinkServiceType::new(config.uplink, pcap_sender.clone());
    if let Err(err) = server.run(rt, uplink, shutdown_receiver, pcap_sender) {
        eprintln!("Failed to run server: {err}");
    };

    info!("Stopped server");
    Ok(())
}

fn shutdown_listener(rt: &tokio::runtime::Handle) -> tokio::sync::oneshot::Receiver<()> {
    use std::future;
    use std::pin::pin;
    use std::task::Poll;
    use tokio::sync::oneshot;

    let (shutdown_sender, shutdown_receiver) = oneshot::channel();

    rt.spawn(async move {
        let mut sigterm = match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(sigterm) => sigterm,
            Err(err) => {
                eprintln!("Failed to register for SIGTERM notifications: {err}");
                return;
            }
        };
        let mut ctrl_c = pin!(signal::ctrl_c());
        let mut ctrl_c_failed = false;
        future::poll_fn(|cx| {
            let sigterm = sigterm.poll_recv(cx).is_ready();
            let ctrl_c = if !ctrl_c_failed {
                match ctrl_c.as_mut().poll(cx) {
                    Poll::Ready(Ok(_)) => true,
                    Poll::Ready(Err(err)) => {
                        eprintln!("Failed to register for CTRL+C signal: {err}");
                        ctrl_c_failed = true;
                        false
                    }
                    Poll::Pending => false,
                }
            } else {
                false
            };
            if sigterm || ctrl_c {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        info!("Started shutdown");
        if shutdown_sender.send(()).is_err() {
            eprintln!("Shutdown listener is closed");
        }
    });

    shutdown_receiver
}

fn serve_l2gateway(config: L2GatewayConfig) -> Result<(), i32> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| {
            eprintln!("Failed to start runtime: {err}");
            1
        })?;
    let mut server = l2gateway::Server::new(config.l2gateway);

    let shutdown_receiver = shutdown_listener(rt.handle());
    let pcap_sender = if let Some(pcap_file) = config.pcap {
        match rt.block_on(pcap::PcapWriter::new(pcap_file)) {
            Ok(pcap_writer) => {
                let pcap_sender = pcap_writer.create_sender();
                rt.spawn(pcap_writer.run());
                Some(pcap_sender)
            }
            Err(err) => {
                eprintln!("Failed to create PCAP writer: {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let uplink = uplink::UplinkServiceType::new(config.uplink, pcap_sender.clone());
    if let Err(err) = server.run(rt, uplink, shutdown_receiver, pcap_sender) {
        eprintln!("Failed to run server: {err}");
    };

    info!("Stopped server");
    Ok(())
}

fn main() {
    println!(
        "Pterodapter version {}",
        option_env!("CARGO_PKG_VERSION").unwrap_or("unknown")
    );
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("Default crypto provider is already set, this should never happen");
        process::exit(1);
    }
    let args = Args::parse();

    if let Err(err) = logger::setup_logger(args.log_level) {
        eprintln!("Failed to set up logger, error is {err}");
    }
    match args.action {
        Action::IkeV2(config) => {
            if let Err(exitcode) = serve_ikev2(config) {
                process::exit(exitcode);
            }
        }
        Action::L2Gateway(config) => {
            if let Err(exitcode) = serve_l2gateway(config) {
                process::exit(exitcode)
            }
        }
    }
}
