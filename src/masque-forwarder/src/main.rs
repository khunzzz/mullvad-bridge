use anyhow::Context;
use clap::Parser;
use mullvad_masque_proxy::{MIN_IPV4_MTU, MIN_IPV6_MTU, client::ClientConfig};
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::net::UdpSocket;
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

#[derive(Parser)]
#[command(
    version,
    about = "Forward local UDP packets through Mullvad MASQUE/HTTP3"
)]
struct Args {
    #[arg(long, short = 't')]
    target_addr: SocketAddr,

    #[arg(long, short = 's')]
    server_addr: SocketAddr,

    #[arg(long, short = 'H')]
    server_hostname: String,

    /// Local UDP listener (loopback only).
    #[arg(long, short = 'b', default_value = "127.0.0.1:51820")]
    bind_addr: SocketAddr,

    #[arg(long, short = 'S', default_value = "1380")]
    mtu: u16,

    /// Deadline for the QUIC handshake and HTTP/3 CONNECT-UDP setup, in seconds.
    #[arg(long, default_value = "15", value_parser = duration_from_seconds)]
    connect_timeout: Duration,

    /// Optional idle timeout for an established connection, in seconds.
    #[arg(long, short = 'i', value_parser = duration_from_seconds)]
    idle_timeout: Option<Duration>,

    /// Legacy Authorization header (visible in process listings). Prefer --auth-stdin.
    #[arg(long)]
    auth: Option<String>,

    /// Read one Authorization header value from stdin through EOF (max 4096 bytes).
    #[arg(long, conflicts_with = "auth")]
    auth_stdin: bool,
}

impl Args {
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.bind_addr.ip().is_loopback(),
            "--bind-addr must be loopback"
        );
        for (name, addr) in [
            ("--server-addr", self.server_addr),
            ("--target-addr", self.target_addr),
        ] {
            let ip = addr.ip().to_canonical();
            anyhow::ensure!(
                addr.port() != 0
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()),
                "{name} requires a unicast address and a nonzero port"
            );
        }
        anyhow::ensure!(
            !self.server_hostname.is_empty() && !self.server_hostname.contains(char::is_whitespace),
            "--server-hostname must be nonempty and contain no whitespace"
        );
        let minimum = if self.server_addr.is_ipv6() || self.target_addr.is_ipv6() {
            MIN_IPV6_MTU
        } else {
            MIN_IPV4_MTU
        };
        anyhow::ensure!(self.mtu >= minimum, "--mtu must be at least {minimum}");
        Ok(())
    }
}

const MAX_HEADER: usize = 4096;

fn authorization(args: &mut Args) -> anyhow::Result<Option<String>> {
    let value = if args.auth_stdin {
        let mut line = String::new();
        // Allow a trailing CRLF and read one extra byte to detect oversize input.
        io::stdin()
            .lock()
            .take((MAX_HEADER + 3) as u64)
            .read_to_string(&mut line)
            .context("could not read authorization header")?;
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        line
    } else if let Some(value) = args.auth.take() {
        value
    } else {
        return Ok(None);
    };
    anyhow::ensure!(
        value.len() <= MAX_HEADER
            && !value.trim().is_empty()
            && value.bytes().all(|b| (b' '..=b'~').contains(&b)),
        "invalid authorization header"
    );
    Ok(Some(value))
}

fn duration_from_seconds(value: &str) -> anyhow::Result<Duration> {
    let seconds: std::num::NonZeroU32 = value
        .parse()
        .context("expected seconds as a positive integer")?;
    Ok(Duration::from_secs(seconds.get().into()))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(LevelFilter::WARN.into()))
        .init();

    let mut args = Args::parse();
    args.validate()?;
    let auth = authorization(&mut args)?;
    let local_socket = UdpSocket::bind(args.bind_addr)
        .await
        .context("failed to bind local UDP address")?;
    log::info!("listening on {}", local_socket.local_addr()?);

    let wildcard = if args.server_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let endpoint_socket = UdpSocket::bind(wildcard)
        .await
        .context("failed to bind QUIC endpoint")?;
    let config = ClientConfig::builder()
        .client_socket(local_socket)
        .quinn_socket(endpoint_socket)
        .server_addr(args.server_addr)
        .server_host(args.server_hostname)
        .target_addr(args.target_addr)
        .mtu(args.mtu)
        .idle_timeout(args.idle_timeout)
        .auth_header(auth)
        .build();

    let client = tokio::time::timeout(
        args.connect_timeout,
        mullvad_masque_proxy::client::Client::connect(config),
    )
    .await
    .context("MASQUE connect timed out")?
    .context("failed to connect MASQUE client")?;
    client
        .run()
        .until_closed()
        .await
        .context("MASQUE client stopped")?;
    Ok(())
}
