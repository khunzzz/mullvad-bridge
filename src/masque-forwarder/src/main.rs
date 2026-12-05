use anyhow::Context;
use clap::Parser;
use mullvad_masque_proxy::client::ClientConfig;
use std::{net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

#[derive(Parser, Debug)]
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

    #[arg(long, short = 'b', default_value = "127.0.0.1:51820")]
    bind_addr: SocketAddr,

    #[arg(long, short = 'S', default_value = "1380")]
    mtu: u16,

    #[arg(long, short = 'i', value_parser = duration_from_seconds)]
    idle_timeout: Option<Duration>,

    #[arg(long)]
    auth: Option<String>,
}

fn duration_from_seconds(value: &str) -> anyhow::Result<Duration> {
    let seconds: u64 = value
        .parse()
        .context("expected seconds as a positive integer")?;
    Ok(Duration::from_secs(seconds))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(LevelFilter::WARN.into()))
        .init();

    let args = Args::parse();
    let local_socket = UdpSocket::bind(args.bind_addr)
        .await
        .context("failed to bind local UDP address")?;
    log::info!("listening on {}", local_socket.local_addr()?);

    let endpoint_socket = UdpSocket::bind("0.0.0.0:0")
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
        .auth_header(args.auth)
        .build();

    let client = mullvad_masque_proxy::client::Client::connect(config)
        .await
        .context("failed to connect MASQUE client")?;
    client
        .run()
        .until_closed()
        .await
        .context("MASQUE client stopped")?;
    Ok(())
}
