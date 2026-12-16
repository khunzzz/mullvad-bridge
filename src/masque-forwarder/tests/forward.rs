//! Run the actual executable against the pinned MASQUE server, entirely on loopback.
use mullvad_masque_proxy::server::{AllowedIps, Server, ServerParams};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

struct Forwarder(Child);
impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn server() -> anyhow::Result<Server> {
    // Generate ephemeral test material in memory, never in the source tree.
    let pem = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "-",
            "-subj",
            "/CN=relay.example.invalid",
            "-days",
            "1",
        ])
        .output()?;
    anyhow::ensure!(pem.status.success(), "openssl req failed");
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&pem.stdout)?],
            PrivateKeyDer::from_pem_slice(&pem.stdout)?,
        )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let params = ServerParams::builder()
        .allowed_hosts(AllowedIps::from([bind.ip()]))
        .auth_header(Some("Bearer fixture".into()))
        .mtu(1380)
        .build();
    Ok(Server::bind(bind, Arc::new(tls), params)?)
}

#[tokio::test]
async fn authenticated_udp_round_trip() -> anyhow::Result<()> {
    let server = server()?;
    let address = server.local_addr()?;
    let task = tokio::spawn(server.run());
    let target = UdpSocket::bind("127.0.0.1:0").await?;
    let source = UdpSocket::bind("127.0.0.1:0").await?;
    let listen = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let mut child = Forwarder(
        Command::new(env!("CARGO_BIN_EXE_masque-forwarder"))
            .args([
                "--server-addr",
                &address.to_string(),
                "--server-hostname",
                "relay.example.invalid",
                "--target-addr",
                &target.local_addr()?.to_string(),
                "--bind-addr",
                &listen.to_string(),
                "--auth-stdin",
            ])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(b"Bearer fixture\n")?;
    // Retry during startup, before the child binds its local UDP socket.
    let mut buf = [0; 4096];
    let peer = timeout(Duration::from_secs(5), async {
        loop {
            anyhow::ensure!(child.0.try_wait()?.is_none(), "forwarder exited");
            source.send_to(b"request", listen).await?;
            if let Ok(received) =
                timeout(Duration::from_millis(100), target.recv_from(&mut buf)).await
            {
                let (n, peer) = received?;
                assert_eq!(&buf[..n], b"request");
                return Ok::<_, anyhow::Error>(peer);
            }
        }
    })
    .await??;
    let reply = [0x5a; 2048];
    target.send_to(&reply, peer).await?;
    let (n, from) = timeout(Duration::from_secs(3), source.recv_from(&mut buf)).await??;
    assert_eq!(from, listen);
    assert_eq!(&buf[..n], &reply);
    task.abort();
    Ok(())
}
