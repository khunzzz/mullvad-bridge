use std::{
    io::Write,
    net::UdpSocket,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn local() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn forwarder(server: &UdpSocket) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_masque-forwarder"));
    cmd.args([
        "--server-addr",
        &server.local_addr().unwrap().to_string(),
        "--target-addr",
        "127.0.0.1:51820",
        "--server-hostname",
        "relay.example.invalid",
        "--bind-addr",
        "127.0.0.1:0",
    ]);
    cmd
}

#[test]
fn bad_header_is_rejected_without_echoing_it() {
    let server = local();
    for input in [
        "",
        "  ",
        "Bearer fixture\r\nextra",
        "Bearer fixture\0",
        &"a".repeat(4097),
    ] {
        let mut child = forwarder(&server)
            .arg("--auth-stdin")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && msg.contains("invalid authorization header"),
            "{msg}"
        );
        assert!(!msg.contains("fixture"));
    }
}

#[test]
fn rejects_conflicting_sources() {
    let out = forwarder(&local())
        .args(["--auth", "Bearer fixture", "--auth-stdin"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let msg = String::from_utf8_lossy(&out.stderr);
    assert!(msg.contains("cannot be used with") && !msg.contains("fixture"));
}

#[test]
fn rejects_invalid_settings_before_binding() {
    let occupied = local();
    for (option, value) in [
        ("--idle-timeout", "0"),
        ("--connect-timeout", "0"),
        ("--mtu", "1200"),
        ("--server-addr", "127.0.0.1:0"),
        ("--server-addr", "255.255.255.255:443"),
        ("--target-addr", "0.0.0.0:123"),
        ("--server-hostname", " "),
        ("--bind-addr", "0.0.0.0:0"),
    ] {
        let mut args = vec![
            "--server-addr",
            "127.0.0.1:443",
            "--target-addr",
            "127.0.0.1:51820",
            "--server-hostname",
            "example.invalid",
            "--bind-addr",
        ];
        let bind = occupied.local_addr().unwrap().to_string();
        args.push(&bind);
        if let Some(i) = args.iter().position(|&arg| arg == option) {
            args[i + 1] = value;
        } else {
            args.extend([option, value]);
        }
        let out = Command::new(env!("CARGO_BIN_EXE_masque-forwarder"))
            .args(args)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && error.contains(option),
            "{option}: {error}"
        );
    }
}

#[test]
fn silent_server_has_a_connect_deadline() {
    let server = local();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let start = Instant::now();
    let mut child = forwarder(&server)
        .args(["--connect-timeout", "1"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("connection attempt did not time out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && error.contains("MASQUE connect timed out"),
        "{error}"
    );
    assert!(start.elapsed() >= Duration::from_millis(900));
    assert!(server.recv(&mut [0; 2048]).unwrap() > 0);
}
