use super::super::tests::{assert_no_parts, code, files, tcp_port, terminal, until};
use super::*;

const LOOPBACK: &str = "127.0.0.1";

async fn open_peer(
    host: &str,
    port: u16,
    fingerprint: [u8; 32],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let socket = connect_socket(host, port).await?;
    verify_sender(socket, &client_tls(fingerprint)?).await
}

#[tokio::test]
async fn transfers_zip_and_empty_file() {
    let dir = files();
    let runtime = Handle::current();
    let port = tcp_port();
    let mut empty_zip = [0u8; 22];
    empty_zip[..4].copy_from_slice(b"PK\x05\x06");
    for data in [&empty_zip[..], &[]] {
        let source = dir.path().join("시험.zip");
        let target = dir.path().join("received.zip");
        std::fs::write(&source, data).unwrap();
        let mut sender = start_tcp_send(&runtime, source, port).unwrap();
        let ticket = code(&mut sender).await;
        let mut receiver = start_tcp_receive(&runtime, LOOPBACK, port, &ticket).unwrap();
        let ready = until(&mut receiver, |s| s.phase == Phase::ChooseDestination).await;
        assert_eq!(ready.phase, Phase::ChooseDestination);
        assert_eq!(ready.kind, ConnectionKind::TcpDirect);
        let offer = ready.offer.unwrap();
        assert_eq!(offer.name, "시험.zip");
        assert_eq!(offer.size, data.len() as u64);
        assert_eq!(sender.updates.borrow().bytes, 0);
        assert!(!target.exists());
        assert!(receiver.approve(target.clone()));
        assert_eq!(terminal(&mut receiver).await.phase, Phase::Finished);
        assert_eq!(terminal(&mut sender).await.phase, Phase::Finished);
        let received = std::fs::read(&target).unwrap();
        assert_eq!(Sha256::digest(&received), Sha256::digest(data));
        assert_eq!(received, data);
        assert_no_parts(dir.path());
        std::fs::remove_file(target).unwrap();
    }
}

#[tokio::test]
async fn file_sender_can_connect_to_listening_receiver() {
    let dir = files();
    let source = dir.path().join("source.zip");
    let target = dir.path().join("received.zip");
    let bytes = b"reverse connection";
    std::fs::write(&source, bytes).unwrap();
    let runtime = Handle::current();
    let port = tcp_port();
    let mut sender = start_tcp_send_with_role(
        &runtime,
        source,
        TcpRole::Connect {
            address: LOOPBACK.into(),
            port,
        },
    )
    .unwrap();
    let ticket = code(&mut sender).await;
    assert_eq!(sender.updates.borrow().phase, Phase::WaitingToConnect);
    let mut receiver =
        start_tcp_receive_with_role(&runtime, TcpRole::Listen(port), &ticket).unwrap();
    assert_eq!(
        until(&mut receiver, |s| s.phase == Phase::WaitingForPeer)
            .await
            .phase,
        Phase::WaitingForPeer
    );
    assert!(receiver.updates.borrow().offer.is_none());
    assert!(sender.connect_now());
    assert!(!sender.connect_now());
    let ready = until(&mut receiver, |s| s.phase == Phase::ChooseDestination).await;
    assert_eq!(ready.phase, Phase::ChooseDestination);
    assert_eq!(ready.kind, ConnectionKind::TcpDirect);
    assert_eq!(ready.offer.unwrap().size, bytes.len() as u64);
    assert_eq!(sender.updates.borrow().bytes, 0);
    assert!(!target.exists());
    assert!(receiver.approve(target.clone()));
    assert_eq!(terminal(&mut receiver).await.phase, Phase::Finished);
    assert_eq!(terminal(&mut sender).await.phase, Phase::Finished);
    assert_eq!(std::fs::read(&target).unwrap(), bytes);
    assert_no_parts(dir.path());
}

#[tokio::test]
async fn preselected_folder_starts_receiving_with_original_filename() {
    let dirs = files();
    let folder = dirs.path().join("받을 폴더");
    std::fs::create_dir(&folder).unwrap();
    let name = "회의 자료 01.zip";
    let source = dirs.path().join(name);
    let saved = folder.join(name);
    let bytes = b"file contents";
    std::fs::write(&source, bytes).unwrap();
    let runtime = Handle::current();

    // The receiver can host or dial the TCP connection with the same preselected folder.
    for receiver_listens in [true, false] {
        let port = tcp_port();
        let connect = TcpRole::Connect {
            address: LOOPBACK.into(),
            port,
        };
        let (send_role, receive_role) = if receiver_listens {
            (connect, TcpRole::Listen(port))
        } else {
            (TcpRole::Listen(port), connect)
        };
        let mut sender = start_tcp_send_with_role(&runtime, source.clone(), send_role).unwrap();
        let ticket = code(&mut sender).await;
        let mut receiver =
            start_tcp_receive_in_folder(&runtime, receive_role, &ticket, folder.clone()).unwrap();
        assert!(!receiver.can_approve());
        if receiver_listens {
            assert_eq!(
                until(&mut receiver, |s| s.phase == Phase::WaitingForPeer)
                    .await
                    .phase,
                Phase::WaitingForPeer
            );
            assert!(sender.connect_now());
        }
        let result = terminal(&mut receiver).await;
        assert_eq!(result.phase, Phase::Finished);
        assert_eq!(terminal(&mut sender).await.phase, Phase::Finished);
        assert_eq!(result.destination.as_deref(), Some(saved.as_path()));
        assert_eq!(std::fs::read(&saved).unwrap(), bytes);
        assert_no_parts(&folder);
        std::fs::remove_file(&saved).unwrap();
    }

    std::fs::write(&saved, b"keep this file").unwrap();
    let port = tcp_port();
    let mut sender = start_tcp_send(&runtime, source, port).unwrap();
    let ticket = code(&mut sender).await;
    let mut receiver = start_tcp_receive_in_folder(
        &runtime,
        TcpRole::Connect {
            address: LOOPBACK.into(),
            port,
        },
        &ticket,
        folder.clone(),
    )
    .unwrap();
    assert!(
        matches!(terminal(&mut receiver).await.phase, Phase::Failed(message) if message.contains("이미 있습니다"))
    );
    let failed = terminal(&mut sender).await;
    assert!(matches!(failed.phase, Phase::Failed(_)));
    assert_eq!(failed.bytes, 0);
    assert_eq!(std::fs::read(saved).unwrap(), b"keep this file");
    assert_no_parts(&folder);
}

#[tokio::test]
async fn reverse_connection_rejects_wrong_pin_and_token() {
    let dir = files();
    let source = dir.path().join("source.zip");
    std::fs::write(&source, b"test").unwrap();
    let runtime = Handle::current();
    for wrong_pin in [true, false] {
        let port = tcp_port();
        let mut sender = start_tcp_send_with_role(
            &runtime,
            source.clone(),
            TcpRole::Connect {
                address: LOOPBACK.into(),
                port,
            },
        )
        .unwrap();
        let mut ticket = TcpTicket::decode(&code(&mut sender).await).unwrap();
        if wrong_pin {
            ticket.fingerprint[0] ^= 1;
        } else {
            ticket.token[0] ^= 1;
        }
        let mut receiver =
            start_tcp_receive_with_role(&runtime, TcpRole::Listen(port), &ticket.encode()).unwrap();
        assert_eq!(
            until(&mut receiver, |s| s.phase == Phase::WaitingForPeer)
                .await
                .phase,
            Phase::WaitingForPeer
        );
        assert!(sender.connect_now());
        let failed = terminal(&mut sender).await;
        let reason = if wrong_pin { "TLS" } else { "인증" };
        assert!(matches!(failed.phase, Phase::Failed(message) if message.contains(reason)));
        assert_eq!(failed.bytes, 0);
        assert!(receiver.updates.borrow().offer.is_none());
        receiver.cancel();
        assert_eq!(terminal(&mut receiver).await.phase, Phase::Cancelled);
    }
}

#[tokio::test]
async fn verifies_pin_and_requires_single_use_token_before_metadata() {
    let dir = files();
    let source = dir.path().join("source.zip");
    std::fs::write(&source, b"test").unwrap();
    let runtime = Handle::current();
    let port = tcp_port();
    let mut sender = start_tcp_send(&runtime, source, port).unwrap();
    let code = code(&mut sender).await;
    let mut ticket = TcpTicket::decode(&code).unwrap();
    ticket.fingerprint[0] ^= 1;
    let mut wrong_key = start_tcp_receive(&runtime, LOOPBACK, port, &ticket.encode()).unwrap();
    let rejected = terminal(&mut wrong_key).await;
    assert!(matches!(rejected.phase, Phase::Failed(message) if message.contains("공개키")));
    assert!(rejected.offer.is_none());

    ticket.fingerprint[0] ^= 1;
    ticket.token[0] ^= 1;
    let mut unauthorized = open_peer(LOOPBACK, port, ticket.fingerprint).await.unwrap();
    assert_eq!(
        unauthorized.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(
        timeout(Duration::from_millis(100), read_byte(&mut unauthorized))
            .await
            .is_err()
    );
    unauthorized.write_all(&ticket.token).await.unwrap();
    unauthorized.flush().await.unwrap();
    assert_eq!(read_byte(&mut unauthorized).await.unwrap(), AUTH_REJECTED);
    check_stream_end(&mut unauthorized).await.unwrap();
    assert_eq!(sender.updates.borrow().phase, Phase::WaitingForPeer);

    let mut receiver = start_tcp_receive(&runtime, LOOPBACK, port, &code).unwrap();
    assert_eq!(
        until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
            .await
            .phase,
        Phase::ChooseDestination
    );
    assert!(sender.updates.borrow().code.is_none());
    let mut replay = start_tcp_receive(&runtime, LOOPBACK, port, &code).unwrap();
    let rejected = terminal(&mut replay).await;
    assert!(matches!(rejected.phase, Phase::Failed(message) if message.contains("TCP 연결 실패")));
    assert!(rejected.offer.is_none());
    assert!(receiver.reject());
    assert_eq!(terminal(&mut receiver).await.phase, Phase::Cancelled);
    assert_eq!(terminal(&mut sender).await.phase, Phase::Cancelled);
    assert_eq!(sender.updates.borrow().bytes, 0);
    assert_no_parts(dir.path());
}

#[tokio::test]
async fn rejects_stale_and_expired_codes_and_reports_port_conflicts() {
    let dir = files();
    let source = dir.path().join("source.zip");
    std::fs::write(&source, b"test").unwrap();
    let runtime = Handle::current();
    let port = tcp_port();
    let mut sender = launch_sender(
        &runtime,
        source.clone(),
        TcpRole::Listen(port),
        Duration::from_secs(2),
    );
    let code = code(&mut sender).await;
    let mut second_sender = start_tcp_send(&runtime, source, port).unwrap();
    assert!(
        matches!(terminal(&mut second_sender).await.phase, Phase::Failed(message) if message.contains("포트"))
    );

    let mut expired = TcpTicket::decode(&code).unwrap();
    expired.expires = 0;
    assert!(
        start_tcp_receive(&runtime, LOOPBACK, port, &expired.encode())
            .err()
            .unwrap()
            .to_string()
            .contains("만료")
    );
    let mut stalled = open_peer(LOOPBACK, port, expired.fingerprint)
        .await
        .unwrap();
    assert!(
        matches!(terminal(&mut sender).await.phase, Phase::Failed(message) if message.contains("만료"))
    );
    assert!(read_offer(&mut stalled).await.is_err());
    let mut late = start_tcp_receive(&runtime, LOOPBACK, port, &code).unwrap();
    assert!(matches!(terminal(&mut late).await.phase, Phase::Failed(_)));
    assert!(late.updates.borrow().offer.is_none());
}

#[tokio::test]
async fn cancels_from_each_side_during_transfer() {
    let runtime = Handle::current();
    let dir = files();
    let target = dir.path().join("target.zip");
    for cancel_sender in [true, false] {
        let source = dir.path().join("source.zip");
        std::fs::File::create(&source)
            .unwrap()
            .set_len(128 * 1024 * 1024)
            .unwrap();
        let port = tcp_port();
        let mut sender = start_tcp_send(&runtime, source, port).unwrap();
        let ticket = code(&mut sender).await;
        let mut receiver = start_tcp_receive(&runtime, LOOPBACK, port, &ticket).unwrap();
        assert_eq!(
            until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
                .await
                .phase,
            Phase::ChooseDestination
        );
        assert!(receiver.approve(target.clone()));
        assert_eq!(
            until(&mut receiver, |s| s.phase == Phase::Transferring)
                .await
                .phase,
            Phase::Transferring
        );
        let (cancelled, peer) = if cancel_sender {
            (&mut sender, &mut receiver)
        } else {
            (&mut receiver, &mut sender)
        };
        cancelled.cancel();
        assert_eq!(terminal(cancelled).await.phase, Phase::Cancelled);
        assert!(matches!(terminal(peer).await.phase, Phase::Failed(_)));
        assert!(!target.exists());
        assert_no_parts(dir.path());
    }
}

#[tokio::test]
async fn protects_existing_target() {
    let dir = files();
    let source = dir.path().join("source.zip");
    let target = dir.path().join("target.zip");
    std::fs::write(&source, b"new file").unwrap();
    std::fs::write(&target, b"existing file").unwrap();
    let port = tcp_port();
    let runtime = Handle::current();
    let mut sender = start_tcp_send(&runtime, source, port).unwrap();
    let ticket = code(&mut sender).await;
    let mut receiver = start_tcp_receive(&runtime, LOOPBACK, port, &ticket).unwrap();
    assert_eq!(
        until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
            .await
            .phase,
        Phase::ChooseDestination
    );
    assert!(receiver.approve(target.clone()));
    assert!(
        matches!(terminal(&mut receiver).await.phase, Phase::Failed(message) if message.contains("이미 있습니다"))
    );
    assert!(matches!(
        terminal(&mut sender).await.phase,
        Phase::Failed(_)
    ));
    assert_eq!(sender.updates.borrow().bytes, 0);
    assert_eq!(std::fs::read(&target).unwrap(), b"existing file");
    assert_no_parts(dir.path());
}

#[tokio::test]
async fn rejects_disconnect_and_invalid_payload_end() {
    let dir = files();
    let target = dir.path().join("target.zip");
    let data = b"test payload";
    for fault in ["truncated", "missing_close_notify", "bad_hash", "extra"] {
        let listener = listen(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tls, fingerprint) = server_tls().unwrap();
        let token = random_token().unwrap();
        let ticket = TcpTicket::new(fingerprint, token, CODE_LIFETIME).encode();
        let peer = tokio::spawn(async move {
            let mut stream = authenticate(listener, &tls, &token, Instant::now() + HANDSHAKE)
                .await
                .unwrap();
            stream.write_all(&[AUTH_OK]).await.unwrap();
            write_offer(
                &mut stream,
                &Offer {
                    name: "test.zip".into(),
                    size: data.len() as u64,
                },
            )
            .await
            .unwrap();
            stream.flush().await.unwrap();
            assert_eq!(read_byte(&mut stream).await.unwrap(), APPROVE);
            if fault == "truncated" {
                stream.write_all(&data[..3]).await.unwrap();
                stream.flush().await.unwrap();
                return;
            }
            stream.write_all(data).await.unwrap();
            let mut hash = Sha256::digest(data);
            if fault == "bad_hash" {
                hash[0] ^= 1;
            }
            stream.write_all(&hash).await.unwrap();
            if fault == "extra" {
                stream.write_all(&[0]).await.unwrap();
            }
            stream.flush().await.unwrap();
            if fault != "missing_close_notify" {
                let _ = stream.shutdown().await;
            }
        });
        let mut receiver = start_tcp_receive(&Handle::current(), LOOPBACK, port, &ticket).unwrap();
        assert_eq!(
            until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
                .await
                .phase,
            Phase::ChooseDestination
        );
        assert!(receiver.approve(target.clone()));
        assert!(
            matches!(terminal(&mut receiver).await.phase, Phase::Failed(_)),
            "{fault}"
        );
        peer.await.unwrap();
        assert!(!target.exists(), "{fault}");
        assert_no_parts(dir.path());
    }
}
