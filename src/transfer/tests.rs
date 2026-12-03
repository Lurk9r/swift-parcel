use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(45);

pub(super) async fn until(session: &mut Session, expected: impl Fn(&Snapshot) -> bool) -> Snapshot {
    timeout(TEST_TIMEOUT, async {
        session
            .updates
            .wait_for(|snapshot| expected(snapshot) || snapshot.phase.terminal())
            .await
            .expect("worker disappeared")
            .clone()
    })
    .await
    .expect("transfer timed out")
}

pub(super) async fn code(session: &mut Session) -> String {
    let state = until(session, |s| s.code.is_some()).await;
    state
        .code
        .unwrap_or_else(|| panic!("code unavailable: {:?}", state.phase))
}

pub(super) async fn terminal(session: &mut Session) -> Snapshot {
    until(session, |s| s.phase.terminal()).await
}

pub(super) fn files() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap()
}

pub(super) fn assert_no_parts(dir: &Path) {
    assert!(std::fs::read_dir(dir).unwrap().all(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_none_or(|ext| ext != "part")
    }));
}

pub(super) fn tcp_port() -> u16 {
    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn direct_transfer_and_empty_file() {
    let dir = files();
    for data in [
        b"".as_slice(),
        b"swiftparcel\0\xFE".repeat(120_000).as_slice(),
    ] {
        let source = dir.path().join("사진.zip");
        let target = dir.path().join("수신.zip");
        std::fs::write(&source, data).unwrap();
        let runtime = Handle::current();
        let mut sender = start_send(&runtime, source, Mode::Direct);
        let code = code(&mut sender).await;
        let mut receiver = start_receive(&runtime, &code, false).unwrap();
        let state = until(&mut receiver, |s| s.phase == Phase::ChooseDestination).await;
        assert_eq!(state.phase, Phase::ChooseDestination);
        assert_eq!(state.kind, ConnectionKind::Direct);
        assert_eq!(state.offer.unwrap().name, "사진.zip");
        assert!(!target.exists());
        assert!(receiver.approve(target.clone()));
        assert_eq!(terminal(&mut receiver).await.phase, Phase::Finished);
        assert_eq!(terminal(&mut sender).await.phase, Phase::Finished);
        assert_eq!(std::fs::read(&target).unwrap(), data);
        assert_no_parts(dir.path());
        std::fs::remove_file(target).unwrap();
    }
}

#[tokio::test]
async fn malformed_local_codes_and_expiry() {
    let runtime = Handle::current();
    assert!(start_receive(&runtime, "not a code", false).is_err());
    assert!(start_receive(&runtime, &format!("SP1-{}", "A".repeat(5000)), false).is_err());
    let dir = files();
    let source = dir.path().join("source.zip");
    std::fs::write(&source, b"contents").unwrap();
    let (mut send, _) = launch(
        &runtime,
        Mode::Direct,
        Direction::Send(source),
        Duration::from_millis(150),
    );
    let _ = code(&mut send).await;
    assert_eq!(
        terminal(&mut send).await.phase,
        Phase::Failed("연결코드가 만료되었습니다.".into())
    );
}

#[tokio::test]
async fn mismatched_sender_key_does_not_complete_tls() {
    let sender = bind(Mode::Direct, true).await.unwrap();
    let receiver = bind(Mode::Direct, false).await.unwrap();
    let mut expected = sender.addr();
    expected.id = iroh::SecretKey::generate().public();
    let result = timeout(Duration::from_secs(3), receiver.connect(expected, ALPN)).await;
    assert!(!matches!(result, Ok(Ok(_))));
    receiver.close().await;
    sender.close().await;
}

#[tokio::test]
async fn authentication_does_not_disclose_metadata_and_code_cannot_be_reused() {
    let runtime = Handle::current();
    let dir = files();
    let source = dir.path().join("private.zip");
    std::fs::write(&source, b"private").unwrap();
    let mut sender = start_send(&runtime, source, Mode::Direct);
    let code = code(&mut sender).await;
    let mut invalid = Ticket::decode(&code).unwrap();
    invalid.token[0] ^= 1;
    let mut rejected = start_receive(&runtime, &invalid.encode().unwrap(), false).unwrap();
    let failed = terminal(&mut rejected).await;
    assert!(matches!(failed.phase, Phase::Failed(_)));
    assert!(failed.offer.is_none());

    let mut accepted = start_receive(&runtime, &code, false).unwrap();
    assert_eq!(
        until(&mut accepted, |s| s.phase == Phase::ChooseDestination)
            .await
            .phase,
        Phase::ChooseDestination
    );
    let mut replay = start_receive(&runtime, &code, false).unwrap();
    let failed = terminal(&mut replay).await;
    assert!(matches!(failed.phase, Phase::Failed(_)));
    assert!(failed.offer.is_none());
    accepted.cancel();
    assert_eq!(terminal(&mut accepted).await.phase, Phase::Cancelled);
    assert!(matches!(
        terminal(&mut sender).await.phase,
        Phase::Failed(_)
    ));
}

#[tokio::test]
async fn unauthorized_attempts_exhaust_the_ticket() {
    let runtime = Handle::current();
    let dir = files();
    let source = dir.path().join("private.zip");
    std::fs::write(&source, b"data").unwrap();
    let mut sender = start_send(&runtime, source, Mode::Direct);
    let mut ticket = Ticket::decode(&code(&mut sender).await).unwrap();
    ticket.token[1] ^= 1;
    let invalid = ticket.encode().unwrap();
    for _ in 0..AUTH_ATTEMPTS {
        let mut peer = start_receive(&runtime, &invalid, false).unwrap();
        let rejected = terminal(&mut peer).await;
        assert!(matches!(rejected.phase, Phase::Failed(_)));
        assert!(rejected.offer.is_none());
    }
    assert!(
        matches!(terminal(&mut sender).await.phase, Phase::Failed(message) if message.contains("인증 실패"))
    );
}

#[test]
fn rejects_no_space_and_preserves_existing_targets() {
    let dir = files();
    let target = dir.path().join("existing.zip");
    let (_, part) = prepare_destination(&target, 1).unwrap();
    std::fs::write(&target, b"original").unwrap();
    assert!(part.persist_noclobber(&target).is_err());
    assert!(prepare_destination(&target, 1).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"original");
    assert!(check_space(999, 1000).is_err());
    #[cfg(windows)]
    assert!(prepare_destination(&dir.path().join("no-room.zip"), u64::MAX).is_err());
    assert_no_parts(dir.path());
}

async fn fake_sender() -> (Endpoint, String) {
    let ep = bind(Mode::Direct, true).await.unwrap();
    let code = Ticket::new(ep.addr(), [0x23; 32], Mode::Direct, CODE_LIFETIME)
        .encode()
        .unwrap();
    (ep, code)
}

async fn accept_fake(ep: &Endpoint) -> (Connection, SendStream, RecvStream) {
    timeout(
        TEST_TIMEOUT,
        authenticate(ep, &[0x23; 32], Instant::now() + TEST_TIMEOUT),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn invalid_metadata_does_not_offer_save() {
    for body in [
        b"[]".to_vec(),
        br#"{"name":"../escaping.zip","size":0}"#.to_vec(),
        vec![b' '; 2049],
    ] {
        let (ep, code) = fake_sender().await;
        let mut receiver = start_receive(&Handle::current(), &code, false).unwrap();
        let (_, mut writer, _) = accept_fake(&ep).await;
        writer
            .write_all(&(body.len() as u16).to_be_bytes())
            .await
            .unwrap();
        let _ = writer.write_all(&body).await;
        let _ = writer.finish();
        let failed = terminal(&mut receiver).await;
        assert!(matches!(failed.phase, Phase::Failed(_)));
        assert!(failed.offer.is_none());
        ep.close().await;
    }
}

enum Fault {
    WrongHash,
    TrailingData,
    DropPeer,
    CancelHere,
}

#[tokio::test]
async fn incomplete_and_invalid_payloads_are_discarded() {
    for fault in [
        Fault::WrongHash,
        Fault::TrailingData,
        Fault::DropPeer,
        Fault::CancelHere,
    ] {
        let dir = files();
        let path = dir.path().join("received.zip");
        let (ep, code) = fake_sender().await;
        let mut receiver = start_receive(&Handle::current(), &code, false).unwrap();
        let (conn, mut writer, mut reader) = accept_fake(&ep).await;
        let data = vec![0x9e; BUFFER * 2];
        let complete = matches!(fault, Fault::WrongHash | Fault::TrailingData);
        let size = if complete {
            data.len() as u64
        } else {
            (data.len() * 8) as u64
        };
        write_offer(
            &mut writer,
            &Offer {
                name: "received.zip".into(),
                size,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
                .await
                .phase,
            Phase::ChooseDestination
        );
        assert!(receiver.approve(path.clone()));
        assert_eq!(read_byte(&mut reader).await.unwrap(), APPROVE);
        writer.write_all(&data).await.unwrap();
        match fault {
            Fault::WrongHash => {
                writer.write_all(&[0; 32]).await.unwrap();
                writer.finish().unwrap();
            }
            Fault::TrailingData => {
                writer.write_all(&Sha256::digest(&data)).await.unwrap();
                writer.write_all(&[0]).await.unwrap();
                writer.finish().unwrap();
            }
            Fault::DropPeer => {
                assert_eq!(
                    until(&mut receiver, |s| s.phase == Phase::Transferring)
                        .await
                        .phase,
                    Phase::Transferring
                );
                conn.close(1u32.into(), b"");
            }
            Fault::CancelHere => {
                assert_eq!(
                    until(&mut receiver, |s| s.phase == Phase::Transferring)
                        .await
                        .phase,
                    Phase::Transferring
                );
                receiver.cancel();
            }
        }
        let final_state = terminal(&mut receiver).await;
        match fault {
            Fault::WrongHash => assert!(
                matches!(final_state.phase, Phase::Failed(message) if message.contains("무결성"))
            ),
            Fault::CancelHere => assert_eq!(final_state.phase, Phase::Cancelled),
            _ => assert!(matches!(final_state.phase, Phase::Failed(_))),
        }
        assert!(!path.exists());
        assert_no_parts(dir.path());
        ep.close().await;
    }
}

#[tokio::test]
async fn sender_cancel_releases_file_and_listener() {
    let dir = files();
    let source = dir.path().join("send.zip");
    let target = dir.path().join("receive.zip");
    std::fs::File::create(&source)
        .unwrap()
        .set_len(256 * 1024 * 1024)
        .unwrap();
    let mut sender = start_send(&Handle::current(), source.clone(), Mode::Direct);
    let code = code(&mut sender).await;
    let mut receiver = start_receive(&Handle::current(), &code, false).unwrap();
    assert_eq!(
        until(&mut receiver, |s| s.phase == Phase::ChooseDestination)
            .await
            .phase,
        Phase::ChooseDestination
    );
    assert!(receiver.approve(target.clone()));
    assert_eq!(
        until(&mut sender, |s| s.phase == Phase::Transferring)
            .await
            .phase,
        Phase::Transferring
    );
    sender.cancel();
    assert_eq!(terminal(&mut sender).await.phase, Phase::Cancelled);
    assert!(matches!(
        terminal(&mut receiver).await.phase,
        Phase::Failed(_)
    ));
    assert!(!target.exists());
    assert_no_parts(dir.path());
    std::fs::remove_file(source).unwrap();
}

#[tokio::test]
#[ignore = "uses the public n0 relay with a tiny synthetic file"]
async fn public_relay_round_trip_and_receiver_consent() {
    let ep = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .relay_mode(RelayMode::Default)
        .portmapper_config(PortmapperConfig::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    timeout(Duration::from_secs(15), ep.online())
        .await
        .expect("public relay unavailable");
    let code = Ticket::new(ep.addr(), [0x23; 32], Mode::RelayAllowed, CODE_LIFETIME)
        .encode()
        .unwrap();
    assert!(start_receive(&Handle::current(), &code, false).is_err());
    let mut receiver = start_receive(&Handle::current(), &code, true).unwrap();
    let (_, mut writer, mut reader) = accept_fake(&ep).await;
    let data = b"swiftparcel relay check";
    write_offer(
        &mut writer,
        &Offer {
            name: "relay.zip".into(),
            size: data.len() as u64,
        },
    )
    .await
    .unwrap();
    let state = until(&mut receiver, |s| s.phase == Phase::ChooseDestination).await;
    assert_eq!(state.phase, Phase::ChooseDestination);
    assert_eq!(state.kind, ConnectionKind::Relay);
    let dir = files();
    let target = dir.path().join("relay.zip");
    assert!(receiver.approve(target.clone()));
    assert_eq!(read_byte(&mut reader).await.unwrap(), APPROVE);
    writer.write_all(data).await.unwrap();
    writer.write_all(&Sha256::digest(data)).await.unwrap();
    writer.finish().unwrap();
    assert_eq!(read_byte(&mut reader).await.unwrap(), SAVED);
    assert_eq!(terminal(&mut receiver).await.phase, Phase::Finished);
    assert_eq!(std::fs::read(&target).unwrap(), data);
    ep.close().await;
}

#[cfg(windows)]
mod windows;
