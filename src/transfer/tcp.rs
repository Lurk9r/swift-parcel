use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use ::ring::{rand::SystemRandom, signature::Ed25519KeyPair};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, ring, verify_tls13_signature_with_raw_key},
    pki_types::{
        CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
    },
    server::AlwaysResolvesServerRawPublicKeys,
    sign::CertifiedKey,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

use super::*;
use crate::protocol::TcpTicket;

#[cfg(test)]
mod tests;

const TCP_ALPN: &[u8] = b"swiftparcel/tcp/1";
const AUTH_OK: u8 = 1;
const AUTH_REJECTED: u8 = 0;
const REJECT: u8 = 0;

#[derive(Clone)]
pub enum TcpRole {
    Listen(u16),
    Connect { address: String, port: u16 },
}

impl TcpRole {
    fn validate(self) -> Result<Self> {
        match self {
            Self::Listen(port) => {
                ensure!(port != 0, "대기 포트는 1에서 65535 사이로 지정하세요.");
                Ok(Self::Listen(port))
            }
            Self::Connect { address, port } => {
                ensure!(port != 0, "상대 포트는 1에서 65535 사이로 지정하세요.");
                let host = address.trim();
                let host = host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host);
                ensure!(
                    !host.is_empty()
                        && host.len() <= 253
                        && !host.contains(|c: char| c.is_whitespace()
                            || c.is_control()
                            || "/\\[]".contains(c))
                        && (!host.contains(':') || host.parse::<Ipv6Addr>().is_ok()),
                    "상대 PC의 IP 주소 또는 호스트 이름만 입력하세요. 포트는 별도 칸에 입력하세요."
                );
                Ok(Self::Connect {
                    address: host.to_owned(),
                    port,
                })
            }
        }
    }
}

pub fn start_tcp_send(runtime: &Handle, source: PathBuf, port: u16) -> Result<Session> {
    start_tcp_send_with_role(runtime, source, TcpRole::Listen(port))
}

pub fn start_tcp_send_with_role(
    runtime: &Handle,
    source: PathBuf,
    role: TcpRole,
) -> Result<Session> {
    Ok(launch_sender(
        runtime,
        source,
        role.validate()?,
        CODE_LIFETIME,
    ))
}

enum SendLocation {
    Listen(u16),
    Connect {
        address: String,
        port: u16,
        ready: oneshot::Receiver<()>,
    },
}

fn launch_sender(runtime: &Handle, source: PathBuf, role: TcpRole, lifetime: Duration) -> Session {
    let (location, connect) = match role {
        TcpRole::Listen(port) => (SendLocation::Listen(port), None),
        TcpRole::Connect { address, port } => {
            let (connect, ready) = oneshot::channel();
            (
                SendLocation::Connect {
                    address,
                    port,
                    ready,
                },
                Some(connect),
            )
        }
    };
    let mut session = launch_session(runtime, move |tx, stop| async move {
        tokio::select! {
            biased;
            result = send(source, location, lifetime, &tx) => result,
            _ = stop.cancelled() => Ok(End::Cancelled),
        }
    })
    .0;
    session.connect = connect;
    session
}

pub fn start_tcp_receive(
    runtime: &Handle,
    address: &str,
    port: u16,
    code: &str,
) -> Result<Session> {
    start_tcp_receive_with_role(
        runtime,
        TcpRole::Connect {
            address: address.to_owned(),
            port,
        },
        code,
    )
}

pub fn start_tcp_receive_with_role(runtime: &Handle, role: TcpRole, code: &str) -> Result<Session> {
    let (approval, choice) = oneshot::channel();
    let mut session = launch_receiver(runtime, role, code, ReceiveTarget::Prompt(choice))?;
    session.destination = Some(approval);
    Ok(session)
}

pub fn start_tcp_receive_in_folder(
    runtime: &Handle,
    role: TcpRole,
    code: &str,
    folder: PathBuf,
) -> Result<Session> {
    launch_receiver(runtime, role, code, ReceiveTarget::Folder(folder))
}

enum ReceiveTarget {
    Prompt(oneshot::Receiver<Option<PathBuf>>),
    Folder(PathBuf),
}

fn launch_receiver(
    runtime: &Handle,
    role: TcpRole,
    code: &str,
    target: ReceiveTarget,
) -> Result<Session> {
    let role = role.validate()?;
    let ticket = TcpTicket::decode(code)?;
    let (session, _) = launch_session(runtime, move |tx, stop| async move {
        let committed = AtomicBool::new(false);
        tokio::select! {
            biased;
            result = receive(role, ticket, target, &stop, &committed, &tx) => result,
            _ = stop.cancelled() => Ok(if committed.load(Ordering::Relaxed) { End::Finished } else { End::Cancelled }),
        }
    });
    Ok(session)
}

fn listen(port: u16) -> io::Result<TcpListener> {
    let (socket, address) = match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        .and_then(|socket| {
            socket.set_only_v6(false)?;
            Ok(socket)
        }) {
        Ok(socket) => (socket, SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))),
        Err(_) => (
            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        ),
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt,
        };
        let enabled = 1i32;
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const enabled).cast(),
                size_of::<i32>() as i32,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(32)?;
    TcpListener::from_std(socket.into())
}

fn bind_listener(port: u16) -> Result<TcpListener> {
    listen(port).map_err(|error| {
        anyhow::anyhow!(
            "TCP 포트 {port}에서 대기할 수 없습니다. {}",
            socket_error(error)
        )
    })
}

fn server_tls() -> Result<(TlsAcceptor, [u8; 32])> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("TLS 송신자 키를 생성할 수 없습니다."))?;
    let key = ring::sign::any_supported_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref()).into())
        .context("TLS 송신자 키를 사용할 수 없습니다.")?;
    let spki = key.public_key().context("TLS 송신자 공개키가 없습니다.")?;
    let fingerprint = Sha256::digest(spki.as_ref()).into();
    let raw_key = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.to_vec())],
        key,
    ));
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3을 초기화할 수 없습니다.")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(raw_key)));
    config.alpn_protocols = vec![TCP_ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    Ok((TlsAcceptor::from(Arc::new(config)), fingerprint))
}

#[derive(Debug)]
struct PinnedKey {
    fingerprint: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty()
            || !bool::from(Sha256::digest(key.as_ref()).ct_eq(&self.fingerprint))
        {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            signature,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn client_tls(fingerprint: [u8; 32]) -> Result<TlsConnector> {
    let provider = ring::default_provider();
    let pin = PinnedKey {
        fingerprint,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3을 초기화할 수 없습니다.")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pin))
        .with_no_client_auth();
    config.alpn_protocols = vec![TCP_ALPN.to_vec()];
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn socket_error(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::AddrInUse => "포트가 이미 사용 중입니다.".into(),
        io::ErrorKind::PermissionDenied => format!("Windows가 소켓 사용을 거부했습니다. ({error})"),
        io::ErrorKind::ConnectionRefused => {
            "연결이 거부되었습니다. 상대 PC가 해당 포트에서 대기 중인지 확인하세요.".into()
        }
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            "상대 PC의 네트워크에 도달할 수 없습니다.".into()
        }
        io::ErrorKind::TimedOut => {
            "응답 시간이 지났습니다. 주소, 포트, 방화벽을 확인하세요.".into()
        }
        _ => error.to_string(),
    }
}

async fn send(
    source: PathBuf,
    location: SendLocation,
    lifetime: Duration,
    tx: &watch::Sender<Snapshot>,
) -> Result<End> {
    let (mut file, offer) = source_file(&source).await?;
    let (tls, fingerprint) = server_tls()?;
    let token = random_token()?;
    let publish_code = |phase| {
        let code = TcpTicket::new(fingerprint, token, lifetime).encode();
        let deadline = Instant::now() + lifetime;
        tx.send_modify(|s| {
            s.phase = phase;
            s.offer = Some(offer.clone());
            s.code = Some(code);
        });
        deadline
    };
    let mut stream = match location {
        SendLocation::Listen(port) => {
            let listener = bind_listener(port)?;
            let deadline = publish_code(Phase::WaitingForPeer);
            authenticate(listener, &tls, &token, deadline).await?
        }
        SendLocation::Connect {
            address,
            port,
            ready,
        } => {
            let deadline = publish_code(Phase::WaitingToConnect);
            timeout_at(deadline, ready)
                .await
                .context("연결코드가 만료되었습니다.")?
                .context("TCP 접속이 취소되었습니다.")?;
            tx.send_modify(|s| {
                s.phase = Phase::Connecting;
                s.code = None;
            });
            let socket = timeout_at(deadline, connect_socket(&address, port))
                .await
                .context("연결코드가 만료되었습니다.")??;
            timeout_at(
                deadline.min(Instant::now() + HANDSHAKE),
                verify_receiver(socket, &tls, &token, deadline),
            )
            .await
            .context("TLS 연결 또는 수신자 인증 시간이 지났습니다.")??
        }
    };
    tx.send_modify(|s| {
        s.kind = ConnectionKind::TcpDirect;
        s.phase = Phase::WaitingForApproval;
        s.code = None;
    });
    network_io(async {
        stream.write_all(&[AUTH_OK]).await?;
        write_offer(&mut stream, &offer).await?;
        stream.flush().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await?;
    match timeout(APPROVAL, read_byte(&mut stream))
        .await
        .context("수신 승인 시간이 지났습니다.")?
        .context("수신자가 승인하기 전에 TCP 연결이 끊겼습니다.")?
    {
        APPROVE => (),
        REJECT => return Ok(End::Cancelled),
        _ => bail!("잘못된 수신 승인 응답입니다."),
    }

    send_payload(&mut file, &mut stream, offer.size, tx).await?;
    // TLS close_notify marks the payload end. The read half remains open for the receipt.
    network_io(stream.shutdown()).await?;
    tx.send_modify(|s| {
        s.phase = Phase::Verifying;
        s.current_speed = 0.;
    });
    let receipt = timeout(Duration::from_secs(120), read_byte(&mut stream))
        .await
        .context("수신 측의 저장 확인 시간이 지났습니다.")?
        .context("수신 측의 저장 확인 전에 TCP 연결이 끊겼습니다.")?;
    ensure!(
        receipt == SAVED,
        "수신 측의 저장 확인 응답이 잘못되었습니다."
    );
    check_stream_end(&mut stream).await?;
    Ok(End::Finished)
}

async fn authenticate(
    listener: TcpListener,
    tls: &TlsAcceptor,
    token: &[u8; 32],
    deadline: Instant,
) -> Result<TlsStream<TcpStream>> {
    accept_authenticated(listener, deadline, |socket| {
        verify_receiver(socket, tls, token, deadline)
    })
    .await
}

async fn accept_authenticated<T, F>(
    listener: TcpListener,
    deadline: Instant,
    handshake: impl Fn(TcpStream) -> F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    for _ in 0..AUTH_ATTEMPTS {
        let (socket, _) = timeout_at(deadline, listener.accept())
            .await
            .context("연결코드가 만료되었습니다.")?
            .map_err(|error| {
                anyhow::anyhow!("TCP 접속을 수락할 수 없습니다. {}", socket_error(error))
            })?;
        let attempt = async {
            socket.set_nodelay(true)?;
            handshake(socket).await
        };
        if let Ok(Ok(stream)) = timeout_at(deadline.min(Instant::now() + HANDSHAKE), attempt).await
        {
            ensure!(Instant::now() < deadline, "연결코드가 만료되었습니다.");
            // This function owns the listener and closes it after authentication.
            return Ok(stream);
        }
        ensure!(Instant::now() < deadline, "연결코드가 만료되었습니다.");
        sleep(Duration::from_millis(250)).await;
    }
    bail!("인증 실패가 반복되어 TCP 대기를 종료했습니다. 새 코드를 받아 다시 시도하세요.");
}

async fn verify_receiver(
    socket: TcpStream,
    tls: &TlsAcceptor,
    token: &[u8; 32],
    deadline: Instant,
) -> Result<TlsStream<TcpStream>> {
    // The file sender is the TLS server even when it opened the TCP connection.
    let mut stream = tls.accept(socket).await.map_err(|error| {
        anyhow::anyhow!(
            "TLS 1.3 연결에 실패했습니다. 상대 PC의 TCP 역할과 연결코드를 확인하세요. ({error})"
        )
    })?;
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(TCP_ALPN),
        "SwiftParcel TCP 프로토콜이 일치하지 않습니다."
    );
    let mut candidate = [0; 32];
    stream
        .read_exact(&mut candidate)
        .await
        .context("수신자 토큰을 받지 못했습니다.")?;
    ensure!(Instant::now() < deadline, "연결코드가 만료되었습니다.");
    if bool::from(candidate.ct_eq(token)) {
        return Ok(stream);
    }
    let _ = stream.write_all(&[AUTH_REJECTED]).await;
    let _ = stream.shutdown().await;
    bail!("수신자의 연결코드 인증에 실패했습니다. 새 코드를 발급하세요.");
}

async fn connect_socket(host: &str, port: u16) -> Result<TcpStream> {
    let addresses: Vec<_> = timeout(CONNECT, tokio::net::lookup_host((host, port)))
        .await
        .context("상대 주소를 확인하는 시간이 지났습니다.")?
        .map_err(|error| {
            anyhow::anyhow!("상대 주소를 확인할 수 없습니다. {}", socket_error(error))
        })?
        .collect();
    ensure!(!addresses.is_empty(), "상대 주소를 찾을 수 없습니다.");
    let socket = timeout(CONNECT, TcpStream::connect(addresses.as_slice()))
        .await
        .context("TCP 연결 시간이 지났습니다. 주소, 포트, 방화벽을 확인하세요.")?
        .map_err(|error| anyhow::anyhow!("TCP 연결 실패. {}", socket_error(error)))?;
    socket
        .set_nodelay(true)
        .context("TCP 소켓을 설정할 수 없습니다.")?;
    Ok(socket)
}

async fn verify_sender(
    socket: TcpStream,
    tls: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    // No SNI is sent. The public key from the code determines the expected peer.
    let name = ServerName::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
    let stream = timeout(HANDSHAKE, tls.connect(name, socket)).await
        .context("TLS 1.3 협상 시간이 지났습니다.")?
        .map_err(|error| {
            let invalid_key = error.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_)));
            if invalid_key {
                anyhow::anyhow!("송신자의 TLS 공개키가 연결코드와 일치하지 않습니다.")
            } else {
                anyhow::anyhow!("TLS 1.3 연결에 실패했습니다. 상대 PC의 TCP 역할과 연결코드를 확인하세요. ({error})")
            }
        })?;
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(TCP_ALPN),
        "SwiftParcel TCP 프로토콜이 일치하지 않습니다."
    );
    Ok(stream)
}

async fn prove_receiver(
    mut stream: tokio_rustls::client::TlsStream<TcpStream>,
    token: &[u8; 32],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let authenticated = timeout(HANDSHAKE, async {
        stream.write_all(token).await?;
        stream.flush().await?;
        read_byte(&mut stream).await
    })
    .await
    .context("연결코드 인증 시간이 지났습니다.")?
    .context("연결코드를 인증하는 중 TCP 연결이 종료되었습니다.")?;
    ensure!(
        authenticated == AUTH_OK,
        "연결코드 인증에 실패했습니다. 새 코드를 받으세요."
    );
    Ok(stream)
}

async fn receive(
    role: TcpRole,
    ticket: TcpTicket,
    target: ReceiveTarget,
    cancellation: &CancellationToken,
    committed: &AtomicBool,
    tx: &watch::Sender<Snapshot>,
) -> Result<End> {
    if let ReceiveTarget::Folder(path) = &target {
        let metadata = tokio::fs::metadata(path)
            .await
            .context("선택한 저장 폴더를 열 수 없습니다.")?;
        ensure!(metadata.is_dir(), "파일을 저장할 폴더를 선택하세요.");
    }
    let tls = client_tls(ticket.fingerprint)?;
    let mut stream = match role {
        TcpRole::Listen(port) => {
            let listener = bind_listener(port)?;
            let deadline = Instant::now() + ticket.remaining_lifetime();
            tx.send_modify(|s| s.phase = Phase::WaitingForPeer);
            accept_authenticated(listener, deadline, |socket| {
                let tls = &tls;
                let token = &ticket.token;
                async move { prove_receiver(verify_sender(socket, tls).await?, token).await }
            })
            .await?
        }
        TcpRole::Connect { address, port } => {
            let socket = connect_socket(&address, port).await?;
            prove_receiver(verify_sender(socket, &tls).await?, &ticket.token).await?
        }
    };
    tx.send_modify(|s| s.kind = ConnectionKind::TcpDirect);
    let offer = timeout(IO_TIMEOUT, read_offer(&mut stream))
        .await
        .context("파일 정보를 받는 시간이 지났습니다.")?
        .context("올바른 파일 정보를 받지 못했습니다.")?;
    tx.send_modify(|s| s.offer = Some(offer.clone()));
    let chosen = match target {
        ReceiveTarget::Folder(folder) => Some(folder.join(&offer.name)),
        ReceiveTarget::Prompt(choice) => {
            tx.send_modify(|s| s.phase = Phase::ChooseDestination);
            tokio::select! {
                _ = read_byte(&mut stream) => bail!("저장 위치를 선택하기 전에 TCP 연결이 종료되었거나 예상하지 않은 데이터를 받았습니다."),
                chosen = timeout(APPROVAL, choice) => chosen.context("저장 위치 선택 시간이 지났습니다.")?
                    .context("수신이 취소되었습니다.")?,
            }
        }
    };
    let Some(chosen) = chosen else {
        let _ = timeout(HANDSHAKE, async {
            stream.write_all(&[REJECT]).await?;
            stream.shutdown().await
        })
        .await;
        return Ok(End::Cancelled);
    };
    let mut destination = PendingFile::open(chosen, offer.size, tx)?;
    if cancellation.is_cancelled() {
        return Ok(End::Cancelled);
    }
    network_io(async {
        stream.write_all(&[APPROVE]).await?;
        stream.flush().await
    })
    .await?;
    receive_payload(&mut stream, &mut destination.file, offer.size, tx).await?;
    if cancellation.is_cancelled() {
        return Ok(End::Cancelled);
    }
    destination.publish(committed)?;
    let _ = timeout(HANDSHAKE, async {
        stream.write_all(&[SAVED]).await?;
        stream.shutdown().await
    })
    .await;
    Ok(End::Finished)
}
