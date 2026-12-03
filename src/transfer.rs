use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use iroh::{
    Endpoint, RelayMode,
    endpoint::{
        Connection, PortmapperConfig, QuicTransportConfig, RecvStream, SendStream, VarInt, presets,
    },
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::Handle,
    sync::{oneshot, watch},
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::protocol::{ALPN, CODE_LIFETIME, Ticket, read_offer, validate_name, write_offer};
pub use crate::protocol::{Mode, Offer};
pub use tcp::{
    TcpRole, normalize_tcp_address, start_tcp_receive, start_tcp_receive_in_folder,
    start_tcp_receive_with_role, start_tcp_send, start_tcp_send_with_role,
};

mod tcp;

const HANDSHAKE: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_secs(25);
const APPROVAL: Duration = Duration::from_secs(180);
const IO_TIMEOUT: Duration = Duration::from_secs(35);
const SAMPLE: Duration = Duration::from_millis(160);
const PAUSE_FOR_DIRECT: Duration = Duration::from_secs(5);
const AUTH_ATTEMPTS: usize = 12;
const BUFFER: usize = 512 * 1024;
const WINDOW: u32 = 32 * 1024 * 1024;
const APPROVE: u8 = 1;
const SAVED: u8 = 2;
const AUTH_FAILED: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectionKind {
    Checking,
    Direct,
    Relay,
    TcpDirect,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Phase {
    Connecting,
    WaitingForPeer,
    WaitingToConnect,
    WaitingForApproval,
    ChooseDestination,
    Transferring,
    Verifying,
    Finished,
    Cancelled,
    Failed(String),
}

impl Phase {
    pub fn terminal(&self) -> bool {
        matches!(self, Self::Finished | Self::Cancelled | Self::Failed(_))
    }
}

#[derive(Clone)]
pub struct Snapshot {
    pub phase: Phase,
    pub kind: ConnectionKind,
    pub offer: Option<Offer>,
    pub code: Option<String>,
    pub bytes: u64,
    pub destination: Option<PathBuf>,
    pub current_speed: f64,
    pub average_speed: f64,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            phase: Phase::Connecting,
            kind: ConnectionKind::Checking,
            offer: None,
            code: None,
            bytes: 0,
            destination: None,
            current_speed: 0.,
            average_speed: 0.,
        }
    }
}

pub struct Session {
    pub updates: watch::Receiver<Snapshot>,
    cancel: CancellationToken,
    destination: Option<oneshot::Sender<Option<PathBuf>>>,
    connect: Option<oneshot::Sender<()>>,
}

impl Session {
    pub fn connect_now(&mut self) -> bool {
        self.connect.take().is_some_and(|tx| tx.send(()).is_ok())
    }

    pub fn can_connect(&self) -> bool {
        self.connect.as_ref().is_some_and(|tx| !tx.is_closed())
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn approve(&mut self, path: PathBuf) -> bool {
        self.destination
            .take()
            .is_some_and(|tx| tx.send(Some(path)).is_ok())
    }

    pub fn reject(&mut self) -> bool {
        self.destination
            .take()
            .is_some_and(|tx| tx.send(None).is_ok())
    }

    pub fn can_approve(&self) -> bool {
        self.destination.as_ref().is_some_and(|tx| !tx.is_closed())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub fn code_mode(code: &str) -> Result<Mode> {
    Ok(Ticket::decode(code)?.mode)
}

pub fn start_send(runtime: &Handle, source: PathBuf, mode: Mode) -> Session {
    launch(runtime, mode, Direction::Send(source), CODE_LIFETIME).0
}

pub fn start_receive(runtime: &Handle, code: &str, allow_relay: bool) -> Result<Session> {
    let ticket = Ticket::decode(code)?;
    ensure!(
        ticket.mode == Mode::Direct || allow_relay,
        "상대방이 만든 코드에는 중계 허용이 필요합니다."
    );
    let relay_map = iroh::endpoint::default_relay_mode().relay_map();
    let addr = ticket.address(|url| relay_map.contains(url))?;
    let (tx, rx) = oneshot::channel();
    let mut session = launch(
        runtime,
        ticket.mode,
        Direction::Receive {
            addr,
            token: ticket.token,
            destination: rx,
        },
        CODE_LIFETIME,
    )
    .0;
    session.destination = Some(tx);
    Ok(session)
}

enum Direction {
    Send(PathBuf),
    Receive {
        addr: iroh::EndpointAddr,
        token: [u8; 32],
        destination: oneshot::Receiver<Option<PathBuf>>,
    },
}

struct ReceiveControl {
    destination: oneshot::Receiver<Option<PathBuf>>,
    cancellation: CancellationToken,
}

#[derive(Debug, PartialEq, Eq)]
enum End {
    Finished,
    Cancelled,
}

fn launch(
    runtime: &Handle,
    mode: Mode,
    direction: Direction,
    lifetime: Duration,
) -> (Session, tokio::task::JoinHandle<()>) {
    launch_session(runtime, move |tx, stop| async move {
        let sender = matches!(direction, Direction::Send(_));
        tokio::select! {
            _ = stop.cancelled() => Ok(End::Cancelled),
            result = bind(mode, sender) => match result {
                Ok(endpoint) => {
                    let committed = AtomicBool::new(false);
                    let result = tokio::select! {
                        biased;
                        result = async {
                            match direction {
                                Direction::Send(source) => send(&endpoint, source, mode, lifetime, &tx).await,
                                Direction::Receive { addr, token, destination } => {
                                    let control = ReceiveControl { destination, cancellation: stop.clone() };
                                    receive(&endpoint, addr, token, mode, control, &committed, &tx).await
                                },
                            }
                        } => result,
                        _ = stop.cancelled() => Ok(if committed.load(Ordering::Relaxed) { End::Finished } else { End::Cancelled }),
                    };
                    endpoint.close().await;
                    result
                }
                Err(err) => Err(err),
            },
        }
    })
}

fn launch_session<F>(
    runtime: &Handle,
    work: impl FnOnce(watch::Sender<Snapshot>, CancellationToken) -> F,
) -> (Session, tokio::task::JoinHandle<()>)
where
    F: Future<Output = Result<End>> + Send + 'static,
{
    let (tx, updates) = watch::channel(Snapshot::default());
    let cancel = CancellationToken::new();
    let work = work(tx.clone(), cancel.clone());
    let task = runtime.spawn(async move {
        let result = work.await;
        tx.send_modify(|s| {
            s.code = None;
            s.current_speed = 0.;
            s.phase = match result {
                Ok(End::Finished) => Phase::Finished,
                Ok(End::Cancelled) => Phase::Cancelled,
                Err(err) => Phase::Failed(err.to_string()),
            };
        });
    });
    (
        Session {
            updates,
            cancel,
            destination: None,
            connect: None,
        },
        task,
    )
}

async fn bind(mode: Mode, sender: bool) -> Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(sender)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(WINDOW))
        .receive_window(VarInt::from_u32(WINDOW))
        .send_window(u64::from(WINDOW))
        .keep_alive_interval(Duration::from_secs(5))
        .max_idle_timeout(Some(VarInt::from_u32(20_000).into()))
        .build();
    let relay_mode = match mode {
        Mode::Direct => RelayMode::Disabled,
        Mode::RelayAllowed => RelayMode::Default,
    };
    Endpoint::builder(presets::Minimal)
        .relay_mode(relay_mode)
        .portmapper_config(PortmapperConfig::Disabled)
        .alpns(if sender { vec![ALPN.to_vec()] } else { vec![] })
        .transport_config(transport)
        .bind()
        .await
        .context("네트워크를 열 수 없습니다.")
}

async fn source_file(path: &Path) -> Result<(File, Offer)> {
    let name = file_name(path)?.to_owned();
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    let file = options
        .open(path)
        .await
        .context("보낼 파일을 열 수 없습니다. 다른 프로그램에서 사용 중인지 확인하세요.")?;
    let metadata = file
        .metadata()
        .await
        .context("보낼 파일 정보를 읽을 수 없습니다.")?;
    ensure!(metadata.is_file(), "보낼 일반 파일을 선택하세요.");
    Ok((
        file,
        Offer {
            name,
            size: metadata.len(),
        },
    ))
}

fn file_name(path: &Path) -> Result<&str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("올바른 Windows 파일명을 선택하세요.")?;
    validate_name(name)?;
    Ok(name)
}

async fn send(
    endpoint: &Endpoint,
    source: PathBuf,
    mode: Mode,
    lifetime: Duration,
    tx: &watch::Sender<Snapshot>,
) -> Result<End> {
    let (mut file, offer) = source_file(&source).await?;
    tx.send_modify(|s| s.offer = Some(offer.clone()));
    if mode == Mode::RelayAllowed {
        timeout(Duration::from_secs(10), endpoint.online()).await
            .context("공용 중계 서버에 연결할 수 없습니다. 네트워크를 확인하거나 직접 연결만으로 시도하세요.")?;
    }
    let token = random_token()?;
    let mut addr = endpoint.addr();
    if addr.addrs.is_empty() {
        // Offline machines can still run a local transfer over the bound IPv4 socket.
        if let Some(bound) = endpoint
            .bound_sockets()
            .into_iter()
            .find(std::net::SocketAddr::is_ipv4)
        {
            addr = addr.with_ip_addr(([127, 0, 0, 1], bound.port()).into());
        }
    }
    let code = Ticket::new(addr, token, mode, lifetime).encode()?;
    let deadline = Instant::now() + lifetime;
    tx.send_modify(|s| {
        s.phase = Phase::WaitingForPeer;
        s.code = Some(code);
    });
    let (connection, mut writer, mut reader) = authenticate(endpoint, &token, deadline).await?;
    endpoint.set_alpns(vec![]);
    tx.send_modify(|s| {
        s.code = None;
        s.phase = Phase::WaitingForApproval;
    });

    with_path(&connection, tx, async {
        wait_for_path(&connection, mode).await?;
        network_io(write_offer(&mut writer, &offer)).await?;
        timeout(APPROVAL, read_byte(&mut reader))
            .await
            .context("수신 승인 시간이 지났습니다.")?
            .context("상대방이 수신을 취소했거나 연결이 끊겼습니다.")?
            .eq(&APPROVE)
            .then_some(())
            .context("잘못된 수신 승인 응답입니다.")?;
        send_payload(&mut file, &mut writer, offer.size, tx).await?;
        writer
            .finish()
            .context("전송 스트림을 완료할 수 없습니다.")?;
        tx.send_modify(|s| {
            s.phase = Phase::Verifying;
            s.current_speed = 0.;
        });
        let result = timeout(Duration::from_secs(120), read_byte(&mut reader))
            .await
            .context("수신 측의 저장 확인 시간이 지났습니다.")?
            .context("수신 측에서 저장을 확인하지 못했습니다.")?;
        ensure!(
            result == SAVED,
            "수신 측의 저장 확인 응답이 잘못되었습니다."
        );
        network_io(reader.read_to_end(0)).await?;
        Ok(End::Finished)
    })
    .await
}

fn random_token() -> Result<[u8; 32]> {
    let mut token = [0; 32];
    getrandom::fill(&mut token)
        .map_err(|_| anyhow::anyhow!("안전한 연결코드를 생성할 수 없습니다."))?;
    Ok(token)
}

async fn authenticate(
    endpoint: &Endpoint,
    token: &[u8; 32],
    deadline: Instant,
) -> Result<(Connection, SendStream, RecvStream)> {
    for _ in 0..AUTH_ATTEMPTS {
        let incoming = timeout_at(deadline, endpoint.accept())
            .await
            .context("연결코드가 만료되었습니다.")?
            .context("수신 연결 대기가 종료되었습니다.")?;
        let attempt = async {
            let conn = incoming.await?;
            let (writer, mut reader) = conn.accept_bi().await?;
            let mut candidate = [0; 32];
            reader.read_exact(&mut candidate).await?;
            if !bool::from(candidate.ct_eq(token)) {
                conn.close(VarInt::from_u32(AUTH_FAILED), b"");
                bail!("Authentication failed");
            }
            Ok::<_, anyhow::Error>((conn, writer, reader))
        };
        if let Ok(Ok(peer)) = timeout_at(deadline.min(Instant::now() + HANDSHAKE), attempt).await {
            ensure!(Instant::now() < deadline, "연결코드가 만료되었습니다.");
            return Ok(peer);
        }
        ensure!(Instant::now() < deadline, "연결코드가 만료되었습니다.");
        sleep(Duration::from_millis(250)).await;
    }
    bail!("인증 실패가 반복되어 코드를 폐기했습니다. 새 코드를 생성하세요.");
}

async fn receive(
    endpoint: &Endpoint,
    addr: iroh::EndpointAddr,
    token: [u8; 32],
    mode: Mode,
    control: ReceiveControl,
    committed: &AtomicBool,
    tx: &watch::Sender<Snapshot>,
) -> Result<End> {
    let connection = timeout(CONNECT, endpoint.connect(addr, ALPN))
        .await
        .context("연결 시간이 지났습니다. 송신 프로그램과 코드가 활성 상태인지 확인하세요.")?
        .context("송신자에게 연결할 수 없습니다. 코드 또는 네트워크를 확인하세요.")?;
    let (mut writer, mut reader) = network_io(connection.open_bi()).await?;
    network_io(writer.write_all(&token)).await?;
    with_path(&connection, tx, async {
        let offer = timeout(IO_TIMEOUT, read_offer(&mut reader)).await.context("파일 정보를 받지 못했습니다.")?
            .context("코드가 거부되었거나 올바른 파일 정보를 받지 못했습니다.")?;
        wait_for_path(&connection, mode).await?;
        tx.send_modify(|s| { s.offer = Some(offer.clone()); s.phase = Phase::ChooseDestination; s.kind = path_kind(&connection); });
        let chosen = tokio::select! {
            _ = connection.closed() => bail!("저장 위치를 선택하기 전에 연결이 종료되었습니다."),
            chosen = timeout(APPROVAL, control.destination) => chosen.context("저장 위치 선택 시간이 지났습니다.")?
                .context("수신이 취소되었습니다.")?,
        };
        let Some(chosen) = chosen else { return Ok(End::Cancelled); };
        let mut destination = PendingFile::open(chosen, offer.size, tx)?;
        network_io(writer.write_all(&[APPROVE])).await?;
        receive_payload(&mut reader, &mut destination.file, offer.size, tx).await?;
        if control.cancellation.is_cancelled() { return Ok(End::Cancelled); }
        destination.publish(committed)?;
        let _ = timeout(HANDSHAKE, async {
            writer.write_all(&[SAVED]).await?;
            writer.finish()?;
            writer.stopped().await?;
            Ok::<_, anyhow::Error>(())
        }).await;
        Ok(End::Finished)
    }).await
}

#[cfg(test)]
mod tests;

struct PendingFile {
    file: File,
    part: tempfile::NamedTempFile,
    target: PathBuf,
}

impl PendingFile {
    fn open(chosen: PathBuf, size: u64, tx: &watch::Sender<Snapshot>) -> Result<Self> {
        let (target, part) = prepare_destination(&chosen, size)?;
        let file = File::from_std(part.reopen().context("임시 파일을 열 수 없습니다.")?);
        tx.send_modify(|s| s.destination = Some(chosen));
        Ok(Self { file, part, target })
    }

    fn publish(self, committed: &AtomicBool) -> Result<()> {
        drop(self.file);
        self.part
            .persist_noclobber(&self.target)
            .map_err(|err| destination_error(err.error))?;
        // Saving is final locally even if the sender disconnects before seeing the receipt.
        committed.store(true, Ordering::Relaxed);
        Ok(())
    }
}

fn prepare_destination(chosen: &Path, size: u64) -> Result<(PathBuf, tempfile::NamedTempFile)> {
    let name = file_name(chosen)?;
    let parent = chosen
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("파일을 저장할 폴더를 선택하세요.")?
        .canonicalize()
        .context("저장 폴더를 열 수 없습니다.")?;
    let target = parent.join(name);
    match target.symlink_metadata() {
        Ok(_) => bail!("같은 이름의 파일이 이미 있습니다. 다른 이름으로 시도하세요."),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
        Err(err) => return Err(destination_error(err)),
    }
    check_space(available_space(&parent)?, size)?;
    let part = tempfile::Builder::new()
        .prefix(".swiftparcel-")
        .suffix(".part")
        .tempfile_in(parent)
        .map_err(destination_error)?;
    Ok((target, part))
}

fn check_space(available: u64, size: u64) -> Result<()> {
    ensure!(
        available >= size,
        "저장공간이 부족합니다. 공간을 확보하거나 다른 드라이브를 선택하세요."
    );
    Ok(())
}

#[cfg(windows)]
fn available_space(parent: &Path) -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let path: Vec<_> = parent.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    ensure!(ok != 0, "저장 드라이브의 남은 공간을 확인할 수 없습니다.");
    Ok(free)
}

#[cfg(not(windows))]
fn available_space(_parent: &Path) -> Result<u64> {
    Ok(u64::MAX)
}

fn destination_error(err: std::io::Error) -> anyhow::Error {
    match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            anyhow::anyhow!("같은 이름의 파일이 이미 있습니다. 다른 이름으로 시도하세요.")
        }
        std::io::ErrorKind::StorageFull => anyhow::anyhow!("저장공간이 부족합니다."),
        _ => anyhow::anyhow!("파일을 저장할 수 없습니다. 폴더 권한과 디스크 상태를 확인하세요."),
    }
}

async fn send_payload(
    file: &mut File,
    writer: &mut (impl AsyncWrite + Unpin),
    total: u64,
    tx: &watch::Sender<Snapshot>,
) -> Result<()> {
    let mut progress = Progress::new(tx);
    let mut hash = Sha256::new();
    let mut buffer = vec![0; BUFFER];
    while progress.bytes < total {
        let limit = (total - progress.bytes).min(BUFFER as u64) as usize;
        let count = file
            .read(&mut buffer[..limit])
            .await
            .context("보낼 파일을 읽을 수 없습니다.")?;
        ensure!(count > 0, "전송 중 원본 파일 크기가 바뀌었습니다.");
        let data = &buffer[..count];
        hash.update(data);
        network_io(writer.write_all(data)).await?;
        progress.advance(count, total);
    }
    network_io(writer.write_all(&hash.finalize())).await?;
    Ok(())
}

async fn receive_payload(
    reader: &mut (impl AsyncRead + Unpin),
    file: &mut File,
    total: u64,
    tx: &watch::Sender<Snapshot>,
) -> Result<()> {
    let mut progress = Progress::new(tx);
    let mut hash = Sha256::new();
    let mut buffer = vec![0; BUFFER];
    while progress.bytes < total {
        let limit = (total - progress.bytes).min(BUFFER as u64) as usize;
        let data = &mut buffer[..limit];
        network_io(reader.read_exact(data)).await?;
        file.write_all(data).await.map_err(destination_error)?;
        hash.update(data);
        progress.advance(limit, total);
    }
    tx.send_modify(|s| {
        s.phase = Phase::Verifying;
        s.current_speed = 0.;
    });
    let mut expected = [0; 32];
    network_io(reader.read_exact(&mut expected)).await?;
    ensure!(
        hash.finalize().as_slice() == expected,
        "파일 무결성 검증에 실패했습니다."
    );
    check_stream_end(reader).await?;
    file.flush().await.map_err(destination_error)?;
    file.sync_all().await.map_err(destination_error)?;
    Ok(())
}

async fn check_stream_end(reader: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    ensure!(
        network_io(reader.read(&mut [0])).await? == 0,
        "전송 스트림에 예상하지 않은 추가 데이터가 있습니다."
    );
    Ok(())
}

async fn read_byte(reader: &mut (impl AsyncRead + Unpin)) -> Result<u8> {
    let mut value = [0];
    reader.read_exact(&mut value).await?;
    Ok(value[0])
}

async fn network_io<T, E>(work: impl Future<Output = Result<T, E>>) -> Result<T> {
    timeout(IO_TIMEOUT, work)
        .await
        .context("네트워크 응답 시간이 지났습니다.")?
        .map_err(|_| anyhow::anyhow!("연결이 끊겼거나 올바르지 않은 데이터를 받았습니다."))
}

fn path_kind(connection: &Connection) -> ConnectionKind {
    connection
        .paths()
        .iter()
        .find(|path| path.is_selected())
        .map_or(ConnectionKind::Checking, |path| {
            if path.is_ip() {
                ConnectionKind::Direct
            } else if path.is_relay() {
                ConnectionKind::Relay
            } else {
                ConnectionKind::Checking
            }
        })
}

async fn wait_for_path(connection: &Connection, mode: Mode) -> Result<()> {
    let direct = async {
        while path_kind(connection) != ConnectionKind::Direct {
            tokio::select! {
                _ = connection.closed() => bail!("전송 경로 확인 중 연결이 끊겼습니다."),
                _ = sleep(Duration::from_millis(100)) => (),
            }
        }
        Ok(())
    };
    match timeout(PAUSE_FOR_DIRECT, direct).await {
        Ok(result) => result,
        Err(_) if mode == Mode::RelayAllowed && path_kind(connection) == ConnectionKind::Relay => {
            Ok(())
        }
        Err(_) => bail!("파일을 전송할 연결 경로를 확보하지 못했습니다."),
    }
}

async fn with_path<T>(
    connection: &Connection,
    tx: &watch::Sender<Snapshot>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let monitor = async {
        let mut ticker = tokio::time::interval(SAMPLE);
        loop {
            ticker.tick().await;
            let kind = path_kind(connection);
            tx.send_if_modified(|s| {
                if s.kind == kind {
                    return false;
                }
                s.kind = kind;
                true
            });
        }
    };
    tokio::select! { result = work => result, () = monitor => unreachable!() }
}

struct Progress<'a> {
    tx: &'a watch::Sender<Snapshot>,
    bytes: u64,
    start: Instant,
    sample_time: Instant,
    sample_bytes: u64,
}

impl<'a> Progress<'a> {
    fn new(tx: &'a watch::Sender<Snapshot>) -> Self {
        tx.send_modify(|s| s.phase = Phase::Transferring);
        let now = Instant::now();
        Self {
            tx,
            bytes: 0,
            start: now,
            sample_time: now,
            sample_bytes: 0,
        }
    }

    fn advance(&mut self, count: usize, total: u64) {
        self.bytes += count as u64;
        let now = Instant::now();
        let elapsed = now - self.sample_time;
        if elapsed >= SAMPLE || self.bytes == total {
            let rate = (self.bytes - self.sample_bytes) as f64 / elapsed.as_secs_f64().max(0.001);
            let average = self.bytes as f64 / (now - self.start).as_secs_f64().max(0.001);
            self.tx.send_modify(|s| {
                s.bytes = self.bytes;
                s.current_speed = rate;
                s.average_speed = average;
            });
            self.sample_time = now;
            self.sample_bytes = self.bytes;
        }
    }
}
