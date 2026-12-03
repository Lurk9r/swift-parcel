use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const ALPN: &[u8] = b"swiftparcel/1";
pub(crate) const CODE_LIFETIME: Duration = Duration::from_secs(600);
pub(crate) const MAX_CODE: usize = 4096;
const PREFIX: &str = "SP1-";
const TCP_PREFIX: &str = "SPT1-";
const MAX_ADDRS: usize = 16;
const MAX_CONTROL: usize = 2048;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Direct,
    RelayAllowed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    id: EndpointId,
    pub(crate) token: [u8; 32],
    expires: u64,
    pub(crate) mode: Mode,
    ips: Vec<SocketAddr>,
    relay: Option<RelayUrl>,
}

impl Ticket {
    pub(crate) fn new(addr: EndpointAddr, token: [u8; 32], mode: Mode, lifetime: Duration) -> Self {
        let ips = addr
            .ip_addrs()
            .copied()
            .filter(valid_addr)
            .take(MAX_ADDRS)
            .collect();
        let relay = if mode == Mode::RelayAllowed {
            addr.relay_urls().next().cloned()
        } else {
            None
        };
        Self {
            id: addr.id,
            token,
            expires: now().saturating_add(lifetime.as_secs()),
            mode,
            ips,
            relay,
        }
    }

    pub(crate) fn encode(&self) -> Result<String> {
        let encoded = format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)
        );
        ensure!(encoded.len() <= MAX_CODE, "연결코드가 너무 깁니다.");
        Ok(encoded)
    }

    pub(crate) fn decode(value: &str) -> Result<Self> {
        let invalid = "올바른 SwiftParcel 연결코드를 붙여넣으세요.";
        let value = value.trim();
        ensure!(
            !value.starts_with(TCP_PREFIX),
            "TCP 연결코드입니다. TCP 직접 연결을 선택하세요."
        );
        ensure!(value.len() <= MAX_CODE, "{invalid}");
        let value = value.strip_prefix(PREFIX).context(invalid)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| anyhow::anyhow!("{invalid}"))?;
        let ticket: Self =
            serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("{invalid}"))?;
        ensure!(
            ticket.ips.len() <= MAX_ADDRS && ticket.ips.iter().all(valid_addr),
            "{invalid}"
        );
        ensure!(
            ticket.relay.is_none() || ticket.mode == Mode::RelayAllowed,
            "{invalid}"
        );
        ensure!(
            !ticket.ips.is_empty() || ticket.relay.is_some(),
            "연결 가능한 주소가 없습니다."
        );
        // The sender's monotonic deadline is authoritative. Allow a small clock difference here.
        ensure!(
            now() <= ticket.expires.saturating_add(60),
            "연결코드가 만료되었습니다."
        );
        Ok(ticket)
    }

    pub(crate) fn address(
        &self,
        relay_allowed: impl FnOnce(&RelayUrl) -> bool,
    ) -> Result<EndpointAddr> {
        let mut addr =
            EndpointAddr::from_parts(self.id, self.ips.iter().copied().map(TransportAddr::Ip));
        if let Some(relay) = &self.relay {
            ensure!(
                relay_allowed(relay),
                "이 버전에서 지원하지 않는 중계 서버입니다."
            );
            addr = addr.with_relay_url(relay.clone());
        }
        Ok(addr)
    }
}

pub(crate) struct TcpTicket {
    pub(crate) fingerprint: [u8; 32],
    pub(crate) token: [u8; 32],
    pub(crate) expires: u64,
}

impl TcpTicket {
    pub(crate) fn new(fingerprint: [u8; 32], token: [u8; 32], lifetime: Duration) -> Self {
        Self {
            fingerprint,
            token,
            expires: now().saturating_add(lifetime.as_secs()),
        }
    }

    pub(crate) fn encode(&self) -> String {
        let mut bytes = [0; 72];
        bytes[..32].copy_from_slice(&self.fingerprint);
        bytes[32..64].copy_from_slice(&self.token);
        bytes[64..].copy_from_slice(&self.expires.to_be_bytes());
        format!("{TCP_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(crate) fn remaining_lifetime(&self) -> Duration {
        // The remote sender still enforces its own monotonic deadline.
        let seconds = self.expires.saturating_add(60).saturating_sub(now());
        Duration::from_secs(seconds.min(CODE_LIFETIME.as_secs()))
    }

    pub(crate) fn decode(value: &str) -> Result<Self> {
        let value = value.trim();
        ensure!(
            !value.starts_with(PREFIX),
            "Iroh 연결코드입니다. TCP 직접 연결 선택을 해제하세요."
        );
        let invalid = "올바른 SwiftParcel TCP 연결코드를 붙여넣으세요.";
        let value = value.strip_prefix(TCP_PREFIX).context(invalid)?;
        ensure!(value.len() == 96, "{invalid}");
        let mut bytes = [0; 72];
        ensure!(
            URL_SAFE_NO_PAD.decode_slice(value, &mut bytes).ok() == Some(bytes.len()),
            "{invalid}"
        );
        let expires = u64::from_be_bytes(bytes[64..].try_into()?);
        // The sender enforces a monotonic deadline. Allow a small clock difference.
        ensure!(
            now() <= expires.saturating_add(60),
            "연결코드가 만료되었습니다."
        );
        Ok(Self {
            fingerprint: bytes[..32].try_into()?,
            token: bytes[32..64].try_into()?,
            expires,
        })
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn valid_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub name: String,
    pub size: u64,
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    let invalid = "Windows에 안전하게 저장할 수 없는 파일명입니다.";
    ensure!(
        !name.is_empty()
            && name.encode_utf16().count() <= 255
            && !name.ends_with([' ', '.'])
            && !name.chars().any(|ch| ch.is_control()
                || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
                    | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "{invalid}"
    );
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    {
        bail!("{invalid}");
    }
    Ok(())
}

pub(crate) async fn write_offer(
    stream: &mut (impl AsyncWrite + Unpin),
    offer: &Offer,
) -> Result<()> {
    let bytes = serde_json::to_vec(offer)?;
    ensure!(bytes.len() <= MAX_CONTROL, "파일 정보가 너무 깁니다.");
    stream
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub(crate) async fn read_offer(stream: &mut (impl AsyncRead + Unpin)) -> Result<Offer> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).await?;
    let length = usize::from(u16::from_be_bytes(length));
    ensure!(
        (1..=MAX_CONTROL).contains(&length),
        "잘못된 파일 정보 길이입니다."
    );
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    let offer: Offer = serde_json::from_slice(&bytes).context("잘못된 파일 정보입니다.")?;
    validate_name(&offer.name)?;
    Ok(offer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_names() {
        for name in [
            "",
            ".",
            "..",
            "../x",
            "..\\x",
            "C:\\x",
            "\\\\server\\x",
            "a:stream",
            "NUL.zip",
            "con .txt",
            "Lpt³.zip",
            "a.",
            "a ",
            "a\0.txt",
            "a\u{202e}txt",
        ] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        for name in [
            "사진.zip",
            "report 2026.txt",
            "archive.tar.gz",
            ".gitignore",
        ] {
            assert!(validate_name(name).is_ok(), "{name:?}");
        }
    }
}
