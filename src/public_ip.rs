use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result, ensure};
use iroh::tls::{CaTlsConfig, default_provider};
use reqwest::{Client, redirect::Policy};

const IPV4_URL: &str = "https://api.ipify.org/";
const ANY_IP_URL: &str = "https://api64.ipify.org/";
const MAX_RESPONSE: usize = 64;

pub(crate) async fn lookup() -> Result<IpAddr> {
    let tls = CaTlsConfig::default()
        .client_config(default_provider())
        .context("외부 IP 조회용 HTTPS를 초기화할 수 없습니다.")?;
    let client = Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(4))
        .build()
        .context("외부 IP 조회를 준비할 수 없습니다.")?;

    // Prefer IPv4 for typical router port forwarding. The second endpoint also works on IPv6.
    if let Ok(ip) = fetch(&client, IPV4_URL).await {
        return Ok(ip);
    }
    fetch(&client, ANY_IP_URL).await
}

async fn fetch(client: &Client, url: &str) -> Result<IpAddr> {
    let mut response = client
        .get(url)
        .send()
        .await
        .context("외부 IP를 조회하지 못했습니다. 인터넷 연결을 확인하세요.")?;
    ensure!(
        response.status().is_success(),
        "외부 IP 조회 서비스가 오류를 반환했습니다. (HTTP {})",
        response.status().as_u16()
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("외부 IP 응답을 읽을 수 없습니다.")?
    {
        ensure!(
            chunk.len() <= MAX_RESPONSE - body.len(),
            "외부 IP 응답이 너무 깁니다."
        );
        body.extend_from_slice(&chunk);
    }
    let invalid = "외부 IP 조회 서비스가 올바른 IP 주소를 반환하지 않았습니다.";
    std::str::from_utf8(&body)
        .context(invalid)?
        .trim()
        .parse()
        .context(invalid)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    #[ignore = "queries a public HTTPS service"]
    async fn external_ip_lookup() {
        super::lookup().await.unwrap();
    }
}
