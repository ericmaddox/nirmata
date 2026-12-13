//! Defensive boundary integration tests for `nirmata-egress`.
//!
//! Covers:
//! 1. Allowlist validation (wildcards `*.example.com`, `*`, and userinfo `allowed.com@other.com`).
//! 2. `Host` header mismatch enforcement on both HTTP forward and `CONNECT` requests.
//! 3. Duplicate `Host` header rejection on HTTP, `CONNECT`, and `EgressClient`.
//! 4. Link-local / cloud-metadata IP (`169.254.169.254`) blocking across allowlist, proxy, and client.
//! 5. Host-scoped `SecretVault` header isolation between two distinct allowlisted hosts.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use nirmata_egress::{
    is_blocked_link_local_or_metadata_ip, EgressError, EgressProxy, HostAllowlist, SecretRule,
    SecretVault,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Spawns a local loopback HTTP server that echoes back the received headers as JSON.
async fn spawn_echo_http_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if find_subsequence(&buf, b"\r\n\r\n").is_some() {
                        break;
                    }
                }

                let head_end = find_subsequence(&buf, b"\r\n\r\n").unwrap();
                let head = std::str::from_utf8(&buf[..head_end]).unwrap();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut headers_map: HashMap<String, String> = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                let body = serde_json::json!({
                    "request_line": req_line,
                    "headers": headers_map,
                })
                .to_string();

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });

    (addr, handle)
}

/// Sends a raw HTTP/1.1 request to `addr` and reads the entire response until EOF.
async fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    String::from_utf8(resp).unwrap()
}

// ---------------------------------------------------------------------------
// 1. Allowlist wildcard & userinfo rejection tests
// ---------------------------------------------------------------------------

#[test]
fn allowlist_and_vault_reject_wildcards() {
    let wildcard_entries = ["*", "*.example.com", "api.*.com", "example.c?m", "*.localhost"];

    for entry in wildcard_entries {
        let err = HostAllowlist::new(&[entry.to_string()]).unwrap_err();
        assert!(
            matches!(err, EgressError::InvalidAllowlistEntry(_)),
            "expected InvalidAllowlistEntry for wildcard '{entry}', got {err:?}"
        );

        let mut vault = SecretVault::new();
        let verr = vault
            .insert(
                "secret",
                SecretRule::new("Authorization", "Bearer tok", vec![entry.to_string()]),
            )
            .unwrap_err();
        assert!(
            matches!(verr, EgressError::InvalidSecretRule(_)),
            "expected InvalidSecretRule for wildcard host '{entry}', got {verr:?}"
        );
    }
}

#[tokio::test]
async fn rejects_userinfo_strings_in_allowlist_client_and_proxy() {
    let userinfo_hosts = ["allowed.com@other.com", "user:pass@allowed.com", "@allowed.com"];

    for entry in userinfo_hosts {
        let err = HostAllowlist::new(&[entry.to_string()]).unwrap_err();
        assert!(
            matches!(err, EgressError::InvalidAllowlistEntry(_)),
            "expected InvalidAllowlistEntry for userinfo '{entry}', got {err:?}"
        );
    }

    let (target_addr, target_handle) = spawn_echo_http_server().await;
    let allowlist = HostAllowlist::new(&[
        "allowed.com".to_string(),
        format!("127.0.0.1:{}", target_addr.port()),
    ])
    .unwrap();

    assert!(!allowlist.is_allowed("allowed.com@other.com", Some(80)));
    assert!(!allowlist.is_allowed("allowed.com@127.0.0.1", Some(target_addr.port())));

    let proxy = EgressProxy::start(allowlist, SecretVault::new())
        .await
        .unwrap();
    let client = proxy.client().unwrap();

    // EgressClient must reject URL with userinfo.
    let client_err = client
        .fetch("GET", "http://allowed.com@other.com/exfil", &[], None)
        .await
        .unwrap_err();
    assert!(
        matches!(client_err, EgressError::InvalidUrl(_)),
        "expected InvalidUrl for userinfo URL, got {client_err:?}"
    );

    // EgressProxy HTTP forward must reject URL with userinfo even when both sides are allowlisted.
    let http_req = format!(
        "GET http://allowed.com@127.0.0.1:{}/exfil HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        target_addr.port(),
        target_addr.port()
    );
    let http_resp = send_raw_http(proxy.local_addr(), &http_req).await;
    assert!(
        http_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected 400 Bad Request for userinfo HTTP target, got: {http_resp}"
    );
    let (_, body) = http_resp.split_once("\r\n\r\n").unwrap();
    let json: Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["error"], "invalid_target_url");

    // EgressProxy CONNECT must reject authority with userinfo.
    let connect_req = format!(
        "CONNECT allowed.com@127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        target_addr.port(),
        target_addr.port()
    );
    let connect_resp = send_raw_http(proxy.local_addr(), &connect_req).await;
    assert!(
        connect_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected 400 Bad Request for userinfo CONNECT target, got: {connect_resp}"
    );

    target_handle.abort();
}

// ---------------------------------------------------------------------------
// 2. Host header mismatch on HTTP and CONNECT
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_host_header_mismatch_on_http_connect_and_client() {
    let (target_addr, target_handle) = spawn_echo_http_server().await;
    let port = target_addr.port();
    let wrong_port = if port == u16::MAX { port - 1 } else { port + 1 };

    let allowlist = HostAllowlist::new(&[
        format!("127.0.0.1:{port}"),
        "docs.rs".to_string(),
    ])
    .unwrap();
    let proxy = EgressProxy::start(allowlist, SecretVault::new())
        .await
        .unwrap();
    let client = proxy.client().unwrap();

    // HTTP: mismatched Host hostname
    let http_host_mismatch = format!(
        "GET http://127.0.0.1:{port}/path HTTP/1.1\r\nHost: docs.rs\r\n\r\n"
    );
    let resp = send_raw_http(proxy.local_addr(), &http_host_mismatch).await;
    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for HTTP Host mismatch, got: {resp}"
    );
    let (_, body) = resp.split_once("\r\n\r\n").unwrap();
    let json: Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["error"], "host_header_mismatch");

    // HTTP: mismatched Host port
    let http_port_mismatch = format!(
        "GET http://127.0.0.1:{port}/path HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n\r\n"
    );
    let resp2 = send_raw_http(proxy.local_addr(), &http_port_mismatch).await;
    assert!(
        resp2.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for HTTP Host port mismatch, got: {resp2}"
    );
    let (_, body2) = resp2.split_once("\r\n\r\n").unwrap();
    let json2: Value = serde_json::from_str(body2).unwrap();
    assert_eq!(json2["error"], "host_header_mismatch");

    // CONNECT: mismatched Host hostname
    let connect_host_mismatch = format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: docs.rs:443\r\n\r\n"
    );
    let resp3 = send_raw_http(proxy.local_addr(), &connect_host_mismatch).await;
    assert!(
        resp3.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for CONNECT Host mismatch, got: {resp3}"
    );
    let (_, body3) = resp3.split_once("\r\n\r\n").unwrap();
    let json3: Value = serde_json::from_str(body3).unwrap();
    assert_eq!(json3["error"], "host_header_mismatch");

    // CONNECT: mismatched Host port
    let connect_port_mismatch = format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n\r\n"
    );
    let resp4 = send_raw_http(proxy.local_addr(), &connect_port_mismatch).await;
    assert!(
        resp4.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for CONNECT Host port mismatch, got: {resp4}"
    );
    let (_, body4) = resp4.split_once("\r\n\r\n").unwrap();
    let json4: Value = serde_json::from_str(body4).unwrap();
    assert_eq!(json4["error"], "host_header_mismatch");

    // EgressClient: mismatched Host header
    let err = client
        .fetch(
            "GET",
            &format!("http://127.0.0.1:{port}/path"),
            &[("Host".to_string(), "docs.rs".to_string())],
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, EgressError::HostHeaderMismatch { .. }),
        "expected HostHeaderMismatch from EgressClient, got {err:?}"
    );

    target_handle.abort();
}

// ---------------------------------------------------------------------------
// 3. Duplicate Host headers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_duplicate_host_headers_on_http_connect_and_client() {
    let (target_addr, target_handle) = spawn_echo_http_server().await;
    let port = target_addr.port();

    let allowlist = HostAllowlist::new(&[format!("127.0.0.1:{port}")]).unwrap();
    let proxy = EgressProxy::start(allowlist, SecretVault::new())
        .await
        .unwrap();
    let client = proxy.client().unwrap();

    // HTTP with two identical Host headers
    let dup_http_same = format!(
        "GET http://127.0.0.1:{port}/dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    let resp1 = send_raw_http(proxy.local_addr(), &dup_http_same).await;
    assert!(
        resp1.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for duplicate HTTP Host headers, got: {resp1}"
    );
    let (_, body1) = resp1.split_once("\r\n\r\n").unwrap();
    let json1: Value = serde_json::from_str(body1).unwrap();
    assert_eq!(json1["error"], "host_header_mismatch");

    // HTTP with two differing Host headers (different casing on header name)
    let dup_http_diff = format!(
        "GET http://127.0.0.1:{port}/dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nhost: evil.example.com\r\n\r\n"
    );
    let resp2 = send_raw_http(proxy.local_addr(), &dup_http_diff).await;
    assert!(
        resp2.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for conflicting duplicate HTTP Host headers, got: {resp2}"
    );

    // CONNECT with duplicate Host headers
    let dup_connect = format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    let resp3 = send_raw_http(proxy.local_addr(), &dup_connect).await;
    assert!(
        resp3.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for duplicate CONNECT Host headers, got: {resp3}"
    );

    // EgressClient with duplicate Host headers
    let err = client
        .fetch(
            "GET",
            &format!("http://127.0.0.1:{port}/dup"),
            &[
                ("Host".to_string(), format!("127.0.0.1:{port}")),
                ("host".to_string(), format!("127.0.0.1:{port}")),
            ],
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, EgressError::InvalidRequest(_)),
        "expected InvalidRequest for duplicate Host headers in EgressClient, got {err:?}"
    );

    target_handle.abort();
}

// ---------------------------------------------------------------------------
// 4. Link-local metadata IP 169.254.169.254
// ---------------------------------------------------------------------------

#[tokio::test]
async fn blocks_link_local_cloud_metadata_ip_everywhere() {
    let metadata_v4: IpAddr = "169.254.169.254".parse().unwrap();
    let metadata_mapped_v6: IpAddr = "::ffff:169.254.169.254".parse().unwrap();

    assert!(is_blocked_link_local_or_metadata_ip(metadata_v4));
    assert!(is_blocked_link_local_or_metadata_ip(metadata_mapped_v6));

    let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();
    assert!(!allowlist.is_allowed("169.254.169.254", Some(80)));
    assert!(!allowlist.is_allowed("::ffff:169.254.169.254", Some(80)));
    assert!(!allowlist.is_resolved_ip_allowed(metadata_v4, Some(80)));
    assert!(!allowlist.is_resolved_ip_allowed(metadata_mapped_v6, Some(80)));

    let proxy = EgressProxy::start(allowlist, SecretVault::new())
        .await
        .unwrap();
    let client = proxy.client().unwrap();

    // Proxy HTTP forward to metadata IP -> 403
    let http_req =
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n";
    let http_resp = send_raw_http(proxy.local_addr(), http_req).await;
    assert!(
        http_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for metadata IP HTTP request, got: {http_resp}"
    );
    let (_, body) = http_resp.split_once("\r\n\r\n").unwrap();
    let json: Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["error"], "egress_denied");

    // Proxy CONNECT to metadata IP -> 403
    let connect_req = "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n";
    let connect_resp = send_raw_http(proxy.local_addr(), connect_req).await;
    assert!(
        connect_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for metadata IP CONNECT request, got: {connect_resp}"
    );

    // EgressClient to metadata IP -> HostDenied
    let err = client
        .fetch("GET", "http://169.254.169.254/latest/meta-data/", &[], None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EgressError::HostDenied { .. }),
        "expected HostDenied for metadata IP in EgressClient, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. Host-scoped vault header isolation across allowlisted hosts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_scoped_vault_headers_never_leak_to_other_allowlisted_host() {
    let (target_addr, target_handle) = spawn_echo_http_server().await;
    let port = target_addr.port();

    // Allowlist TWO distinct hosts pointing to our loopback echo server.
    let allowlist = HostAllowlist::new(&[
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
    ])
    .unwrap();

    let mut vault = SecretVault::new();
    vault
        .insert(
            "localhost_secret",
            SecretRule::new(
                "Authorization",
                "Bearer localhost-only-secret-token",
                vec!["localhost".to_string()],
            ),
        )
        .unwrap();
    vault
        .insert(
            "ip_secret",
            SecretRule::new(
                "X-Ip-Token",
                "ip-only-secret-value",
                vec!["127.0.0.1".to_string()],
            ),
        )
        .unwrap();

    // Direct vault lookup checks.
    assert_eq!(
        vault.headers_for_host("localhost"),
        vec![(
            "Authorization".to_string(),
            "Bearer localhost-only-secret-token".to_string()
        )]
    );
    assert_eq!(
        vault.headers_for_host("127.0.0.1"),
        vec![(
            "X-Ip-Token".to_string(),
            "ip-only-secret-value".to_string()
        )]
    );
    assert!(vault.headers_for_host("sub.localhost").is_empty());

    let proxy = EgressProxy::start(allowlist, vault).await.unwrap();
    let client = proxy.client().unwrap();

    // 1. Via EgressProxy: request to 127.0.0.1 receives X-Ip-Token, NEVER Authorization.
    let req_ip = format!(
        "GET http://127.0.0.1:{port}/proxy-check HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    let resp_ip = send_raw_http(proxy.local_addr(), &req_ip).await;
    assert!(resp_ip.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp_ip}");
    let (_, body_ip) = resp_ip.split_once("\r\n\r\n").unwrap();
    let json_ip: Value = serde_json::from_str(body_ip).unwrap();
    assert_eq!(json_ip["headers"]["x-ip-token"], "ip-only-secret-value");
    assert!(
        json_ip["headers"].get("authorization").is_none(),
        "localhost secret leaked to 127.0.0.1 via proxy: {json_ip}"
    );

    // 2. Via EgressProxy: request to localhost receives Authorization, NEVER X-Ip-Token.
    let req_lh = format!(
        "GET http://localhost:{port}/proxy-check HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    );
    let resp_lh = send_raw_http(proxy.local_addr(), &req_lh).await;
    assert!(resp_lh.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp_lh}");
    let (_, body_lh) = resp_lh.split_once("\r\n\r\n").unwrap();
    let json_lh: Value = serde_json::from_str(body_lh).unwrap();
    assert_eq!(
        json_lh["headers"]["authorization"],
        "Bearer localhost-only-secret-token"
    );
    assert!(
        json_lh["headers"].get("x-ip-token").is_none(),
        "127.0.0.1 secret leaked to localhost via proxy: {json_lh}"
    );

    // 3. Via EgressClient: same strict host-scoped isolation.
    let client_ip = client
        .fetch("GET", &format!("http://127.0.0.1:{port}/client-check"), &[], None)
        .await
        .unwrap();
    assert_eq!(client_ip.status, 200);
    let client_ip_json: Value = serde_json::from_str(&client_ip.text().unwrap()).unwrap();
    assert_eq!(client_ip_json["headers"]["x-ip-token"], "ip-only-secret-value");
    assert!(
        client_ip_json["headers"].get("authorization").is_none(),
        "localhost secret leaked to 127.0.0.1 via EgressClient: {client_ip_json}"
    );

    let client_lh = client
        .fetch("GET", &format!("http://localhost:{port}/client-check"), &[], None)
        .await
        .unwrap();
    assert_eq!(client_lh.status, 200);
    let client_lh_json: Value = serde_json::from_str(&client_lh.text().unwrap()).unwrap();
    assert_eq!(
        client_lh_json["headers"]["authorization"],
        "Bearer localhost-only-secret-token"
    );
    assert!(
        client_lh_json["headers"].get("x-ip-token").is_none(),
        "127.0.0.1 secret leaked to localhost via EgressClient: {client_lh_json}"
    );

    target_handle.abort();
}
