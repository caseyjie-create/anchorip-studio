pub mod dial;
pub mod domain_guard;
pub mod lease_proxy;
pub mod manager;
pub mod process;
pub mod protocol;
pub mod smart_router;
pub mod sni;
pub mod types;

pub use dial::{
    HopTimingSegment, TimedDialOutcome, dial_direct_only, dial_for_line_timed, dial_hops_timed,
    ensure_no_self_loop,
};
pub use domain_guard::{
    DEFAULT_DOMESTIC_DIRECT_DOMAINS, DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS, DomainGuardDecision,
    DomainGuardMode, DomainGuardPolicies, LineDomainGuard, is_likely_domestic_cn_ipv4,
    match_custom_direct_domain, match_domestic_direct_domain,
};
pub use lease_proxy::LeaseProxySnapshot;
pub use manager::GatewayManager;
pub use process::{
    DynamicAppRadarSpec, audit_processes_for_bypasses, is_pid_alive, list_running_processes_basic,
    scan_known_running_apps, scan_running_apps_extended,
};
pub use smart_router::{
    DEFAULT_SMART_ROUTER_PORT, SMART_DIRECT_DOMESTIC_LINE_ID, SMART_DIRECT_DOMESTIC_LINE_NAME,
    SMART_FALLBACK_LINE_ID, SMART_FALLBACK_LINE_NAME, SmartFallbackMode, SmartRouteDecision,
    SmartRouteRule, SmartRouterPolicy, SmartRouterSnapshot, detect_wsl_docker_subnets,
    evaluate_smart_route,
};
pub use types::{
    AuditTarget, BypassSocketLeak, ChainMode, ConnectionRecord, LineGateState,
    LineRuntimeSnapshot, LineSpec, ProcessBypassAudit, ProxyEndpoint, ProxyProtocol,
    RunningAppRadarItem, UpstreamConfig,
};

fn is_usable_lan_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
        return false;
    }
    // Exclude RFC 2544 benchmark / Clash & Mihomo TUN fake-ip range (198.18.0.0/15)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Exclude RFC 6598 CGNAT / Tailscale virtual range (100.64.0.0/10)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    true
}

/// Best-effort local physical/Wi-Fi LAN IPv4 discovery (UDP connect without sending packets).
/// Filters out virtual TUN (`198.18.0.0/15`) and Tailscale/CGNAT (`100.64.0.0/10`) interfaces
/// so mobile pairing QR codes remain reachable on local Wi-Fi even when a local TUN client is active.
pub fn detect_lan_ipv4() -> Option<String> {
    // Try default route first (`8.8.8.8:80`); if a TUN adapter hijacks the default route,
    // probe common RFC 1918 router LAN targets (incl. ASUS 50.1, Xiaomi 31.1, Huawei 3.1, iOS hotspot).
    for target in [
        "8.8.8.8:80",
        "192.168.50.1:80",
        "192.168.31.1:80",
        "192.168.3.1:80",
        "192.168.1.1:80",
        "192.168.0.1:80",
        "172.20.10.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
    ] {
        let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let std::net::IpAddr::V4(v4) = local.ip()
            && is_usable_lan_ipv4(v4)
        {
            return Some(v4.to_string());
        }
    }
    dial::discover_physical_lan_ipv4().map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dial::dial_hops;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Minimal mock HTTP CONNECT proxy for end-to-end chaining tests.
    async fn spawn_mock_http_proxy(expected_auth: Option<&'static str>) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        buf.push(b[0]);
                    }
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(auth) = expected_auth
                        && !text.contains(auth)
                    {
                        let _ = s
                            .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                            .await;
                        return;
                    }
                    let target = text
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    let Ok(mut remote) = tokio::net::TcpStream::connect(target).await else {
                        let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut remote).await;
                });
            }
        });
        port
    }

    async fn spawn_echo_server(banner: &'static [u8]) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = s.write_all(banner).await;
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn two_hop_upstream_chain_failover_and_instant_kill_switch() {
        let echo_port = spawn_echo_server(b"RESIDENTIAL_OK:").await;
        let exit_proxy_port = spawn_mock_http_proxy(Some("Proxy-Authorization: Basic dXNlcjpwYXNz")).await;
        let backup_upstream_port = spawn_mock_http_proxy(None).await;

        // Allocate a free port for the AnchorIP Studio local gateway
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let gw = GatewayManager::new();
        // Primary upstream intentionally points to an unused closed port -> must fail over to backup!
        gw.set_upstream(UpstreamConfig {
            primary: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: 1,
                username: None,
                password: None,
            }),
            backup: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: backup_upstream_port,
                username: None,
                password: None,
            }),
        });

        gw.sync_lines(vec![LineSpec {
            id: "us-01".to_owned(),
            name: "US Residential 01".to_owned(),
            local_port,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: Some("user".to_owned()),
                password: Some("pass".to_owned()),
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        // 1. Test SOCKS5 inbound -> local gateway -> backup upstream -> residential exit -> echo server
        let local_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port: local_port,
            username: None,
            password: None,
        };
        let mut s = dial_hops(std::slice::from_ref(&local_socks), "127.0.0.1", echo_port)
            .await
            .expect("two-hop SOCKS5 chain via backup upstream must succeed");
        s.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 19];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"RESIDENTIAL_OK:ping");

        // 2. Test HTTP CONNECT inbound on the EXACT SAME mixed port
        let local_http = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: local_port,
            username: None,
            password: None,
        };
        let mut h = dial_hops(std::slice::from_ref(&local_http), "127.0.0.1", echo_port)
            .await
            .expect("HTTP CONNECT on same mixed port must succeed");
        h.write_all(b"pong").await.unwrap();
        let mut hresp = [0u8; 19];
        h.read_exact(&mut hresp).await.unwrap();
        assert_eq!(&hresp, b"RESIDENTIAL_OK:pong");

        // 3. Trigger Fail-Closed Kill-Switch -> new connections must be immediately blocked
        gw.pause_line(
            "us-01",
            LineGateState::PausedByLock,
            "出口 IP 漂移已熔断".to_owned(),
        );
        let blocked = dial_hops(std::slice::from_ref(&local_socks), "127.0.0.1", echo_port).await;
        assert!(blocked.is_err(), "paused line MUST reject connections fail-closed");

        let snaps = gw.snapshots();
        assert_eq!(snaps[0].gate_state, LineGateState::PausedByLock);
        assert!(snaps[0].blocked_connections >= 1);

        // 4. Resume line -> connections flow again cleanly
        gw.resume_line("us-01");
        let mut resumed = dial_hops(&[local_socks], "127.0.0.1", echo_port)
            .await
            .expect("resumed line must forward again");
        resumed.write_all(b"back").await.unwrap();
        let mut rresp = [0u8; 19];
        resumed.read_exact(&mut rresp).await.unwrap();
        assert_eq!(&rresp, b"RESIDENTIAL_OK:back");

        gw.shutdown_all();
    }

    #[tokio::test]
    async fn lan_policy_enforces_socks5_and_http_basic_auth() {
        use crate::manager::LineRuntime;
        use crate::protocol::handle_inbound_client_with_policy;
        use parking_lot::RwLock;
        use std::collections::VecDeque;
        use std::sync::Arc;
        use tokio_util::sync::CancellationToken;

        let echo_port = spawn_echo_server(b"LAN_OK:").await;
        let exit_port = spawn_mock_http_proxy(None).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let spec = LineSpec {
            id: "lan-01".to_owned(),
            name: "LAN Test".to_owned(),
            local_port: port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_port,
                username: None,
                password: None,
            },
            lan_share: true,
            lan_username: Some("anchor".to_owned()),
            lan_password: Some("s3cr3t99".to_owned()),
        };

        let conns = Arc::new(RwLock::new(VecDeque::new()));
        let rt = Arc::new(LineRuntime::new_for_test(&spec, conns));
        let spec_bg = spec.clone();
        let rt_bg = Arc::clone(&rt);
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    acc = listener.accept() => {
                        let Ok((sock, peer)) = acc else { break };
                        let r = Arc::clone(&rt_bg);
                        let s = spec_bg.clone();
                        let c = cancel_bg.clone();
                        tokio::spawn(async move {
                            handle_inbound_client_with_policy(
                                sock, peer, r, s, UpstreamConfig::default(), c, true
                            ).await;
                        });
                    }
                }
            }
        });

        // 1. Unauthenticated SOCKS5 & HTTP CONNECT MUST be rejected
        let no_auth_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port,
            username: None,
            password: None,
        };
        assert!(dial_hops(&[no_auth_socks], "127.0.0.1", echo_port).await.is_err());

        let wrong_http = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port,
            username: Some("anchor".to_owned()),
            password: Some("wrong".to_owned()),
        };
        assert!(dial_hops(&[wrong_http], "127.0.0.1", echo_port).await.is_err());

        // 2. Valid SOCKS5 RFC 1929 credentials succeed
        let ok_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port,
            username: Some("anchor".to_owned()),
            password: Some("s3cr3t99".to_owned()),
        };
        let mut s = dial_hops(&[ok_socks], "127.0.0.1", echo_port).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 9];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"LAN_OK:hi");

        // 3. Valid HTTP Basic credentials succeed
        let ok_http = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port,
            username: Some("anchor".to_owned()),
            password: Some("s3cr3t99".to_owned()),
        };
        let mut h = dial_hops(&[ok_http], "127.0.0.1", echo_port).await.unwrap();
        h.write_all(b"ok").await.unwrap();
        let mut hbuf = [0u8; 9];
        h.read_exact(&mut hbuf).await.unwrap();
        assert_eq!(&hbuf, b"LAN_OK:ok");

        cancel.cancel();
        srv.abort();
    }

    #[tokio::test]
    async fn plain_http_proxy_strips_proxy_auth_and_forces_connection_close() {
        let origin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let Ok((mut s, _)) = origin_listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).await.unwrap_or(0) == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let req_text = String::from_utf8_lossy(&buf).into_owned();
            let _ = tx.send(req_text);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nOK")
                .await;
            let _ = s.shutdown().await;
        });

        let exit_proxy_port = spawn_mock_http_proxy(None).await;
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let gw = GatewayManager::new();
        gw.sync_lines(vec![LineSpec {
            id: "http-plain".to_owned(),
            name: "Plain HTTP Test".to_owned(),
            local_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        let raw_req = format!(
            "GET http://127.0.0.1:{origin_port}/hello?x=1 HTTP/1.1\r\n\
             Host: 127.0.0.1:{origin_port}\r\n\
             Proxy-Authorization: Basic c2VjcmV0OnBhc3M=\r\n\
             Proxy-Connection: keep-alive\r\n\
             Connection: keep-alive\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.ends_with("OK"));

        let received_at_origin = rx.await.unwrap();
        assert!(received_at_origin.starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
        assert!(!received_at_origin.to_ascii_lowercase().contains("proxy-authorization"));
        assert!(!received_at_origin.to_ascii_lowercase().contains("connection: keep-alive"));
        assert!(received_at_origin.to_ascii_lowercase().contains("connection: close"));

        gw.shutdown_all();
    }

    #[tokio::test]
    async fn verifying_gate_is_fail_closed_and_never_overrides_drift_lock() {
        let echo_port = spawn_echo_server(b"VERIFY_OK:").await;
        let exit_proxy_port = spawn_mock_http_proxy(None).await;
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let gw = GatewayManager::new();
        // Pre-seed Verifying BEFORE listener starts (simulating cold boot zero-vacuum gate)
        gw.begin_verifying_line("v-01", "启动复核中".to_owned());
        gw.sync_lines(vec![LineSpec {
            id: "v-01".to_owned(),
            name: "Verify Test".to_owned(),
            local_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        let local_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port: local_port,
            username: None,
            password: None,
        };

        // 1. While Verifying, connections MUST be blocked fail-closed
        assert!(
            dial_hops(std::slice::from_ref(&local_socks), "127.0.0.1", echo_port)
                .await
                .is_err(),
            "Verifying gate MUST reject connections before exit verification completes"
        );
        assert_eq!(gw.gate_state_of("v-01"), Some(LineGateState::Verifying));

        // 2. Completing verification unlocks Verifying -> Active
        gw.complete_verifying_line("v-01");
        assert_eq!(gw.gate_state_of("v-01"), Some(LineGateState::Active));
        let mut ok_stream = dial_hops(std::slice::from_ref(&local_socks), "127.0.0.1", echo_port)
            .await
            .expect("completed Verifying gate must forward normally");
        ok_stream.write_all(b"go").await.unwrap();
        let mut buf = [0u8; 12];
        ok_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"VERIFY_OK:go");

        // 3. Once PausedByLock triggers, neither begin_verifying_line nor complete_verifying_line may weaken it!
        gw.pause_line("v-01", LineGateState::PausedByLock, "漂移熔断".to_owned());
        gw.begin_verifying_line("v-01", "唤醒复核".to_owned());
        assert_eq!(gw.gate_state_of("v-01"), Some(LineGateState::PausedByLock));
        gw.complete_verifying_line("v-01");
        assert_eq!(gw.gate_state_of("v-01"), Some(LineGateState::PausedByLock));
        assert!(
            dial_hops(&[local_socks], "127.0.0.1", echo_port)
                .await
                .is_err()
        );

        gw.shutdown_all();
    }

    #[tokio::test]
    async fn domain_guard_hot_reloads_without_dropping_active_tunnels_and_blocks_disallowed_hosts() {
        let echo_port = spawn_echo_server(b"GUARD_OK:").await;
        let exit_proxy_port = spawn_mock_http_proxy(None).await;
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let gw = GatewayManager::new();
        gw.sync_lines(vec![LineSpec {
            id: "dg-01".to_owned(),
            name: "Domain Guard Test".to_owned(),
            local_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        let local_http = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: local_port,
            username: None,
            password: None,
        };

        // 1. Open an active tunnel BEFORE enabling Domain Guard
        let mut active_stream = dial_hops(std::slice::from_ref(&local_http), "127.0.0.1", echo_port)
            .await
            .expect("initial loopback connection succeeds");

        // 2. Hot-update Domain Guard to StrictWhitelist (allowing only `claude.ai`)
        let mut lines_map = std::collections::HashMap::new();
        lines_map.insert(
            "dg-01".to_owned(),
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["claude.ai".to_owned()],
                block_heavy_updates: true,
            },
        );
        gw.set_domain_guard(DomainGuardPolicies {
            global_enabled: true,
            lines: lines_map,
        });

        // 3. The already-open tunnel MUST remain alive (no listener restart!)
        active_stream.write_all(b"stay").await.unwrap();
        let mut buf = [0u8; 13];
        active_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GUARD_OK:stay");

        // 4. Disallowed external domain MUST be rejected with HTTP 403 / SOCKS5 0x02 and recorded as guard-blocked
        assert!(
            dial_hops(std::slice::from_ref(&local_http), "tiktok.com", 443)
                .await
                .is_err()
        );
        let local_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port: local_port,
            username: None,
            password: None,
        };
        assert!(
            dial_hops(&[local_socks], "windowsupdate.com", 443)
                .await
                .is_err()
        );

        let snap = gw.snapshots().into_iter().find(|s| s.line_id == "dg-01").unwrap();
        assert_eq!(snap.gate_state, LineGateState::Active);
        assert!(snap.last_error.is_none(), "Domain Guard blocks must not poison last_error");
        assert!(snap.blocked_connections >= 2);
        let recent = gw.recent_connections(10);
        assert!(
            recent
                .iter()
                .any(|c| c.inbound_protocol == "guard-blocked" && c.target_host == "tiktok.com")
        );

        // 5. Reject authority smuggling attempts (`CONNECT user@tiktok.com:443` & `GET HTTP://tiktok.com?x=.claude.ai`)
        let mut smuggle_connect = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        smuggle_connect
            .write_all(b"CONNECT user@claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
            .await
            .unwrap();
        let mut c_resp = Vec::new();
        smuggle_connect.read_to_end(&mut c_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&c_resp).starts_with("HTTP/1.1 400"));

        let mut smuggle_query = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        smuggle_query
            .write_all(b"GET HTTP://tiktok.com?x=.claude.ai HTTP/1.1\r\nHost: tiktok.com\r\n\r\n")
            .await
            .unwrap();
        let mut q_resp = Vec::new();
        smuggle_query.read_to_end(&mut q_resp).await.unwrap();
        let q_text = String::from_utf8_lossy(&q_resp);
        assert!(q_text.starts_with("HTTP/1.1 403"));
        assert!(q_text.contains("X-AnchorIP-Block: domain-guard"));

        gw.shutdown_all();
    }

    #[tokio::test]
    async fn gateway_drop_cleans_up_listeners_and_concurrent_verifying_never_unlatches_lock() {
        let exit_proxy_port = spawn_mock_http_proxy(None).await;
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let temp_port = probe.local_addr().unwrap().port();
        drop(probe);

        // 1. Ephemeral GatewayManager dropped WITHOUT explicit shutdown_all() must release port immediately
        {
            let ephemeral = GatewayManager::new();
            ephemeral
                .sync_lines(vec![LineSpec {
                    id: "ephem-1".to_owned(),
                    name: "Ephemeral".to_owned(),
                    local_port: temp_port,
                    enabled: true,
                    chain_mode: ChainMode::Direct,
                    jump: None,
                    exit: ProxyEndpoint {
                        protocol: ProxyProtocol::Http,
                        host: "127.0.0.1".to_owned(),
                        port: exit_proxy_port,
                        username: None,
                        password: None,
                    },
                    lan_share: false,
                    lan_username: None,
                    lan_password: None,
                }])
                .await
                .unwrap();
        }
        tokio::task::yield_now().await;
        let rebound = TcpListener::bind(("127.0.0.1", temp_port)).await;
        assert!(rebound.is_ok(), "Drop for GatewayManager must abort listener task and free port");
        let live_port = rebound.unwrap().local_addr().unwrap().port();

        // 2. Concurrent pause_line(PausedByLock) vs begin_verifying_line / complete_verifying_line race invariant
        let gw = std::sync::Arc::new(GatewayManager::new());
        gw.sync_lines(vec![LineSpec {
            id: "race-1".to_owned(),
            name: "Race Line".to_owned(),
            local_port: live_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        gw.begin_verifying_line("race-1", "preflight".to_owned());
        gw.pause_line("race-1", LineGateState::PausedByLock, "drift!".to_owned());

        let mut handles = Vec::new();
        for _ in 0..16 {
            let g1 = std::sync::Arc::clone(&gw);
            handles.push(tokio::spawn(async move {
                for _ in 0..200 {
                    g1.begin_verifying_line("race-1", "wake".to_owned());
                    g1.complete_verifying_line("race-1");
                }
            }));
            let g2 = std::sync::Arc::clone(&gw);
            handles.push(tokio::spawn(async move {
                for _ in 0..200 {
                    g2.pause_line("race-1", LineGateState::PausedByLock, "drift!".to_owned());
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            gw.gate_state_of("race-1"),
            Some(LineGateState::PausedByLock),
            "PausedByLock must NEVER be overwritten or unlatched by concurrent Verifying transitions"
        );
    }

    #[tokio::test]
    async fn active_tunnel_exposes_live_bytes_and_manual_close_terminates_without_pausing_line() {
        let hold_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let hold_port = hold_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = hold_listener.accept().await {
                let _ = s.write_all(b"LIVE_STREAM_PAYLOAD_24B!").await;
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let exit_proxy_port = spawn_mock_http_proxy(None).await;
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let gw = GatewayManager::new();
        gw.sync_lines(vec![LineSpec {
            id: "live-1".to_owned(),
            name: "Live Monitor Line".to_owned(),
            local_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: exit_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{hold_port} HTTP/1.1\r\nHost: 127.0.0.1:{hold_port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = [0u8; 39];
        client.read_exact(&mut head).await.unwrap();
        let mut payload = [0u8; 24];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"LIVE_STREAM_PAYLOAD_24B!");
        client.write_all(b"CLIENT_PING_12").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let conns = gw.recent_connections(10);
        assert_eq!(conns.len(), 1);
        assert!(conns[0].active, "connection must still be active");
        assert!(
            conns[0].bytes_down >= 24 && conns[0].bytes_up >= 14,
            "active connection must report live bytes before closing (got up={}, down={})",
            conns[0].bytes_up,
            conns[0].bytes_down
        );

        let conn_id = conns[0].id.clone();
        // Regression invariant: calling `resume_line` on an already-Active line must NOT orphan
        // the active tunnel's cancellation token (subsequent `pause_line` would still sever it).
        gw.resume_line("live-1");
        assert!(gw.close_connection(&conn_id));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let after = gw.recent_connections(10);
        assert!(!after[0].active, "manual close must mark connection closed");
        assert!(
            after[0].error.is_none(),
            "manual close must not mark connection as a lock/dial error"
        );
        assert_eq!(
            gw.gate_state_of("live-1"),
            Some(LineGateState::Active),
            "closing a single connection must leave the line gate Active"
        );
    }

    /// Spawns a mock HTTP CONNECT proxy that intercepts any requested host and always routes
    /// to `redirect_port`, tagging the response banner with `tag` so tests can prove WHICH exit
    /// proxy handled a domain (even synthetic domains like `claude.ai` or `fallback.test`).
    async fn spawn_tagged_mock_http_proxy(tag: &'static [u8]) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        buf.push(b[0]);
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let mut payload = [0u8; 512];
                    let n = s.read(&mut payload).await.unwrap_or(0);
                    let _ = s.write_all(tag).await;
                    let _ = s.write_all(&payload[..n]).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn smart_router_in_process_fail_closed_sni_and_quota_accounting() {
        let us_exit_port = spawn_tagged_mock_http_proxy(b"US_LINE:").await;
        let fallback_up_port = spawn_tagged_mock_http_proxy(b"FALLBACK:").await;

        let p1 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let us_local_port = p1.local_addr().unwrap().port();
        drop(p1);
        let p2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let smart_port = p2.local_addr().unwrap().port();
        drop(p2);

        let gw = GatewayManager::new();
        gw.set_upstream(UpstreamConfig {
            primary: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: fallback_up_port,
                username: None,
                password: None,
            }),
            backup: None,
        });
        gw.sync_lines(vec![LineSpec {
            id: "us-1".to_owned(),
            name: "US Fixed".to_owned(),
            local_port: us_local_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: us_exit_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        gw.sync_smart_router(SmartRouterPolicy {
            enabled: true,
            listen_port: smart_port,
            fallback_mode: SmartFallbackMode::UpstreamOrDirect,
            bypass_heavy_domains: true,
            routes: vec![SmartRouteRule {
                pattern: "claude.ai".to_owned(),
                line_id: "us-1".to_owned(),
                is_temp_override: false,
                expires_at: None,
            }],
            reserved_local_ports: vec![smart_port, us_local_port],
            ..SmartRouterPolicy::default()
        })
        .await
        .unwrap();

        // 1. Bound domain via Smart Router HTTP CONNECT -> routed IN-PROCESS to `us-1` and billed to `us-1`
        let smart_http = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: smart_port,
            username: None,
            password: None,
        };
        let mut c1 = dial_hops(std::slice::from_ref(&smart_http), "api.claude.ai", 443)
            .await
            .expect("claude.ai should route through us-1");
        c1.write_all(b"hi").await.unwrap();
        let mut r1 = [0u8; 10];
        c1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"US_LINE:hi");
        drop(c1);

        // 2. Unmatched domain + heavy update domain -> routed to fallback, NOT charged to `us-1`
        let mut c2 = dial_hops(std::slice::from_ref(&smart_http), "dl.google.com", 443)
            .await
            .expect("heavy update domain should go to fallback");
        c2.write_all(b"up").await.unwrap();
        let mut r2 = [0u8; 11];
        c2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"FALLBACK:up");
        drop(c2);

        // 3. SOCKS5 raw IP:443 with TLS ClientHello SNI=`claude.ai` -> routes to `us-1` and replays ClientHello intact!
        let smart_socks = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port: smart_port,
            username: None,
            password: None,
        };
        let hello = crate::sni::build_test_client_hello("claude.ai");
        let mut c3 = dial_hops(std::slice::from_ref(&smart_socks), "198.51.100.77", 443)
            .await
            .expect("SOCKS5 IP:443 should accept for SNI peek");
        c3.write_all(&hello).await.unwrap();
        let mut r3 = vec![0u8; 8 + hello.len()];
        c3.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3[..8], b"US_LINE:");
        assert_eq!(&r3[8..], hello.as_slice());
        drop(c3);

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let snap_before = gw.snapshots();
        assert!(
            snap_before[0].bytes_up >= (2 + hello.len()) as u64,
            "us-1 must credit in-process Smart Router bytes directly"
        );

        // 4. FAIL-CLOSED: Pause `us-1` -> bound domain MUST fail closed and NEVER fall back to upstream!
        gw.pause_line("us-1", LineGateState::PausedByLock, "IP drifted".to_owned());
        let blocked_http = dial_hops(std::slice::from_ref(&smart_http), "claude.ai", 443).await;
        assert!(
            blocked_http.is_err(),
            "paused line via Smart Router MUST fail closed, never fall back"
        );

        // 5. FAIL-CLOSED via SNI peek: SOCKS5 raw IP:443 sending SNI=`claude.ai` gets dropped with 0 bytes echoed!
        let mut c5 = dial_hops(&[smart_socks], "198.51.100.77", 443)
            .await
            .unwrap();
        c5.write_all(&hello).await.unwrap();
        let mut probe_resp = [0u8; 8];
        let n5 = c5.read(&mut probe_resp).await.unwrap_or(0);
        assert_eq!(n5, 0, "SNI pointing to paused line MUST drop with 0 bytes leaked");

        // 6. LoopGuard: pointing directly to reserved proxy port is rejected
        assert!(dial_hops(&[smart_http], "127.0.0.1", smart_port).await.is_err());

        gw.shutdown_all();
    }

    #[tokio::test]
    async fn dial_hops_timed_records_per_hop_segments_and_rejects_self_loop() {
        let up_port = spawn_mock_http_proxy(None).await;
        let exit_port = spawn_mock_http_proxy(None).await;
        let echo_port = spawn_echo_server(b"OK:").await;

        let bad_ep = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: 18100,
            username: None,
            password: None,
        };
        assert!(ensure_no_self_loop(&bad_ep, &[18100, 18101]).is_err());

        let hops = vec![
            (
                "upstream".to_owned(),
                ProxyEndpoint {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_owned(),
                    port: up_port,
                    username: None,
                    password: None,
                },
            ),
            (
                "exit".to_owned(),
                ProxyEndpoint {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_owned(),
                    port: exit_port,
                    username: None,
                    password: None,
                },
            ),
        ];
        let (mut stream, segments) = dial_hops_timed(&hops, "127.0.0.1", echo_port)
            .await
            .expect("timed two-hop dial must succeed");
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[0].role, "upstream");
        assert_eq!(segments[1].role, "exit");
        stream.write_all(b"hi").await.unwrap();
        let mut resp = [0u8; 5];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK:hi");
    }

    #[tokio::test]
    async fn lease_proxy_enforces_domain_sandbox_and_inline_byte_budget_without_disturbing_main_port() {
        // Spawn a streaming mock proxy that sends 64 KiB on request
        let big_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let big_proxy_port = big_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = big_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        buf.push(b[0]);
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let chunk = vec![b'X'; 8192];
                    for _ in 0..16 {
                        if s.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let p = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let main_port = p.local_addr().unwrap().port();
        drop(p);

        let gw = GatewayManager::new();
        gw.sync_lines(vec![LineSpec {
            id: "us-agent".to_owned(),
            name: "US Agent".to_owned(),
            local_port: main_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: big_proxy_port,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        // Issue a Per-Lease sandbox: 20 KiB hard budget, ONLY `allowed.example.com` allowed
        let lease_snap = gw
            .open_lease_proxy(
                "lease-1".to_owned(),
                "ws-1".to_owned(),
                "us-agent".to_owned(),
                20 * 1024,
                vec!["allowed.example.com".to_owned()],
            )
            .await
            .unwrap();
        let lease_ep = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: lease_snap.listen_port,
            username: None,
            password: None,
        };
        let main_ep = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: main_port,
            username: None,
            password: None,
        };

        // 1. Disallowed domain blocked on lease port, while main port stays completely unaffected!
        assert!(
            dial_hops(std::slice::from_ref(&lease_ep), "evil.example.net", 443)
                .await
                .is_err(),
            "lease domain sandbox must block non-whitelisted host"
        );
        let mut main_ok = dial_hops(std::slice::from_ref(&main_ep), "evil.example.net", 443)
            .await
            .expect("main line port must NOT be restricted by Agent lease sandbox");
        let mut tiny = [0u8; 16];
        main_ok.read_exact(&mut tiny).await.unwrap();
        drop(main_ok);

        // 2. Allowed domain downloads until 20 KiB budget is exceeded -> inline hard cutoff <= 36 KiB!
        let mut agent_stream = dial_hops(std::slice::from_ref(&lease_ep), "api.allowed.example.com", 443)
            .await
            .expect("whitelisted domain must connect on lease port");
        let mut received = Vec::new();
        let _ = agent_stream.read_to_end(&mut received).await;
        assert!(
            received.len() <= 40 * 1024,
            "inline budget guard must cut off stream near 20 KiB (got {} bytes)",
            received.len()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let post = gw.lease_proxy_snapshot("lease-1").unwrap();
        assert!(post.budget_exceeded, "lease must be marked budget_exceeded");

        // 3. Subsequent request on exhausted lease port MUST be rejected, while main port still works!
        assert!(
            dial_hops(std::slice::from_ref(&lease_ep), "api.allowed.example.com", 443)
                .await
                .is_err()
        );
        assert!(
            dial_hops(std::slice::from_ref(&main_ep), "api.allowed.example.com", 443)
                .await
                .is_ok()
        );

        gw.close_lease_proxy("lease-1");
        gw.shutdown_all();
    }
}
