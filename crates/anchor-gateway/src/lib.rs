pub mod dial;
pub mod domain_guard;
pub mod manager;
pub mod process;
pub mod protocol;
pub mod types;

pub use domain_guard::{
    DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS, DomainGuardDecision, DomainGuardMode,
    DomainGuardPolicies, LineDomainGuard,
};
pub use manager::GatewayManager;
pub use process::{audit_processes_for_bypasses, is_pid_alive};
pub use types::{
    AuditTarget, BypassSocketLeak, ChainMode, ConnectionRecord, LineGateState,
    LineRuntimeSnapshot, LineSpec, ProcessBypassAudit, ProxyEndpoint, ProxyProtocol,
    UpstreamConfig,
};

/// Best-effort local primary LAN IPv4 discovery (UDP connect without sending packets).
pub fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4.to_string()),
        _ => None,
    }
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
}
