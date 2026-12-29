//! Non-decrypting TLS ClientHello SNI (Server Name Indication) metadata reader.
//!
//! Used exclusively by the Smart Router (`:18100`) when a SOCKS5 client sends a raw IPv4/IPv6
//! address on a TLS port (`443`/`8443`) because the client resolved DNS locally before proxying.
//! Never decrypts TLS payloads, supports Post-Quantum TLS 1.3 (`X25519MLKEM768`) large ClientHellos
//! and multi-record handshake fragmentation up to 16 KiB / 150 ms so non-TLS protocols never stall.

use std::borrow::Cow;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Full single TLS Record budget (`5 + 16384`) so hybrid Post-Quantum TLS 1.3 ClientHellos
/// (Chrome 131+ / Firefox 132+ / BoringSSL `X25519MLKEM768`, typically 1.6–2.8 KiB with randomized
/// extension order) are never truncated before `server_name`.
pub const MAX_SNI_PEEK_BYTES: usize = 16_389;
pub const SNI_PEEK_TIMEOUT: Duration = Duration::from_millis(500);
pub const SNI_REASSEMBLE_DEADLINE: Duration = Duration::from_millis(1200);

/// Reads up to `MAX_SNI_PEEK_BYTES` from `stream` with a short timeout so we can inspect a TLS
/// ClientHello SNI without stalling server-speaks-first protocols.
/// All returned bytes MUST be replayed intact to the upstream tunnel if forwarding is allowed.
pub async fn read_tls_sni_prefix(stream: &mut TcpStream) -> (Vec<u8>, Option<String>) {
    let mut buf = vec![0u8; MAX_SNI_PEEK_BYTES];
    let mut filled = 0usize;
    let mut reassemble_deadline: Option<Instant> = None;

    while filled < MAX_SNI_PEEK_BYTES {
        let wait = if filled == 0 {
            SNI_PEEK_TIMEOUT
        } else {
            let dl = *reassemble_deadline.get_or_insert_with(|| Instant::now() + SNI_REASSEMBLE_DEADLINE);
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            rem
        };
        match timeout(wait, stream.read(&mut buf[filled..])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                filled += n;
                if filled > 0 && buf[0] != 0x16 {
                    // Definitely not a TLS Handshake record; stop reading immediately.
                    break;
                }
                if reassemble_deadline.is_none() {
                    reassemble_deadline = Some(Instant::now() + SNI_REASSEMBLE_DEADLINE);
                }
                if let Some(sni) = parse_client_hello_sni(&buf[..filled]) {
                    buf.truncate(filled);
                    return (buf, Some(sni));
                }
                if has_complete_client_hello_records(&buf[..filled]) {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }

    buf.truncate(filled);
    let sni = parse_client_hello_sni(&buf);
    (buf, sni)
}

fn has_complete_client_hello_records(data: &[u8]) -> bool {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return false;
    }
    let Some(hs) = reassemble_handshake_records(data) else {
        return false;
    };
    if hs.is_empty() {
        return false;
    }
    if hs[0] != 0x01 {
        return true;
    }
    if hs.len() < 4 {
        return false;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    hs.len() >= 4 + hs_len
}

fn reassemble_handshake_records(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let first_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let first_end = (5 + first_len).min(data.len());
    let first_slice = &data[5..first_end];

    // Fast path: single TLS record holds the available bytes (or no second record present yet)
    if first_end >= data.len() {
        return Some(Cow::Borrowed(first_slice));
    }

    // Multi-record TLS Handshake fragmentation (RFC 8446 §5.1): stitch contiguous `0x16` records.
    let mut combined = Vec::with_capacity(data.len());
    let mut cursor = 0usize;
    while cursor + 5 <= data.len() {
        if data[cursor] != 0x16 || data[cursor + 1] != 0x03 {
            break;
        }
        let rec_len = u16::from_be_bytes([data[cursor + 3], data[cursor + 4]]) as usize;
        let payload_start = cursor + 5;
        let payload_end = (payload_start + rec_len).min(data.len());
        combined.extend_from_slice(&data[payload_start..payload_end]);
        if payload_end < payload_start + rec_len {
            break;
        }
        cursor = payload_end;
    }
    if combined.is_empty() {
        None
    } else {
        Some(Cow::Owned(combined))
    }
}

fn is_valid_sni_hostname(clean: &str) -> bool {
    if clean.is_empty() || clean.len() > 253 || clean.starts_with('.') || clean.contains("..") {
        return false;
    }
    if !clean.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
    }) {
        return false;
    }
    // RFC 6066 §3: Literal IPv4 and IPv6 addresses are NOT permitted in `HostName`.
    if clean.parse::<IpAddr>().is_ok() {
        return false;
    }
    if clean
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    true
}

/// Pure, panic-free RFC 5246 / RFC 8446 TLS ClientHello SNI extractor.
/// Returns a lowercased DNS hostname without trailing dot when present and syntactically valid.
pub fn parse_client_hello_sni(data: &[u8]) -> Option<String> {
    let hs = reassemble_handshake_records(data)?;
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let mut pos = 4usize;
    let hs_end = (pos + hs_len).min(hs.len());

    // ClientVersion(2) + Random(32)
    if pos + 34 > hs_end {
        return None;
    }
    pos += 34;

    // SessionID: len(1) + bytes
    if pos + 1 > hs_end {
        return None;
    }
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;
    if pos > hs_end {
        return None;
    }

    // CipherSuites: len(2) + bytes
    if pos + 2 > hs_end {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos > hs_end {
        return None;
    }

    // CompressionMethods: len(1) + bytes
    if pos + 1 > hs_end {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos > hs_end {
        return None;
    }

    // Extensions: total_len(2)
    if pos + 2 > hs_end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            let sni_slice = &hs[pos..pos + ext_len];
            if sni_slice.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_slice[0], sni_slice[1]]) as usize;
            let list_end = (2 + list_len).min(sni_slice.len());
            let mut cur = 2usize;
            while cur + 3 <= list_end {
                let name_type = sni_slice[cur];
                let name_len = u16::from_be_bytes([sni_slice[cur + 1], sni_slice[cur + 2]]) as usize;
                cur += 3;
                if cur + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let host = std::str::from_utf8(&sni_slice[cur..cur + name_len]).ok()?;
                    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_sni_hostname(&clean) {
                        return Some(clean);
                    }
                }
                cur += name_len;
            }
            return None;
        }
        pos += ext_len;
    }

    None
}

#[cfg(test)]
pub(crate) fn build_test_client_hello(sni_host: &str) -> Vec<u8> {
    build_test_client_hello_with_padding(sni_host, 0)
}

#[cfg(test)]
pub(crate) fn build_test_client_hello_with_padding(sni_host: &str, pre_pad_bytes: usize) -> Vec<u8> {
    let host_bytes = sni_host.as_bytes();
    let mut sni_ext_body = Vec::new();
    let list_len = (1 + 2 + host_bytes.len()) as u16;
    sni_ext_body.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_body.push(0x00); // host_name
    sni_ext_body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    sni_ext_body.extend_from_slice(host_bytes);

    let mut exts = Vec::new();
    if pre_pad_bytes > 0 {
        // Simulates a large hybrid Post-Quantum `key_share` (0x0033) placed BEFORE `server_name`.
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(pre_pad_bytes as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0x42u8, pre_pad_bytes));
    }
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
    exts.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext_body);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAA; 32]); // Random
    body.push(0x00); // SessionID len 0
    body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len 2
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // Compression len 1
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let hs_len = body.len();
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_client_hello_sni_and_normalizes_case() {
        let hello = build_test_client_hello("API.Anthropic.COM.");
        assert_eq!(
            parse_client_hello_sni(&hello),
            Some("api.anthropic.com".to_owned())
        );
    }

    #[test]
    fn parses_post_quantum_large_client_hello_and_multi_record_fragments_and_rejects_ip_sni() {
        // 1. 1,500-byte PQ `key_share` placed BEFORE `server_name` (> 1,024 B old cap)
        let pq_hello = build_test_client_hello_with_padding("claude.ai", 1500);
        assert!(pq_hello.len() > 1550);
        assert_eq!(
            parse_client_hello_sni(&pq_hello),
            Some("claude.ai".to_owned())
        );

        // 2. Fragmented across 2 TLS Handshake (`0x16`) records
        let hs_payload = &pq_hello[5..];
        let split_at = 600;
        let mut frag = Vec::new();
        frag.extend_from_slice(&[0x16, 0x03, 0x01]);
        frag.extend_from_slice(&(split_at as u16).to_be_bytes());
        frag.extend_from_slice(&hs_payload[..split_at]);
        frag.extend_from_slice(&[0x16, 0x03, 0x01]);
        frag.extend_from_slice(&((hs_payload.len() - split_at) as u16).to_be_bytes());
        frag.extend_from_slice(&hs_payload[split_at..]);
        assert_eq!(
            parse_client_hello_sni(&frag),
            Some("claude.ai".to_owned())
        );

        // 3. RFC 6066: Numeric IPv4 literals MUST be rejected as SNI hostnames
        let ip_hello = build_test_client_hello("169.254.169.254");
        assert_eq!(parse_client_hello_sni(&ip_hello), None);
        let dec_hello = build_test_client_hello("2130706433");
        assert_eq!(parse_client_hello_sni(&dec_hello), None);
    }

    #[test]
    fn rejects_non_tls_and_truncated_or_corrupt_buffers_without_panicking() {
        assert_eq!(parse_client_hello_sni(b""), None);
        assert_eq!(parse_client_hello_sni(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(parse_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
        let full = build_test_client_hello("claude.ai");
        for cut in 0..full.len() {
            let _ = parse_client_hello_sni(&full[..cut]);
        }
        let mut corrupt = full.clone();
        corrupt[3] = 0xFF;
        corrupt[4] = 0xFF;
        assert_eq!(parse_client_hello_sni(&corrupt), Some("claude.ai".to_owned()));

        // Tiny (<4 byte) first TLS handshake record followed by partial 2nd record header
        // MUST NOT be treated as complete!
        let tiny_frag = [0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00, 0x16, 0x03];
        assert!(!has_complete_client_hello_records(&tiny_frag));
    }
}
