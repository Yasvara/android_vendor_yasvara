//! Pure-Rust UDP DNS A-record resolver and HTTP/1.1 (plus Android system `libssl.so` HTTPS) client.
//!
//! Zero external crate dependencies.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_HEADER_OVERHEAD: usize = 16 * 1024;
const DEFAULT_DNS_TXID: u16 = 0x5956; // "YV"
const FALLBACK_DNS_SERVERS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(1, 1, 1, 1),
];

/// Parsed components of an `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses an `http://` or `https://` URL into scheme, host, port, and request path.
pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let trimmed = url.trim();
    let (is_https, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(format!("Unsupported or invalid URL scheme: {trimmed}"));
    };

    // Strip URL fragment if present.
    let rest = match rest.find('#') {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    // Split authority from path/query.
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err("URL missing host".to_string());
    }

    let (host, port) = if let Some(colon) = authority.rfind(':') {
        let host_part = &authority[..colon];
        let port_part = &authority[colon + 1..];
        if host_part.is_empty() {
            return Err("URL missing host before port".to_string());
        }
        let parsed_port: u16 = port_part
            .parse()
            .map_err(|_| format!("Invalid port in URL: {port_part}"))?;
        if parsed_port == 0 {
            return Err("Port 0 is not valid".to_string());
        }
        (host_part.to_string(), parsed_port)
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path,
    })
}

/// Encodes a standard RFC 1035 recursive IPv4 (`A`) DNS query packet.
pub fn encode_dns_query(host: &str, txid: u16) -> Result<Vec<u8>, String> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("Invalid DNS hostname: {host}"));
    }

    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes()); // TXID
    pkt.extend_from_slice(&[0x01, 0x00]); // Flags: standard recursive query (RD=1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("Invalid DNS label in hostname: {host}"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }

    pkt.push(0x00); // Root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A (1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN (1)
    Ok(pkt)
}

/// Skips a DNS wire-format domain name (handling compression pointers) starting at `off`.
fn skip_dns_name(resp: &[u8], mut off: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while off < resp.len() {
        let len = resp[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= resp.len() {
                return Err("Truncated DNS compression pointer".to_string());
            }
            return Ok(off + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("Invalid DNS label prefix bits".to_string());
        }
        let next = off + 1 + (len as usize);
        if next > resp.len() {
            return Err("Truncated DNS label".to_string());
        }
        off = next;
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name exceeded label limit".to_string());
        }
    }
    Err("Unexpected end of DNS packet while parsing name".to_string())
}

/// Parses an RFC 1035 DNS response packet and returns the first IPv4 `A` record.
pub fn parse_dns_response(resp: &[u8], expected_txid: Option<u16>) -> Result<Ipv4Addr, String> {
    if resp.len() < 12 {
        return Err("DNS response shorter than 12-byte header".to_string());
    }

    if let Some(txid) = expected_txid {
        let resp_txid = u16::from_be_bytes([resp[0], resp[1]]);
        if resp_txid != txid {
            return Err(format!(
                "DNS TXID mismatch: expected 0x{txid:04x}, got 0x{resp_txid:04x}"
            ));
        }
    }

    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return Err(format!("DNS server returned error RCODE={rcode}"));
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return Err("DNS response contained no answer records".to_string());
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(resp, off)?;
        if off + 4 > resp.len() {
            return Err("Truncated DNS question section".to_string());
        }
        off += 4; // QTYPE (2) + QCLASS (2)
    }

    for _ in 0..ancount {
        if off >= resp.len() {
            break;
        }
        off = skip_dns_name(resp, off)?;
        if off + 10 > resp.len() {
            return Err("Truncated DNS answer header".to_string());
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;

        if off + rdlen > resp.len() {
            return Err("Truncated DNS answer RDATA".to_string());
        }

        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Ok(Ipv4Addr::new(
                resp[off],
                resp[off + 1],
                resp[off + 2],
                resp[off + 3],
            ));
        }
        off += rdlen;
    }

    Err("No IPv4 A record found in DNS response".to_string())
}

/// Extracts IPv4 `nameserver` entries from `/etc/resolv.conf` text.
pub fn parse_resolv_conf(contents: &str) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let stripped = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        let mut parts = stripped.split_whitespace();
        if let (Some("nameserver"), Some(ip_str)) = (parts.next(), parts.next()) {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    }
    servers
}

/// Queries a single DNS server over UDP port 53 for an IPv4 `A` record.
pub fn resolve_ipv4_dns_udp_via(host: &str, dns_server: Ipv4Addr) -> Result<Ipv4Addr, String> {
    let query = encode_dns_query(host, DEFAULT_DNS_TXID)?;
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .map_err(|e| format!("UDP socket bind failed: {e}"))?;
    sock.set_read_timeout(Some(DNS_TIMEOUT))
        .map_err(|e| format!("Failed to set UDP read timeout: {e}"))?;
    sock.set_write_timeout(Some(DNS_TIMEOUT))
        .map_err(|e| format!("Failed to set UDP write timeout: {e}"))?;

    let target = SocketAddr::from((dns_server, 53));
    sock.send_to(&query, target)
        .map_err(|e| format!("DNS query send to {dns_server} failed: {e}"))?;

    let mut resp = [0u8; 512];
    let n = sock
        .recv(&mut resp)
        .map_err(|e| format!("DNS response recv from {dns_server} failed: {e}"))?;

    parse_dns_response(&resp[..n], Some(DEFAULT_DNS_TXID))
}

/// Pure-Rust UDP DNS A-record resolver reading `/etc/resolv.conf` with `8.8.8.8` / `1.1.1.1` fallback.
pub fn resolve_ipv4_dns_udp(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }

    let mut servers = fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default();

    for fallback in FALLBACK_DNS_SERVERS {
        if !servers.contains(&fallback) {
            servers.push(fallback);
        }
    }

    let mut last_err = String::new();
    for server in servers {
        match resolve_ipv4_dns_udp_via(host, server) {
            Ok(ip) => return Ok(ip),
            Err(e) => last_err = e,
        }
    }

    Err(format!(
        "DNS failed for {host} (connect Wi-Fi first): {last_err}"
    ))
}

/// Resolves a hostname to an IPv4 address via literal parse, OS resolver, then pure-Rust UDP DNS.
fn resolve_host_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }

    if let Ok(addrs) = (host, 80u16).to_socket_addrs() {
        for addr in addrs {
            if let IpAddr::V4(ip4) = addr.ip() {
                return Ok(ip4);
            }
        }
    }

    resolve_ipv4_dns_udp(host)
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
pub fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    let mut r = 0usize;

    while r < data.len() {
        let Some(rel_end) = find_subslice(&data[r..], b"\r\n") else {
            break;
        };
        let line_end = r + rel_end;
        let line = std::str::from_utf8(&data[r..line_end])
            .map_err(|_| "Non-UTF-8 chunk size line".to_string())?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let chunk_sz = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid hex chunk size: {hex_part}"))?;

        r = line_end + 2;
        if chunk_sz == 0 {
            break;
        }

        let avail = data.len().saturating_sub(r);
        let take = chunk_sz.min(avail);
        out.extend_from_slice(&data[r..r + take]);
        r += take;

        if r + 1 < data.len() && data[r] == b'\r' && data[r + 1] == b'\n' {
            r += 2;
        }
    }

    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_status_code(header_str: &str) -> u16 {
    header_str
        .lines()
        .next()
        .and_then(|status_line| status_line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(200)
}

fn find_header_value<'a>(header_str: &'a str, name: &str) -> Option<&'a str> {
    for line in header_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Some(loc.to_string());
    }
    let scheme = if current.is_https { "https" } else { "http" };
    if loc.starts_with("//") {
        return Some(format!("{scheme}:{loc}"));
    }
    let default_port = if current.is_https { 443 } else { 80 };
    let host_port = if current.port == default_port {
        current.host.clone()
    } else {
        format!("{}:{}", current.host, current.port)
    };
    if loc.starts_with('/') {
        Some(format!("{scheme}://{host_port}{loc}"))
    } else {
        Some(format!("{scheme}://{host_port}/{loc}"))
    }
}

fn read_all_capped<R: Read>(mut reader: R, raw_cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16384];
    while buf.len() < raw_cap {
        let to_read = (raw_cap - buf.len()).min(tmp.len());
        match reader.read(&mut tmp[..to_read]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    buf
}

#[cfg(target_os = "android")]
mod android_tls {
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::io::AsRawFd;
    use std::net::TcpStream;

    #[link(name = "ssl")]
    extern "C" {
        fn TLS_client_method() -> *const c_void;
        fn SSL_CTX_new(method: *const c_void) -> *mut c_void;
        fn SSL_new(ctx: *mut c_void) -> *mut c_void;
        fn SSL_set_fd(ssl: *mut c_void, fd: c_int) -> c_int;
        fn SSL_set_tlsext_host_name(ssl: *mut c_void, name: *const c_char) -> c_int;
        fn SSL_connect(ssl: *mut c_void) -> c_int;
        fn SSL_write(ssl: *mut c_void, buf: *const c_void, num: c_int) -> c_int;
        fn SSL_read(ssl: *mut c_void, buf: *mut c_void, num: c_int) -> c_int;
        fn SSL_free(ssl: *mut c_void);
        fn SSL_CTX_free(ctx: *mut c_void);
    }

    pub struct TlsSession {
        ctx: *mut c_void,
        ssl: *mut c_void,
        _stream: TcpStream,
    }

    impl TlsSession {
        pub fn connect(stream: TcpStream, host: &str) -> Result<Self, String> {
            let c_host = CString::new(host)
                .map_err(|_| format!("Invalid NUL byte in TLS hostname: {host}"))?;

            unsafe {
                let method = TLS_client_method();
                let ctx = SSL_CTX_new(method);
                if ctx.is_null() {
                    return Err("TLS init failed (SSL_CTX_new returned null)".to_string());
                }

                let ssl = SSL_new(ctx);
                if ssl.is_null() {
                    SSL_CTX_free(ctx);
                    return Err("TLS init failed (SSL_new returned null)".to_string());
                }

                let session = Self {
                    ctx,
                    ssl,
                    _stream: stream,
                };

                SSL_set_tlsext_host_name(session.ssl, c_host.as_ptr());
                SSL_set_fd(session.ssl, session._stream.as_raw_fd());

                if SSL_connect(session.ssl) != 1 {
                    return Err(format!("TLS handshake failed with {host}"));
                }

                Ok(session)
            }
        }

        pub fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
            let mut written = 0usize;
            while written < data.len() {
                let remaining = (data.len() - written).min(c_int::MAX as usize) as c_int;
                let n = unsafe {
                    SSL_write(
                        self.ssl,
                        data[written..].as_ptr() as *const c_void,
                        remaining,
                    )
                };
                if n <= 0 {
                    return Err("HTTPS send failed (SSL_write)".to_string());
                }
                written += n as usize;
            }
            Ok(())
        }

        pub fn read_capped(&mut self, raw_cap: usize) -> Vec<u8> {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 16384];
            while buf.len() < raw_cap {
                let to_read = (raw_cap - buf.len()).min(tmp.len()) as c_int;
                let n = unsafe { SSL_read(self.ssl, tmp.as_mut_ptr() as *mut c_void, to_read) };
                if n <= 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n as usize]);
            }
            buf
        }
    }

    impl Drop for TlsSession {
        fn drop(&mut self) {
            unsafe {
                if !self.ssl.is_null() {
                    SSL_free(self.ssl);
                }
                if !self.ctx.is_null() {
                    SSL_CTX_free(self.ctx);
                }
            }
        }
    }
}

/// Performs an HTTP/1.1 (or Android `libssl.so` HTTPS) GET request, following up to 5 redirects
/// and decoding `Transfer-Encoding: chunked`, returning at most `max_bytes` of response body.
pub fn http_fetch(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if max_bytes == 0 {
        return Ok(Vec::new());
    }

    let mut cur_url = url.to_string();
    let raw_cap = max_bytes.saturating_add(MAX_HEADER_OVERHEAD);

    for _hop in 0..MAX_REDIRECT_HOPS {
        let parsed = parse_url(&cur_url)?;

        #[cfg(not(target_os = "android"))]
        if parsed.is_https {
            return Err(format!(
                "HTTPS is only supported on Android targets via system libssl.so: {}",
                cur_url
            ));
        }

        let ip4 = resolve_host_ipv4(&parsed.host)?;
        let addr = SocketAddr::from((ip4, parsed.port));
        let mut stream = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)
            .map_err(|e| format!("Connect {}:{} failed: {e}", parsed.host, parsed.port))?;
        let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

        let default_port = if parsed.is_https { 443 } else { 80 };
        let host_header = if parsed.port == default_port {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };

        let request = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: Mozilla/5.0 (Linux; Android 17; POCO F7) Pulih-Jelajah/1.0\r\n\
             Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\r\n",
            parsed.path, host_header
        );

        let raw_resp = if parsed.is_https {
            #[cfg(target_os = "android")]
            {
                let mut tls = android_tls::TlsSession::connect(stream, &parsed.host)?;
                tls.write_all(request.as_bytes())?;
                tls.read_capped(raw_cap)
            }
            #[cfg(not(target_os = "android"))]
            {
                unreachable!("HTTPS checked above on non-Android targets")
            }
        } else {
            stream
                .write_all(request.as_bytes())
                .map_err(|e| format!("HTTP send failed: {e}"))?;
            read_all_capped(stream, raw_cap)
        };

        let Some(hdr_end) = find_subslice(&raw_resp, b"\r\n\r\n") else {
            let mut out = raw_resp;
            out.truncate(max_bytes);
            return Ok(out);
        };

        let header_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
        let status_code = parse_status_code(&header_str);

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = find_header_value(&header_str, "Location") {
                if let Some(next_url) = resolve_redirect_url(&parsed, location) {
                    cur_url = next_url;
                    continue;
                }
            }
        }

        let is_chunked = find_header_value(&header_str, "Transfer-Encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);

        let body_slice = &raw_resp[hdr_end + 4..];
        let mut body = if is_chunked {
            decode_chunked(body_slice)?
        } else {
            body_slice.to_vec()
        };
        body.truncate(max_bytes);
        return Ok(body);
    }

    Err("Too many redirects".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_url_basic_http_and_https() {
        let u1 = parse_url("https://example.com/hello/world?a=1#frag").unwrap();
        assert_eq!(
            u1,
            ParsedUrl {
                is_https: true,
                host: "example.com".to_string(),
                port: 443,
                path: "/hello/world?a=1".to_string(),
            }
        );

        let u2 = parse_url("http://192.168.1.1:8080").unwrap();
        assert_eq!(
            u2,
            ParsedUrl {
                is_https: false,
                host: "192.168.1.1".to_string(),
                port: 8080,
                path: "/".to_string(),
            }
        );

        let u3 = parse_url("http://example.com?q=test").unwrap();
        assert_eq!(u3.path, "/?q=test");
        assert_eq!(u3.port, 80);
    }

    #[test]
    fn test_parse_url_invalid() {
        assert!(parse_url("ftp://example.com").is_err());
        assert!(parse_url("http://").is_err());
        assert!(parse_url("https://:443/").is_err());
        assert!(parse_url("http://example.com:99999/").is_err());
        assert!(parse_url("http://example.com:0/").is_err());
    }

    #[test]
    fn test_dns_query_encoding() {
        let pkt = encode_dns_query("example.com", 0x5956).unwrap();
        assert_eq!(&pkt[0..2], &[0x59, 0x56]); // TXID
        assert_eq!(&pkt[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&pkt[4..6], &[0x00, 0x01]); // QDCOUNT=1
        // Labels: 7 "example" 3 "com" 0
        assert_eq!(pkt[12], 7);
        assert_eq!(&pkt[13..20], b"example");
        assert_eq!(pkt[20], 3);
        assert_eq!(&pkt[21..24], b"com");
        assert_eq!(pkt[24], 0);
        // QTYPE=A (1), QCLASS=IN (1)
        assert_eq!(&pkt[25..29], &[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(pkt.len(), 29);

        // Trailing dot should produce identical packet.
        assert_eq!(encode_dns_query("example.com.", 0x5956).unwrap(), pkt);
        assert!(encode_dns_query("", 0x5956).is_err());
        assert!(encode_dns_query("bad..host", 0x5956).is_err());
    }

    #[test]
    fn test_dns_response_parsing_with_cname_and_a_record() {
        // Synthetic DNS response for "www.example.com":
        // Header (12 bytes): TXID=0x5956, Flags=0x8180, QD=1, AN=2
        let mut resp = vec![
            0x59, 0x56, // TXID
            0x81, 0x80, // Response, no error
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x02, // ANCOUNT = 2
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question: 3 "www" 7 "example" 3 "com" 0, QTYPE=A, QCLASS=IN
            3, b'w', b'w', b'w',
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            3, b'c', b'o', b'm',
            0,
            0x00, 0x01, 0x00, 0x01,
        ];
        // Answer 1: CNAME (type 5) pointing to offset 16 ("example.com")
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer to offset 12
            0x00, 0x05, // TYPE = CNAME
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x00, 0x3C, // TTL = 60
            0x00, 0x02, // RDLENGTH = 2
            0xC0, 0x10, // RDATA = pointer to "example.com"
        ]);
        // Answer 2: A (type 1) = 93.184.216.34
        resp.extend_from_slice(&[
            0xC0, 0x10, // Name pointer
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x00, 0x3C, // TTL = 60
            0x00, 0x04, // RDLENGTH = 4
            93, 184, 216, 34,
        ]);

        let ip = parse_dns_response(&resp, Some(0x5956)).unwrap();
        assert_eq!(ip, Ipv4Addr::new(93, 184, 216, 34));
        assert!(parse_dns_response(&resp, Some(0x1234)).is_err());
    }

    #[test]
    fn test_parse_resolv_conf() {
        let conf = "\
# Generated by NetworkManager
search lan
nameserver 192.168.1.1
nameserver 2001:4860:4860::8888
nameserver 9.9.9.9 ; quad9
nameserver 192.168.1.1
";
        let servers = parse_resolv_conf(conf);
        assert_eq!(
            servers,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
        );
    }

    #[test]
    fn test_decode_chunked() {
        let raw = b"4;ext=val\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw).unwrap();
        assert_eq!(decoded, b"Wikipedia in\r\n\r\nchunks.");

        let empty = b"0\r\n\r\n";
        assert_eq!(decode_chunked(empty).unwrap(), b"");

        let invalid = b"ZZ\r\nabc\r\n";
        assert!(decode_chunked(invalid).is_err());
    }

    #[test]
    fn test_redirect_resolution() {
        let base = parse_url("https://example.com:8443/old/page").unwrap();
        assert_eq!(
            resolve_redirect_url(&base, "/new/page").as_deref(),
            Some("https://example.com:8443/new/page")
        );
        assert_eq!(
            resolve_redirect_url(&base, "//cdn.example.com/a").as_deref(),
            Some("https://cdn.example.com/a")
        );
        assert_eq!(
            resolve_redirect_url(&base, "http://other.test/x").as_deref(),
            Some("http://other.test/x")
        );
    }
}
