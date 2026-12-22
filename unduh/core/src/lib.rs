// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `unduh_core` — Pure `#![no_std]` (`core` + `alloc` + Bionic `libc` + BoringSSL)
//! multi-segment parallel HTTP/HTTPS & Full BitTorrent (BEP-3/5/9/10/11/15/23) engine,
//! multi-call CLI (`unduh`), and lazy Unix-socket JSON-RPC daemon (`unduhd`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bencode;
pub mod dht;
pub mod http;
pub mod manager;
pub mod peer;
pub mod piece;
pub mod simd;
pub mod sys;
pub mod tls;
pub mod tracker;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_char;
use core::slice;
use core::sync::atomic::AtomicBool;

use crate::http::{resolve_output_path, DEFAULT_SEGMENTS, MAX_SEGMENTS};
use crate::manager::{json_escape, run_download_spec, DownloadManager, DownloadSpec, TaskKind};
use crate::sys::{
    eprint_str, getenv, print_str, sleep_ms, spawn_thread, RawFile, UnixListener, UnixStream,
};
use crate::tls::sha256;

const DEFAULT_SOCKET_PATH: &str = "/dev/socket/unduhd";
const IDLE_EXIT_MS: u64 = 30_000;

/// C-ABI entrypoint invoked by `bin/entry.c` for both `unduh` (CLI) and `unduhd` (lazy daemon).
#[no_mangle]
pub unsafe extern "C" fn unduh_entry(argc: i32, argv: *const *const c_char) -> i32 {
    if argc <= 0 || argv.is_null() {
        return 2;
    }
    let mut args = Vec::with_capacity(argc as usize);
    for i in 0..(argc as usize) {
        let p = *argv.add(i);
        if p.is_null() {
            continue;
        }
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        let s = core::str::from_utf8(slice::from_raw_parts(p as *const u8, len)).unwrap_or("");
        args.push(s.to_string());
    }
    let prog = args
        .first()
        .map(|s| s.rsplit('/').next().unwrap_or("unduh"))
        .unwrap_or("unduh");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };

    if prog == "unduhd" || rest.iter().any(|a| a == "--daemon") {
        match run_daemon(rest) {
            Ok(()) => 0,
            Err(e) => {
                eprint_str(&format!("unduhd error: {e}\n"));
                1
            }
        }
    } else {
        match run_cli(rest) {
            Ok(()) => 0,
            Err(e) => {
                eprint_str(&format!("unduh error: {e}\n"));
                1
            }
        }
    }
}

fn print_usage() {
    eprint_str(
        "Yasvara Unduh (#![no_std] parallel HTTP/HTTPS + Full BitTorrent BEP-3/5/9/10/11/15/23)\n\
         Usage:\n  \
           unduh [OPTIONS] <URL | file.torrent | magnet:...>\n\
         Options:\n  \
           -o, --output <PATH>      Output file (HTTP) or directory (torrent/magnet)\n  \
           -s, --segments <1..16>   Parallel HTTP segments (default: 8)\n  \
           --peers <1..16>          Max concurrent BitTorrent peers (default: 12)\n  \
           -H, --header <K: V>      Extra HTTP header (repeatable)\n  \
           -A, --user-agent <UA>    Custom User-Agent\n  \
           -k, --insecure           Skip TLS verification\n  \
           --sha256                 Print hardware SHA-256 of downloaded file\n  \
           -q, --quiet              Suppress progress output\n  \
           --daemon [--socket PATH] Run as lazy Unix-socket RPC daemon (auto-exit 30s idle)\n",
    );
}

fn run_cli(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }
    let mut uri: Option<String> = None;
    let mut output: Option<String> = None;
    let mut segments = DEFAULT_SEGMENTS;
    let mut max_peers = 12usize;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut user_agent: Option<String> = None;
    let mut verify_tls = true;
    let mut print_sha256 = false;
    let mut quiet = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                output = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("missing -o value"))?
                        .clone(),
                );
            }
            "-s" | "--segments" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("missing -s value"))?;
                segments = v
                    .parse::<usize>()
                    .map_err(|_| String::from("invalid segments"))?
                    .clamp(1, MAX_SEGMENTS);
            }
            "--peers" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("missing --peers value"))?;
                max_peers = v
                    .parse::<usize>()
                    .map_err(|_| String::from("invalid peers"))?
                    .clamp(1, 16);
            }
            "-H" | "--header" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("missing -H value"))?;
                let (k, val) = v
                    .split_once(':')
                    .ok_or_else(|| String::from("header must be 'Key: Value'"))?;
                headers.push((k.trim().to_string(), val.trim().to_string()));
            }
            "-A" | "--user-agent" => {
                i += 1;
                user_agent = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("missing -A value"))?
                        .clone(),
                );
            }
            "-k" | "--insecure" => verify_tls = false,
            "--sha256" => print_sha256 = true,
            "-q" | "--quiet" => quiet = true,
            arg if !arg.starts_with('-') && uri.is_none() => uri = Some(arg.to_string()),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let uri = uri.ok_or_else(|| String::from("missing <URL|torrent|magnet>"))?;
    let kind = TaskKind::detect(&uri).ok_or_else(|| String::from("unsupported URI/file"))?;
    let out_base = output.unwrap_or_else(|| String::from("."));
    let final_out = if kind == TaskKind::Http {
        resolve_output_path(&uri, &out_base)
    } else {
        out_base
    };

    let mut spec = DownloadSpec::new(uri, final_out);
    spec.segments = segments;
    spec.max_peers = max_peers;
    spec.headers = headers;
    spec.verify_tls = verify_tls;
    if let Some(ua) = user_agent {
        spec.user_agent = ua;
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let outcome = run_download_spec(&spec, kind, &cancel, |p| {
        if !quiet {
            let pct = if p.total_bytes > 0 {
                (p.downloaded_bytes as f64 * 100.0) / p.total_bytes as f64
            } else {
                0.0
            };
            let mbps = p.speed_bps as f64 / (1024.0 * 1024.0);
            eprint_str(&format!(
                "\r[unduh] {:5.1}% | {:.2}/{:.2} MiB | {:6.2} MiB/s | workers={}   ",
                pct,
                p.downloaded_bytes as f64 / (1024.0 * 1024.0),
                p.total_bytes as f64 / (1024.0 * 1024.0),
                mbps,
                p.active_segments
            ));
        }
    })?;

    if !quiet {
        eprint_str("\n");
    }
    let avg_mib_s = outcome.avg_speed_bps as f64 / (1024.0 * 1024.0);
    print_str(&format!(
        "OK {} ({} bytes, {} workers, {} ms, {:.2} MiB/s)\n",
        outcome.output_path,
        outcome.total_bytes,
        outcome.segments_used,
        outcome.elapsed_ms,
        avg_mib_s
    ));
    if print_sha256 && kind == TaskKind::Http {
        let data = RawFile::open_read(&outcome.output_path)?.read_to_end()?;
        let digest = sha256(&data);
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        print_str(&format!("SHA256 {hex}\n"));
    }
    Ok(())
}

fn bind_daemon_listener(args: &[String]) -> Result<UnixListener, String> {
    if let Some(fd_str) = getenv("ANDROID_SOCKET_unduhd") {
        if let Ok(fd) = fd_str.parse::<i32>() {
            return Ok(UnixListener::from_raw_fd(fd));
        }
    }
    let sock_path = args
        .windows(2)
        .find(|w| w[0] == "--socket")
        .map(|w| w[1].as_str())
        .unwrap_or(DEFAULT_SOCKET_PATH);
    UnixListener::bind(sock_path)
}

fn run_daemon(args: &[String]) -> Result<(), String> {
    let init_managed = getenv("ANDROID_SOCKET_unduhd").is_some();
    let listener = bind_daemon_listener(args)?;
    // When managed by Android `init` (`class main`), stay resident in blocking
    // `accept()` (0% CPU, <1 MiB RSS) so `/dev/socket/unduhd` is always ready
    // for DownloadProvider, Chrome, and Laras. For standalone CLI daemon runs,
    // use non-blocking accept with 30 s idle exit.
    if !init_managed {
        listener.set_nonblocking(true)?;
    }
    let mgr = Arc::new(DownloadManager::new());

    loop {
        match listener.accept()? {
            Some(stream) => {
                mgr.touch();
                let mgr_c = Arc::clone(&mgr);
                let _ = spawn_thread(move || handle_rpc_client(stream, mgr_c));
            }
            None => {
                if !init_managed && mgr.idle_for_ms() >= IDLE_EXIT_MS {
                    break; // Standalone lazy daemon: exit to 0 KB RAM
                }
                sleep_ms(50);
            }
        }
    }
    Ok(())
}

fn handle_rpc_client(mut stream: UnixStream, mgr: Arc<DownloadManager>) {
    let mut line = String::new();
    while stream.read_line(&mut line, 16 * 1024).unwrap_or(0) > 0 {
        mgr.touch();
        let req = line.trim_end_matches(&['\r', '\n'][..]);
        if req == "PING" {
            let _ = stream.write_all(b"{\"ok\":true,\"pong\":true}\n");
        } else if let Some(rest) = req.strip_prefix("START ") {
            match parse_start_args(rest).and_then(|s| mgr.start(s)) {
                Ok(id) => {
                    let _ = stream.write_all(format!("{{\"ok\":true,\"id\":{id}}}\n").as_bytes());
                }
                Err(e) => {
                    let _ = stream.write_all(
                        format!("{{\"ok\":false,\"error\":\"{}\"}}\n", json_escape(&e)).as_bytes(),
                    );
                }
            }
        } else if let Some(rest) = req.strip_prefix("DOWNLOAD_SYNC ") {
            match parse_start_args(rest) {
                Ok(spec) => {
                    if let Some(kind) = TaskKind::detect(&spec.uri) {
                        let cancel = Arc::new(AtomicBool::new(false));
                        let cancel_cb = Arc::clone(&cancel);
                        let res = run_download_spec(&spec, kind, &cancel, |p| {
                            if stream
                                .write_all(
                                    format!(
                                        "{{\"event\":\"progress\",\"downloaded\":{},\"total\":{},\"speed_bps\":{},\"active_workers\":{}}}\n",
                                        p.downloaded_bytes, p.total_bytes, p.speed_bps, p.active_segments
                                    )
                                    .as_bytes(),
                                )
                                .is_err()
                            {
                                cancel_cb.store(true, core::sync::atomic::Ordering::Relaxed);
                            }
                        });
                        match res {
                            Ok(out) => {
                                let _ = stream.write_all(
                                    format!(
                                        "{{\"event\":\"done\",\"total\":{},\"elapsed_ms\":{},\"workers\":{},\"avg_speed_bps\":{}}}\n",
                                        out.total_bytes, out.elapsed_ms, out.segments_used, out.avg_speed_bps
                                    )
                                    .as_bytes(),
                                );
                            }
                            Err(e) => {
                                let _ = stream.write_all(
                                    format!(
                                        "{{\"event\":\"error\",\"error\":\"{}\"}}\n",
                                        json_escape(&e)
                                    )
                                    .as_bytes(),
                                );
                            }
                        }
                    } else {
                        let _ = stream
                            .write_all(b"{\"event\":\"error\",\"error\":\"unsupported URI\"}\n");
                    }
                }
                Err(e) => {
                    let _ = stream.write_all(
                        format!(
                            "{{\"event\":\"error\",\"error\":\"{}\"}}\n",
                            json_escape(&e)
                        )
                        .as_bytes(),
                    );
                }
            }
        } else if let Some(id_s) = req.strip_prefix("STATUS ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                if let Some(snap) = mgr.get(id) {
                    let _ = stream.write_all(
                        format!("{{\"ok\":true,\"task\":{}}}\n", snap.to_json()).as_bytes(),
                    );
                } else {
                    let _ = stream.write_all(b"{\"ok\":false,\"error\":\"not found\"}\n");
                }
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if let Some(id_s) = req.strip_prefix("PAUSE ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                let ok = mgr.pause(id);
                let _ = stream.write_all(format!("{{\"ok\":true,\"paused\":{ok}}}\n").as_bytes());
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if let Some(id_s) = req.strip_prefix("RESUME ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                match mgr.resume(id) {
                    Ok(ok) => {
                        let _ = stream
                            .write_all(format!("{{\"ok\":true,\"resumed\":{ok}}}\n").as_bytes());
                    }
                    Err(e) => {
                        let _ = stream.write_all(
                            format!("{{\"ok\":false,\"error\":\"{}\"}}\n", json_escape(&e))
                                .as_bytes(),
                        );
                    }
                }
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if let Some(id_s) = req.strip_prefix("CANCEL ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                let ok = mgr.cancel(id);
                let _ = stream.write_all(format!("{{\"ok\":true,\"canceled\":{ok}}}\n").as_bytes());
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if let Some(id_s) = req.strip_prefix("REMOVE_FILE ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                let ok = mgr.remove(id, true);
                let _ = stream.write_all(format!("{{\"ok\":true,\"removed\":{ok}}}\n").as_bytes());
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if let Some(id_s) = req.strip_prefix("REMOVE ") {
            if let Ok(id) = id_s.trim().parse::<u64>() {
                let ok = mgr.remove(id, false);
                let _ = stream.write_all(format!("{{\"ok\":true,\"removed\":{ok}}}\n").as_bytes());
            } else {
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid id\"}\n");
            }
        } else if req == "CLEAR" {
            let removed = mgr.clear_terminal();
            let _ = stream.write_all(format!("{{\"ok\":true,\"removed\":{removed}}}\n").as_bytes());
        } else if req == "LIST" {
            let items: Vec<String> = mgr.list().into_iter().map(|s| s.to_json()).collect();
            let _ = stream
                .write_all(format!("{{\"ok\":true,\"tasks\":[{}]}}\n", items.join(",")).as_bytes());
        } else {
            let _ = stream.write_all(b"{\"ok\":false,\"error\":\"unknown command\"}\n");
        }
        line.clear();
    }
}

/// Android `init` daemons cannot traverse per-user FUSE mounts at `/sdcard` or
/// `/storage/emulated/<user>` (`EACCES`). Map shared-storage aliases directly to
/// `/data/media/<user>` where `unduhd` has `media_rw` + `media_rw_data_file` access.
fn rewrite_android_shared_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/sdcard/") {
        return format!("/data/media/0/{rest}");
    }
    if path == "/sdcard" {
        return String::from("/data/media/0");
    }
    if let Some(rest) = path.strip_prefix("/storage/self/primary/") {
        return format!("/data/media/0/{rest}");
    }
    if path == "/storage/self/primary" {
        return String::from("/data/media/0");
    }
    if let Some(rest) = path.strip_prefix("/storage/emulated/") {
        return format!("/data/media/{rest}");
    }
    String::from(path)
}

fn parse_start_args(rest: &str) -> Result<DownloadSpec, String> {
    let mut parts = rest.split('\t');
    let first = parts
        .next()
        .ok_or_else(|| String::from("missing segments and uri"))?;
    let (seg_str, uri) = first
        .split_once(' ')
        .ok_or_else(|| String::from("expected '<segments> <uri>'"))?;
    let segments = seg_str
        .parse::<usize>()
        .map_err(|_| String::from("invalid segments"))?
        .clamp(1, MAX_SEGMENTS);
    let out_str = parts
        .next()
        .ok_or_else(|| String::from("missing output path"))?;
    let uri_clean = rewrite_android_shared_path(uri.trim());
    let out_clean = rewrite_android_shared_path(out_str.trim());
    let mut spec = DownloadSpec::new(uri_clean, out_clean);
    spec.segments = segments;
    for hdr in parts {
        if let Some((k, v)) = hdr.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("user-agent") {
                spec.user_agent = val.to_string();
            } else {
                spec.headers.push((key.to_string(), val.to_string()));
            }
        }
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_hardware_sha1_and_sha256() {
        let s1 = tls::sha1(b"abc");
        let h1: String = s1.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(h1, "a9993e364706816aba3e25717850c26c9cd0d89d");

        let s256 = tls::sha256(b"");
        let h256: String = s256.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            h256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_bencode_and_torrent_meta_roundtrip() {
        let piece_hash = tls::sha1(b"hello yasvara");
        let info = bencode::BVal::Dict(vec![
            (b"length".as_slice(), bencode::BVal::Int(13)),
            (b"name".as_slice(), bencode::BVal::Bytes(b"hello.txt")),
            (b"piece length".as_slice(), bencode::BVal::Int(16384)),
            (b"pieces".as_slice(), bencode::BVal::Bytes(&piece_hash)),
        ]);
        let info_bytes = bencode::encode_bencode(&info);
        let expected_ih = tls::sha1(&info_bytes);

        let root = bencode::BVal::Dict(vec![
            (
                b"announce".as_slice(),
                bencode::BVal::Bytes(b"udp://tracker.opentrackr.org:1337/announce"),
            ),
            (b"info".as_slice(), info),
        ]);
        let torrent_bytes = bencode::encode_bencode(&root);
        let meta = bencode::TorrentMeta::parse(&torrent_bytes).unwrap();
        assert_eq!(meta.info_hash, expected_ih);
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.total_length, 13);
        assert_eq!(meta.pieces.len(), 1);
        assert_eq!(meta.trackers.len(), 1);

        let from_info =
            bencode::TorrentMeta::from_info_dict(&info_bytes, expected_ih, vec![]).unwrap();
        assert_eq!(from_info.name, "hello.txt");
    }

    #[test]
    fn test_magnet_hex_and_base32() {
        let hex_uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Yasvara+OS&tr=udp%3A%2F%2Ftracker.example.com%3A6969";
        let m = bencode::MagnetUri::parse(hex_uri).unwrap();
        assert_eq!(m.info_hash[0], 0x01);
        assert_eq!(m.info_hash[19], 0x67);
        assert_eq!(m.display_name.as_deref(), Some("Yasvara OS"));
        assert_eq!(m.trackers, vec!["udp://tracker.example.com:6969"]);

        // 32-char Base32 all 'A' -> 20 zero bytes
        let b32_uri = "magnet:?xt=urn:btih:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let m2 = bencode::MagnetUri::parse(b32_uri).unwrap();
        assert_eq!(m2.info_hash, [0u8; 20]);
    }

    #[test]
    fn test_dht_krpc_and_compact_nodes() {
        let id = [0x11u8; 20];
        let ih = [0x22u8; 20];
        let pkt = dht::build_get_peers(b"aa", &id, &ih);
        let (val, _) = bencode::parse_bencode(&pkt).unwrap();
        assert_eq!(
            val.dict_get(b"q").and_then(|v| v.as_str()),
            Some("get_peers")
        );

        let mut blob = [0u8; 26];
        blob[0..20].copy_from_slice(&id);
        blob[20..24].copy_from_slice(&[192, 168, 1, 10]);
        blob[24..26].copy_from_slice(&6881u16.to_be_bytes());
        let nodes = dht::parse_compact_nodes(&blob);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].addr.ip, [192, 168, 1, 10]);
        assert_eq!(nodes[0].addr.port, 6881);
    }

    #[test]
    fn test_peer_wire_bep10_bep9_and_rc4() {
        let ih = [0xAA; 20];
        let pid = *b"-YV0100-000000000001";
        let hs = peer::Handshake::new(ih, pid);
        let wire = hs.encode();
        let dec = peer::Handshake::decode(&wire).unwrap();
        assert_eq!(dec, hs);
        assert!(dec.supports_ext());

        let ext = peer::build_ext_handshake(1, 2, Some(32768));
        let parsed = peer::parse_ext_handshake(&ext).unwrap();
        assert_eq!(parsed.ut_metadata, Some(1));
        assert_eq!(parsed.ut_pex, Some(2));
        assert_eq!(parsed.metadata_size, Some(32768));

        let mut raw_meta = b"d8:msg_typei1e5:piecei0e10:total_sizei4ee".to_vec();
        raw_meta.extend_from_slice(&[1, 2, 3, 4]);
        match peer::parse_metadata_msg(&raw_meta).unwrap() {
            peer::MetadataMsg::Data {
                piece,
                total_size,
                data,
            } => {
                assert_eq!(piece, 0);
                assert_eq!(total_size, 4);
                assert_eq!(data, vec![1, 2, 3, 4]);
            }
            _ => panic!("expected MetadataMsg::Data"),
        }

        let mut enc = peer::Rc4State::new(b"secret-key");
        let mut dec_rc4 = peer::Rc4State::new(b"secret-key");
        let mut msg = *b"yasvara-unduh-mse";
        enc.apply(&mut msg);
        assert_ne!(&msg, b"yasvara-unduh-mse");
        dec_rc4.apply(&mut msg);
        assert_eq!(&msg, b"yasvara-unduh-mse");
    }

    #[test]
    fn test_parallel_multisegment_http_no_std_integrity() {
        let payload_len = 2 * 1024 * 1024usize;
        let payload: Arc<Vec<u8>> = Arc::new(
            (0..payload_len)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
                .collect(),
        );
        let expected_hash = tls::sha256(&payload);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload_srv = Arc::clone(&payload);
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = Arc::clone(&stop_srv);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !stop_srv_c.load(core::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let data = Arc::clone(&payload_srv);
                        thread::spawn(move || {
                            stream.set_nonblocking(false).ok();
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut req_line = String::new();
                            if reader.read_line(&mut req_line).is_err() {
                                return;
                            }
                            let mut range_hdr: Option<(usize, usize)> = None;
                            let mut line = String::new();
                            loop {
                                line.clear();
                                match reader.read_line(&mut line) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        if line == "\r\n" || line == "\n" {
                                            break;
                                        }
                                        if let Some(v) = line.strip_prefix("Range: bytes=") {
                                            if let Some((a, b)) = v.trim().split_once('-') {
                                                if let (Ok(s), Ok(e)) =
                                                    (a.parse::<usize>(), b.parse::<usize>())
                                                {
                                                    range_hdr = Some((s, e.min(data.len() - 1)));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let mut w = stream;
                            if req_line.starts_with("GET /redir") {
                                let resp = "HTTP/1.1 302 Found\r\nLocation: /payload.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = w.write_all(resp.as_bytes());
                            } else if let Some((s, e)) = range_hdr {
                                let slice = &data[s..=e];
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len(),
                                    slice.len()
                                );
                                let _ = w.write_all(resp.as_bytes());
                                let _ = w.write_all(slice);
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = w.write_all(resp.as_bytes());
                                let _ = w.write_all(&data);
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let out_path = format!("/tmp/unduh_nostd_test_{}.bin", std::process::id());
        let mut cfg =
            http::HttpRequestConfig::new(format!("http://{addr}/redir"), out_path.clone());
        cfg.segments = 8;

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = http::download_http(&cfg, &cancel, |_| {}).unwrap();
        stop_srv.store(true, core::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();

        assert_eq!(outcome.total_bytes, payload_len as u64);
        assert_eq!(outcome.segments_used, 8);
        let downloaded = std::fs::read(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(downloaded.len(), payload_len);
        assert_eq!(tls::sha256(&downloaded), expected_hash);
    }

    #[test]
    fn test_http_pause_resume_integrity() {
        let payload_len = 2 * 1024 * 1024usize;
        let payload: Arc<Vec<u8>> = Arc::new(
            (0..payload_len)
                .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8)
                .collect(),
        );
        let expected_hash = tls::sha256(&payload);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload_srv = Arc::clone(&payload);
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = Arc::clone(&stop_srv);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !stop_srv_c.load(core::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let data = Arc::clone(&payload_srv);
                        thread::spawn(move || {
                            stream.set_nonblocking(false).ok();
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut req_line = String::new();
                            if reader.read_line(&mut req_line).is_err() {
                                return;
                            }
                            let mut range_hdr: Option<(usize, usize)> = None;
                            let mut line = String::new();
                            loop {
                                line.clear();
                                match reader.read_line(&mut line) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        if line == "\r\n" || line == "\n" {
                                            break;
                                        }
                                        if let Some(v) = line.strip_prefix("Range: bytes=") {
                                            if let Some((a, b)) = v.trim().split_once('-') {
                                                if let (Ok(s), Ok(e)) =
                                                    (a.parse::<usize>(), b.parse::<usize>())
                                                {
                                                    range_hdr = Some((s, e.min(data.len() - 1)));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let mut w = stream;
                            if let Some((s, e)) = range_hdr {
                                let slice = &data[s..=e];
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: \"v1-resume\"\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len(),
                                    slice.len()
                                );
                                let _ = w.write_all(resp.as_bytes());
                                for chunk in slice.chunks(32 * 1024) {
                                    if w.write_all(chunk).is_err() {
                                        break;
                                    }
                                    thread::sleep(std::time::Duration::from_millis(2));
                                }
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let out_path = format!("/tmp/unduh_resume_test_{}.bin", std::process::id());
        let state_path = http::http_state_path(&out_path);
        let _ = std::fs::remove_file(&out_path);
        let _ = std::fs::remove_file(&state_path);

        // Pass 1: cancel mid-download after >= 256 KiB
        let mut cfg =
            http::HttpRequestConfig::new(format!("http://{addr}/file.bin"), out_path.clone());
        cfg.segments = 4;
        let cancel1 = Arc::new(AtomicBool::new(false));
        let cancel1_cb = Arc::clone(&cancel1);
        let res1 = http::download_http(&cfg, &cancel1, move |p| {
            if p.downloaded_bytes >= 256 * 1024 {
                cancel1_cb.store(true, core::sync::atomic::Ordering::Relaxed);
            }
        });
        assert!(res1.is_err());
        assert!(sys::path_exists(&state_path));

        // Pass 2: resume with 8 segments (different worker count!) to completion
        cfg.segments = 8;
        let cancel2 = Arc::new(AtomicBool::new(false));
        let outcome = http::download_http(&cfg, &cancel2, |_| {}).unwrap();
        stop_srv.store(true, core::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();

        assert_eq!(outcome.total_bytes, payload_len as u64);
        assert!(!sys::path_exists(&state_path));
        let downloaded = std::fs::read(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(downloaded.len(), payload_len);
        assert_eq!(tls::sha256(&downloaded), expected_hash);
    }

    #[test]
    fn test_piece_scheduler_rarest_first_and_endgame() {
        let p0 = tls::sha1(b"a");
        let p1 = tls::sha1(b"b");
        let p2 = tls::sha1(b"c");
        let p3 = tls::sha1(b"d");
        let meta = bencode::TorrentMeta {
            info_hash: [0u8; 20],
            name: String::from("test.bin"),
            piece_length: 100,
            pieces: vec![p0, p1, p2, p3],
            total_length: 350,
            files: vec![bencode::TorrentFile {
                path: vec![String::from("test.bin")],
                length: 350,
                offset: 0,
            }],
            trackers: vec![],
        };
        let mut sched = piece::PieceScheduler::new(&meta);
        assert_eq!(sched.piece_size(0), 100);
        assert_eq!(sched.piece_size(3), 50);
        assert!(!sched.is_endgame());

        // Peer A has 0, 1, 2, 3; Peer B has 0, 1 -> pieces 2 and 3 are rarest (avail=1)
        let mut bf_all = Vec::new();
        for i in 0..4 {
            piece::set_peer_piece(&mut bf_all, i);
        }
        let mut bf_01 = Vec::new();
        piece::set_peer_piece(&mut bf_01, 0);
        piece::set_peer_piece(&mut bf_01, 1);

        sched.add_peer_bitfield(&bf_all);
        sched.add_peer_bitfield(&bf_01);
        sched.add_peer_have(2); // now piece 3 is uniquely rarest (avail=1)

        assert_eq!(sched.pick_next(&bf_all), Some(3));
        // Piece 3 is in_progress and not endgame yet -> next pick rotates past 3 to piece 0
        assert_eq!(sched.pick_next(&bf_all), Some(0));
        sched.release_piece(0);
        assert!(sched.mark_completed(3));
        assert!(sched.mark_completed(1));
        // True block-level endgame is NOT active until all remaining schedulable blocks are requested
        assert!(!sched.is_endgame());
        sched.register_peer(1);
        sched.set_peer_bitfield(1, &bf_all);
        let b0 = sched.request_next_block(1, 1000).unwrap();
        assert!(!sched.is_endgame());
        let b2 = sched.request_next_block(1, 1000).unwrap();
        assert_ne!(b0.key.piece, b2.key.piece);
        // All remaining blocks (pieces 0 and 2) are now requested -> endgame active
        assert!(sched.is_endgame());
    }

    #[test]
    fn test_peer_msg_roundtrip_and_ut_pex() {
        let msgs = vec![
            peer::PeerMsg::KeepAlive,
            peer::PeerMsg::Choke,
            peer::PeerMsg::Unchoke,
            peer::PeerMsg::Interested,
            peer::PeerMsg::NotInterested,
            peer::PeerMsg::Have(42),
            peer::PeerMsg::Bitfield(vec![0b1010_0101, 0x80]),
            peer::PeerMsg::Request {
                index: 1,
                begin: 16384,
                length: 16384,
            },
            peer::PeerMsg::Piece {
                index: 1,
                begin: 0,
                block: vec![9, 8, 7, 6],
            },
            peer::PeerMsg::Cancel {
                index: 1,
                begin: 0,
                length: 16384,
            },
            peer::PeerMsg::Extended {
                ext_id: 2,
                payload: b"d5:added0:e".to_vec(),
            },
        ];
        for m in msgs {
            let wire = m.encode();
            let len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
            assert_eq!(wire.len(), 4 + len);
            let dec = peer::PeerMsg::decode(&wire[4..]).unwrap();
            assert_eq!(dec, m);
        }

        // BEP-11 ut_pex compact peers
        let mut pex_peers = Vec::new();
        pex_peers.extend_from_slice(&[10, 0, 0, 5]);
        pex_peers.extend_from_slice(&51413u16.to_be_bytes());
        pex_peers.extend_from_slice(&[0, 0, 0, 0, 0x1a, 0xe1]); // invalid 0.0.0.0 filtered
        let pex_dict = bencode::BVal::Dict(vec![(
            b"added".as_slice(),
            bencode::BVal::Bytes(&pex_peers),
        )]);
        let pex_raw = bencode::encode_bencode(&pex_dict);
        let parsed = peer::parse_ut_pex(&pex_raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0], tracker::PeerAddr::new([10, 0, 0, 5], 51413));
    }

    #[test]
    fn test_udp_tracker_bep15_loopback() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let mut buf = [0u8; 256];
            // 1. Connect request
            let (n, src) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(n, 16);
            let tx_id = &buf[12..16];
            let mut resp = [0u8; 16];
            resp[0..4].copy_from_slice(&0u32.to_be_bytes());
            resp[4..8].copy_from_slice(tx_id);
            resp[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
            udp.send_to(&resp, src).unwrap();

            // 2. Announce request
            let (n2, src2) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(n2, 98);
            let atx = &buf[12..16];
            let mut aresp = [0u8; 26];
            aresp[0..4].copy_from_slice(&1u32.to_be_bytes());
            aresp[4..8].copy_from_slice(atx);
            aresp[8..12].copy_from_slice(&1800u32.to_be_bytes()); // interval
            aresp[12..16].copy_from_slice(&0u32.to_be_bytes()); // leechers
            aresp[16..20].copy_from_slice(&1u32.to_be_bytes()); // seeders
            aresp[20..24].copy_from_slice(&[192, 168, 1, 35]);
            aresp[24..26].copy_from_slice(&6881u16.to_be_bytes());
            udp.send_to(&aresp, src2).unwrap();
        });

        let params = tracker::AnnounceParams {
            info_hash: [0xAB; 20],
            peer_id: *b"-YV0100-123456789012",
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 1024,
        };
        let peers = tracker::announce_udp(&format!("udp://{addr}/announce"), &params).unwrap();
        srv.join().unwrap();
        assert_eq!(peers, vec![tracker::PeerAddr::new([192, 168, 1, 35], 6881)]);
    }

    #[test]
    fn test_rpc_parse_start_args_and_json_escape() {
        let spec = parse_start_args(
            "12 https://example.com/file.bin\t/sdcard/Download/file.bin\tUser-Agent: TestUA\tAuthorization: Bearer tok",
        )
        .unwrap();
        assert_eq!(spec.segments, 12);
        assert_eq!(spec.uri, "https://example.com/file.bin");
        assert_eq!(spec.output_path, "/sdcard/Download/file.bin");
        assert_eq!(spec.user_agent, "TestUA");
        assert_eq!(
            spec.headers,
            vec![(String::from("Authorization"), String::from("Bearer tok"))]
        );
        assert_eq!(
            TaskKind::detect("magnet:?xt=urn:btih:00"),
            Some(TaskKind::Magnet)
        );
        assert_eq!(
            TaskKind::detect("/tmp/a.torrent"),
            Some(TaskKind::TorrentFile)
        );
        assert_eq!(TaskKind::detect("ftp://x"), None);
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    #[test]
    fn test_torrent_e2e_loopback_peer_and_resume() {
        use std::io::Read;

        let piece_len = 32 * 1024usize;
        let payload: Vec<u8> = (0..(piece_len * 2 + 5000))
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let mut piece_hashes = Vec::new();
        for chunk in payload.chunks(piece_len) {
            piece_hashes.extend_from_slice(&tls::sha1(chunk));
        }
        let info = bencode::BVal::Dict(vec![
            (
                b"length".as_slice(),
                bencode::BVal::Int(payload.len() as i64),
            ),
            (b"name".as_slice(), bencode::BVal::Bytes(b"e2e_payload.bin")),
            (
                b"piece length".as_slice(),
                bencode::BVal::Int(piece_len as i64),
            ),
            (b"pieces".as_slice(), bencode::BVal::Bytes(&piece_hashes)),
        ]);
        let info_bytes = bencode::encode_bencode(&info);
        let ih = tls::sha1(&info_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let payload_srv = Arc::new(payload.clone());
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hs = [0u8; 68];
            sock.read_exact(&mut hs).unwrap();
            let dec = peer::Handshake::decode(&hs).unwrap();
            assert_eq!(dec.info_hash, ih);
            let resp_hs = peer::Handshake::new(ih, *b"-UT3500-000000000001").encode();
            sock.write_all(&resp_hs).unwrap();
            // Send bitfield (3 pieces = 0b1110_0000) and Unchoke
            sock.write_all(&peer::PeerMsg::Bitfield(vec![0b1110_0000]).encode())
                .unwrap();
            sock.write_all(&peer::PeerMsg::Unchoke.encode()).unwrap();

            loop {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    break;
                }
                if let Ok(peer::PeerMsg::Request {
                    index,
                    begin,
                    length,
                }) = peer::PeerMsg::decode(&body)
                {
                    let off = index as usize * piece_len + begin as usize;
                    let end = (off + length as usize).min(payload_srv.len());
                    let msg = peer::PeerMsg::Piece {
                        index,
                        begin,
                        block: payload_srv[off..end].to_vec(),
                    };
                    if sock.write_all(&msg.encode()).is_err() {
                        break;
                    }
                }
            }
        });

        let out_dir = format!("/tmp/unduh_bt_e2e_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&out_dir);
        let ih_hex: String = ih.iter().map(|b| format!("{b:02x}")).collect();
        let meta = bencode::TorrentMeta::from_info_dict(&info_bytes, ih, vec![]).unwrap();
        assert_eq!(ih_hex.len(), 40);

        // Use Magnet with x.pe? Or directly test MultiFileStorage + PeerConn + PieceScheduler via download_torrent
        // Here we test download_torrent via Magnet with x.pe pointing to our loopback seeder!
        // First, let's verify Meta with a local HTTP tracker? Even better: Magnet with x.pe requires BEP-9,
        // so let's run an HTTP tracker on localhost serving our loopback seeder for TorrentSource::Meta!
        let tr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tr_addr = tr_listener.local_addr().unwrap();
        let tr_srv = thread::spawn(move || {
            let (mut s, _) = tr_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&[127, 0, 0, 1]);
            compact[4..6].copy_from_slice(&peer_addr.port().to_be_bytes());
            let body = bencode::encode_bencode(&bencode::BVal::Dict(vec![
                (b"interval".as_slice(), bencode::BVal::Int(60)),
                (b"peers".as_slice(), bencode::BVal::Bytes(&compact)),
            ]));
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        });

        let mut meta_with_tr = meta;
        meta_with_tr
            .trackers
            .push(format!("http://{tr_addr}/announce"));
        let cancel = Arc::new(AtomicBool::new(false));
        let out = piece::download_torrent(
            piece::TorrentSource::Meta(meta_with_tr),
            &out_dir,
            1,
            &cancel,
            |_| {},
        )
        .unwrap();
        let _ = tr_srv.join();
        let _ = srv.join();

        assert_eq!(out.total_bytes, payload.len() as u64);
        let got = std::fs::read(&out.output_path).unwrap();
        assert_eq!(tls::sha256(&got), tls::sha256(&payload));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    #[ignore]
    fn bench_300mb_local_torrent() {
        let torrent_path = std::env::var("UNDUH_BENCH_TORRENT").unwrap_or_else(|_| {
            String::from(
                "/home/ireddragonicy/Data/projects/onyx/los_workspace/work/unduh-bench/payload_300mb.torrent",
            )
        });
        let out_dir = std::env::var("UNDUH_BENCH_OUTDIR")
            .unwrap_or_else(|_| format!("/tmp/unduh_bench_300mb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let raw = std::fs::read(&torrent_path).expect("read torrent");
        let meta = bencode::TorrentMeta::parse(&raw).expect("parse torrent");
        let peak_bps = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let peak_c = Arc::clone(&peak_bps);
        let cancel = Arc::new(AtomicBool::new(false));

        let t0 = std::time::Instant::now();
        let out = piece::download_torrent(
            piece::TorrentSource::Meta(meta),
            &out_dir,
            1,
            &cancel,
            move |p| {
                let mut cur = peak_c.load(core::sync::atomic::Ordering::Relaxed);
                while p.speed_bps > cur {
                    match peak_c.compare_exchange_weak(
                        cur,
                        p.speed_bps,
                        core::sync::atomic::Ordering::Relaxed,
                        core::sync::atomic::Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(v) => cur = v,
                    }
                }
            },
        )
        .expect("300mb download_torrent");
        let wall_s = t0.elapsed().as_secs_f64();
        let data = std::fs::read(&out.output_path).expect("read downloaded");
        let digest = tls::sha256(&data);
        let sha_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "UNDUH_300MB_RESULT total_bytes={} wall_s={:.3} avg_mbps={:.2} peak_mbps={:.2} sha256={}",
            out.total_bytes,
            wall_s,
            (out.total_bytes as f64 / 1e6) / wall_s,
            peak_bps.load(core::sync::atomic::Ordering::Relaxed) as f64 / 1e6,
            sha_hex
        );
        assert_eq!(out.total_bytes, 300_000_000);
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    fn make_synthetic_meta(
        num_pieces: usize,
        piece_length: u64,
        total_length: u64,
    ) -> bencode::TorrentMeta {
        let mut pieces = Vec::with_capacity(num_pieces);
        for i in 0..num_pieces {
            pieces.push(tls::sha1(&[i as u8; 4]));
        }
        bencode::TorrentMeta {
            info_hash: [0x42; 20],
            name: String::from("synthetic.bin"),
            piece_length,
            pieces,
            total_length,
            files: vec![bencode::TorrentFile {
                path: vec![String::from("synthetic.bin")],
                length: total_length,
                offset: 0,
            }],
            trackers: vec![],
        }
    }

    // ==================== P0: Adaptive BDP Pipeline Tests ====================

    #[test]
    fn test_adaptive_pipeline_initial_and_sustained_growth() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 1_000);
        assert_eq!(pipe.current_depth(), peer::DEFAULT_INITIAL_PIPELINE_DEPTH);
        assert_eq!(pipe.request_timeout_ms(), peer::DEFAULT_INITIAL_TIMEOUT_MS);

        // Simulate sustained 16 MiB/s with 40 ms RTT across several 250 ms windows.
        let mut now = 1_000u64;
        for _window in 0..12 {
            // 256 blocks * 16 KiB = 4 MiB per 250 ms => 16 MiB/s
            for _ in 0..256 {
                now += 1;
                pipe.on_block_received(16 * 1024, Some(40), now);
            }
        }
        assert!(
            pipe.current_depth() > peer::DEFAULT_INITIAL_PIPELINE_DEPTH,
            "expected pipeline to grow on sustained high BDP, got {}",
            pipe.current_depth()
        );
        assert!(pipe.current_depth() <= peer::DEFAULT_MAX_PIPELINE_DEPTH);
        assert!(pipe.ewma_rtt_ms() >= 35 && pipe.ewma_rtt_ms() <= 45);
        assert!(pipe.ewma_throughput_bps() > 1_000_000);
    }

    #[test]
    fn test_adaptive_pipeline_clamping_min_and_max() {
        // Ultra-slow peer -> clamps at min_depth (8)
        let mut slow = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        let mut now = 0u64;
        for _ in 0..20 {
            now += 1_000; // 16 KiB/s
            slow.on_block_received(16 * 1024, Some(20), now);
        }
        assert_eq!(slow.current_depth(), peer::DEFAULT_MIN_PIPELINE_DEPTH);

        // Ultra-fast peer (sustained 16 MiB/s @ 200 ms RTT => 2*BDP = 6.4 MiB = 400 blocks) -> clamps at max_depth (256)
        let mut fast = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        let mut t = 0u64;
        for _window in 0..80 {
            for _ in 0..64 {
                t += 1;
                fast.on_block_received(16 * 1024, Some(200), t);
            }
        }
        assert_eq!(fast.current_depth(), peer::DEFAULT_MAX_PIPELINE_DEPTH);
    }

    #[test]
    fn test_adaptive_pipeline_anti_spike_smoothing() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        let initial = pipe.current_depth();
        // Single short-lived burst window (only 1 window): must NOT jump immediately.
        for i in 1..=32u64 {
            pipe.on_block_received(16 * 1024, Some(50), i * 2);
        }
        assert_eq!(
            pipe.current_depth(),
            initial,
            "single burst window should not grow pipeline immediately"
        );
    }

    #[test]
    fn test_adaptive_pipeline_rtt_inflation_backoff() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        let mut now = 0u64;
        // Ramp up cleanly at 20 ms RTT
        for _ in 0..16 {
            for _ in 0..64 {
                now += 1;
                pipe.on_block_received(16 * 1024, Some(20), now);
            }
            now += 200;
        }
        let ramped = pipe.current_depth();
        assert!(ramped > peer::DEFAULT_INITIAL_PIPELINE_DEPTH);

        // Sudden RTT spike to 400 ms (congestion / bufferbloat) -> must reduce depth
        now += 50;
        pipe.on_block_received(16 * 1024, Some(400), now);
        assert!(
            pipe.current_depth() < ramped,
            "expected depth reduction on RTT spike: before={ramped}, after={}",
            pipe.current_depth()
        );
    }

    #[test]
    fn test_adaptive_pipeline_timeout_and_instability_backoff() {
        let mut pipe = peer::AdaptivePipeline::new(
            peer::PipelineConfig {
                initial_depth: 64,
                ..peer::PipelineConfig::default()
            },
            0,
        );
        assert_eq!(pipe.current_depth(), 64);
        pipe.on_timeout(10_000);
        assert_eq!(pipe.current_depth(), 32);
        assert_eq!(pipe.consecutive_timeouts(), 1);

        pipe.on_timeout(11_000);
        assert_eq!(pipe.current_depth(), 16);
        assert_eq!(pipe.consecutive_timeouts(), 2);

        pipe.on_peer_instability(12_000);
        assert_eq!(pipe.current_depth(), 8);
        pipe.on_timeout(13_000);
        assert_eq!(pipe.current_depth(), peer::DEFAULT_MIN_PIPELINE_DEPTH);
    }

    #[test]
    fn test_adaptive_pipeline_rtt_adjusted_timeout_bounds() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        // Initial timeout in 15-20 s range
        let t0 = pipe.request_timeout_ms();
        assert!((15_000..=20_000).contains(&t0));

        // Low stable RTT (15 ms) -> clamps to min_timeout_ms (5 s)
        for i in 1..=16u64 {
            pipe.on_block_received(16 * 1024, Some(15), i * 20);
        }
        assert_eq!(pipe.request_timeout_ms(), peer::DEFAULT_MIN_TIMEOUT_MS);

        // High RTT (10_000 ms) -> clamps to max_timeout_ms (30 s)
        let mut high = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        for i in 1..=16u64 {
            high.on_block_received(16 * 1024, Some(10_000), i * 100);
        }
        assert_eq!(high.request_timeout_ms(), peer::DEFAULT_MAX_TIMEOUT_MS);
    }

    #[test]
    fn test_adaptive_pipeline_overflow_and_zero_dt_safety() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 100);
        // Zero elapsed time and extreme values must not panic or overflow
        pipe.on_block_received(usize::MAX / 4, Some(u64::MAX), 100);
        pipe.on_block_received(16 * 1024, Some(0), 100);
        pipe.on_block_received(usize::MAX / 4, Some(u64::MAX), 1_000);
        assert!(pipe.current_depth() >= peer::DEFAULT_MIN_PIPELINE_DEPTH);
        assert!(pipe.current_depth() <= peer::DEFAULT_MAX_PIPELINE_DEPTH);
        let _ = pipe.compute_bdp_target_depth();
        let _ = pipe.request_timeout_ms();
    }

    #[test]
    fn test_adaptive_pipeline_timeout_reassignment_and_disconnect_release() {
        let meta = make_synthetic_meta(1, 32 * 1024, 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        let bf = vec![0b1000_0000];
        sched.set_peer_bitfield(1, &bf);
        sched.set_peer_bitfield(2, &bf);

        let r1 = sched.request_next_block(1, 1_000).unwrap();
        assert_eq!(r1.peer_id, 1);
        assert_eq!(r1.retries, 0);
        assert_eq!(sched.in_flight_count_for_peer(1), 1);

        // Before timeout (10s < 16s): nothing reaped
        assert!(sched.reap_timed_out_requests(1, 11_000, 16_000).is_empty());

        // At timeout (17s >= 16s): reaped and retry count incremented
        let expired = sched.reap_timed_out_requests(1, 17_000, 16_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].key, r1.key);
        assert_eq!(sched.in_flight_count_for_peer(1), 0);
        assert_eq!(sched.block_retry_count(r1.key.piece, r1.key.offset), 1);

        // Reassigned to peer 2 with retries == 1
        let r2 = sched.request_next_block(2, 17_100).unwrap();
        assert_eq!(r2.key, r1.key);
        assert_eq!(r2.peer_id, 2);
        assert_eq!(r2.retries, 1);

        // Disconnecting peer 2 releases its outstanding request immediately
        let released = sched.remove_peer(2);
        assert_eq!(released, vec![r2.key]);
        assert_eq!(sched.in_flight_count_for_peer(2), 0);
        assert_eq!(sched.availability[0], 1);
    }

    // ==================== P1: Rarest-First Piece Scheduler Tests ====================

    #[test]
    fn test_scheduler_availability_join_update_have_disconnect() {
        let meta = make_synthetic_meta(4, 16 * 1024, 64 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);

        sched.set_peer_bitfield(1, &[0b1111_0000]);
        assert_eq!(sched.availability, vec![1, 1, 1, 1]);

        sched.set_peer_bitfield(2, &[0b1100_0000]);
        assert_eq!(sched.availability, vec![2, 2, 1, 1]);

        // Duplicate Have must not inflate availability
        sched.set_peer_have(2, 0);
        assert_eq!(sched.availability, vec![2, 2, 1, 1]);

        // New Have increments accurately
        sched.set_peer_have(2, 2);
        assert_eq!(sched.availability, vec![2, 2, 2, 1]);

        // Bitfield replacement updates delta accurately
        sched.set_peer_bitfield(2, &[0b0001_0000]);
        assert_eq!(sched.availability, vec![1, 1, 1, 2]);

        // Disconnect decrements accurately
        sched.remove_peer(1);
        assert_eq!(sched.availability, vec![0, 0, 0, 1]);
        sched.remove_peer(2);
        assert_eq!(sched.availability, vec![0, 0, 0, 0]);
    }

    #[test]
    fn test_scheduler_excludes_completed_and_unavailable() {
        let meta = make_synthetic_meta(3, 16 * 1024, 48 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        // Peer 1 only has piece 1 (pieces 0 and 2 have availability 0)
        sched.set_peer_bitfield(1, &[0b0100_0000]);
        assert_eq!(sched.availability, vec![0, 1, 0]);

        let req = sched.request_next_block(1, 100).unwrap();
        assert_eq!(req.key.piece, 1);
        assert!(sched.request_next_block(1, 100).is_none());

        assert!(sched.mark_completed(1));
        assert!(sched.request_next_block(1, 200).is_none());
    }

    #[test]
    fn test_scheduler_malformed_truncated_oversized_bitfields() {
        // 5 pieces -> 1 byte needed, bottom 3 bits are spare bits
        let meta = make_synthetic_meta(5, 16 * 1024, 5 * 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);

        // Empty (truncated) bitfield -> safe, all zeros
        sched.set_peer_bitfield(1, &[]);
        assert_eq!(sched.availability, vec![0, 0, 0, 0, 0]);

        // Oversized bitfield with spare trailing bits all set (0xFF, 0xFF, 0xFF)
        sched.set_peer_bitfield(2, &[0xFF, 0xFF, 0xFF]);
        assert_eq!(sched.availability, vec![1, 1, 1, 1, 1]);

        // Out-of-range Have must be ignored safely
        sched.set_peer_have(2, 999);
        assert_eq!(sched.availability, vec![1, 1, 1, 1, 1]);

        // Disconnect cleans up cleanly
        sched.remove_peer(2);
        assert_eq!(sched.availability, vec![0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_scheduler_equal_rarity_starvation_avoidance() {
        let meta = make_synthetic_meta(4, 16 * 1024, 64 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1111_0000]);

        // Pick and release repeatedly: rotating cursor must visit all 4 equal-rarity pieces
        let mut visited = Vec::new();
        for _ in 0..4 {
            let p = sched.pick_next(&[0b1111_0000]).unwrap();
            visited.push(p);
            sched.release_piece(p);
        }
        assert_eq!(visited, vec![0, 1, 2, 3]);
    }

    #[test]
    fn test_scheduler_late_and_duplicate_block_no_corruption() {
        let meta = make_synthetic_meta(1, 32 * 1024, 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);

        let b0 = sched.request_next_block(1, 100).unwrap();
        let b1 = sched.request_next_block(1, 100).unwrap();

        let good_b0 = vec![0xAAu8; 16 * 1024];
        let corrupt_b0 = vec![0xFFu8; 16 * 1024];
        let good_b1 = vec![0xBBu8; 16 * 1024];

        // First valid arrival of block 0
        assert!(matches!(
            sched.on_block_received(1, b0.key.piece, b0.key.offset, &good_b0, 150),
            piece::BlockAcceptResult::Accepted {
                block_len: 16384,
                ..
            }
        ));

        // Late/duplicate arrival with different bytes must be ignored and NOT overwrite block 0
        assert!(matches!(
            sched.on_block_received(2, b0.key.piece, b0.key.offset, &corrupt_b0, 200),
            piece::BlockAcceptResult::DuplicateIgnored { .. }
        ));

        // Invalid unaligned offset or wrong length -> InvalidBlock
        assert_eq!(
            sched.on_block_received(1, 0, 123, &good_b0, 210),
            piece::BlockAcceptResult::InvalidBlock
        );
        assert_eq!(
            sched.on_block_received(1, 0, 0, &[1, 2, 3], 210),
            piece::BlockAcceptResult::InvalidBlock
        );

        // Final block arrives -> piece buffer must still contain 0xAA in first half!
        match sched.on_block_received(1, b1.key.piece, b1.key.offset, &good_b1, 220) {
            piece::BlockAcceptResult::PieceReady { data, .. } => {
                assert!(data[..16 * 1024].iter().all(|&x| x == 0xAA));
                assert!(data[16 * 1024..].iter().all(|&x| x == 0xBB));
            }
            other => panic!("expected PieceReady, got {other:?}"),
        }
    }

    #[test]
    fn test_scheduler_multi_piece_pipelining_and_active_bound() {
        let meta = make_synthetic_meta(10, 16 * 1024, 10 * 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_max_active_pieces(3);
        sched.set_peer_bitfield(1, &[0xFF, 0xC0]);

        let mut picked_pieces = Vec::new();
        for _ in 0..5 {
            if let Some(req) = sched.request_next_block(1, 100) {
                picked_pieces.push(req.key.piece);
            }
        }
        // Bounded to 3 active pieces; 4th request returns None while unrequested pieces exist outside bound
        assert_eq!(picked_pieces.len(), 3);
        assert!(!sched.is_endgame());
    }

    // ==================== P1: Block-Level Endgame Tests ====================

    #[test]
    fn test_endgame_enters_only_when_all_remaining_blocks_requested() {
        // 1 piece with 2 blocks (32 KiB)
        let meta = make_synthetic_meta(1, 32 * 1024, 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        sched.set_peer_bitfield(2, &[0b1000_0000]);

        assert!(!sched.is_endgame());
        let _b0 = sched.request_next_block(1, 1_000).unwrap();
        // Block 1 is still unrequested -> NOT endgame
        assert!(!sched.is_endgame());
        let _b1 = sched.request_next_block(1, 1_000).unwrap();
        // All remaining blocks are now requested -> endgame active!
        assert!(sched.is_endgame());
    }

    #[test]
    fn test_endgame_duplicate_requests_tracked_independently_per_peer() {
        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        sched.set_peer_bitfield(2, &[0b1000_0000]);

        let r1 = sched.request_next_block(1, 1_000).unwrap();
        assert!(sched.is_endgame());
        let r2 = sched.request_next_block(2, 1_500).unwrap();
        assert_eq!(r1.key, r2.key);
        assert_eq!(r1.peer_id, 1);
        assert_eq!(r2.peer_id, 2);
        assert_eq!(r1.requested_at_ms, 1_000);
        assert_eq!(r2.requested_at_ms, 1_500);
        assert_eq!(sched.total_in_flight(), 2);

        // Peer 2 cannot get a second duplicate of the exact same block it already has in-flight
        assert!(sched.request_next_block(2, 1_600).is_none());
    }

    #[test]
    fn test_endgame_first_valid_block_queues_cancel_for_other_peers() {
        let meta = make_synthetic_meta(1, 32 * 1024, 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        sched.set_peer_bitfield(2, &[0b1000_0000]);
        sched.set_peer_bitfield(3, &[0b1000_0000]);

        let b0_p1 = sched.request_next_block(1, 1_000).unwrap();
        let _b1_p1 = sched.request_next_block(1, 1_000).unwrap();
        assert!(sched.is_endgame());

        // Peer 2 and Peer 3 duplicate block 0
        let b0_p2 = sched.request_next_block(2, 1_100).unwrap();
        assert_eq!(b0_p2.key, b0_p1.key);
        let _b1_p3 = sched.request_next_block(3, 1_100).unwrap();

        // Peer 2 wins block 0 first -> CANCEL must be queued for Peer 1!
        let payload = vec![0x55u8; 16 * 1024];
        match sched.on_block_received(2, b0_p2.key.piece, b0_p2.key.offset, &payload, 1_200) {
            piece::BlockAcceptResult::Accepted { cancel_targets, .. } => {
                assert_eq!(cancel_targets, vec![(1, b0_p1.key)]);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
        assert_eq!(sched.drain_pending_cancels(1), vec![b0_p1.key]);
        assert!(sched.drain_pending_cancels(1).is_empty());
    }

    #[test]
    fn test_endgame_late_duplicate_ignored_single_write_and_completion() {
        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        sched.set_peer_bitfield(2, &[0b1000_0000]);

        let r1 = sched.request_next_block(1, 1_000).unwrap();
        let r2 = sched.request_next_block(2, 1_050).unwrap();
        assert_eq!(r1.key, r2.key);

        let data = vec![0x77u8; 16 * 1024];
        let mut disk_writes = 0usize;

        // First peer delivers -> PieceReady (1 disk write)
        match sched.on_block_received(1, 0, 0, &data, 1_100) {
            piece::BlockAcceptResult::PieceReady {
                piece_idx,
                cancel_targets,
                ..
            } => {
                assert_eq!(piece_idx, 0);
                assert_eq!(cancel_targets, vec![(2, r2.key)]);
                disk_writes += 1;
            }
            other => panic!("expected PieceReady, got {other:?}"),
        }

        // Second peer delivers late duplicate while verifying -> DuplicateIgnored (0 extra disk writes)
        assert!(matches!(
            sched.on_block_received(2, 0, 0, &data, 1_150),
            piece::BlockAcceptResult::DuplicateIgnored { .. }
        ));
        assert_eq!(disk_writes, 1);

        // Finalize completion -> exactly 1 completion increment, second call returns false
        assert!(sched.finish_verified_piece(0));
        assert!(!sched.finish_verified_piece(0));
        assert_eq!(sched.completed_count, 1);
    }

    #[test]
    fn test_endgame_exits_cleanly_on_completion() {
        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        let _ = sched.request_next_block(1, 1_000).unwrap();
        assert!(sched.is_endgame());

        let data = vec![0x11u8; 16 * 1024];
        assert!(matches!(
            sched.on_block_received(1, 0, 0, &data, 1_100),
            piece::BlockAcceptResult::PieceReady { .. }
        ));
        assert!(sched.finish_verified_piece(0));
        assert!(sched.is_done());
        assert!(!sched.is_endgame());
    }

    #[test]
    fn test_endgame_exits_cleanly_on_cancellation() {
        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        let _ = sched.request_next_block(1, 1_000).unwrap();
        assert!(sched.is_endgame());

        sched.cancel();
        assert!(sched.is_canceled());
        assert!(!sched.is_endgame());
        assert_eq!(sched.total_in_flight(), 0);
        assert!(sched.request_next_block(1, 1_200).is_none());
    }

    // ==================== Download Only (True Leecher-Only) Tests ====================

    #[test]
    fn test_download_only_blocks_outbound_piece_message() {
        let piece_msg = peer::PeerMsg::Piece {
            index: 0,
            begin: 0,
            block: vec![1, 2, 3, 4],
        };
        assert_eq!(
            peer::PeerConn::validate_outbound(peer::TransferMode::DownloadOnly, &piece_msg),
            Err(peer::OutboundBlocked::PieceUploadForbidden)
        );
        let mut guard = peer::PeerUploadGuard::new(peer::TransferMode::DownloadOnly);
        assert_eq!(
            guard.check_outbound(&piece_msg),
            Err(peer::OutboundBlocked::PieceUploadForbidden)
        );
        assert_eq!(guard.blocked_pieces(), 1);
    }

    #[test]
    fn test_download_only_blocks_incoming_request_and_unchoke() {
        let mut guard = peer::PeerUploadGuard::new(peer::TransferMode::DownloadOnly);
        assert_eq!(
            guard.handle_incoming_request(0, 0, 16_384),
            Err(peer::OutboundBlocked::PieceUploadForbidden)
        );
        assert_eq!(guard.blocked_requests(), 1);
        assert!(!guard.allow_unchoke());
        assert_eq!(guard.blocked_unchokes(), 1);
        assert_eq!(
            peer::PeerConn::validate_outbound(
                peer::TransferMode::DownloadOnly,
                &peer::PeerMsg::Unchoke
            ),
            Err(peer::OutboundBlocked::UnchokeForbiddenInDownloadOnly)
        );
    }

    #[test]
    fn test_download_only_allows_control_messages() {
        let control_msgs = [
            peer::PeerMsg::KeepAlive,
            peer::PeerMsg::Choke,
            peer::PeerMsg::Interested,
            peer::PeerMsg::NotInterested,
            peer::PeerMsg::Have(0),
            peer::PeerMsg::Bitfield(vec![0x80]),
            peer::PeerMsg::Request {
                index: 0,
                begin: 0,
                length: 16_384,
            },
            peer::PeerMsg::Cancel {
                index: 0,
                begin: 0,
                length: 16_384,
            },
            peer::PeerMsg::Extended {
                ext_id: 0,
                payload: vec![b'd', b'e'],
            },
        ];
        for msg in &control_msgs {
            assert_eq!(
                peer::PeerConn::validate_outbound(peer::TransferMode::DownloadOnly, msg),
                Ok(())
            );
        }
    }

    #[test]
    fn test_download_only_default_spec_mode() {
        let spec = DownloadSpec::new("magnet:?xt=urn:btih:00", "/tmp");
        assert!(spec.download_only);
        assert_eq!(
            peer::TransferMode::default(),
            peer::TransferMode::DownloadOnly
        );
    }

    #[test]
    fn test_download_only_wire_loopback_never_emits_piece_and_stops_on_complete() {
        use std::io::Read;

        let piece_len = 16 * 1024usize;
        let payload: Vec<u8> = (0..(piece_len * 2))
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let mut piece_hashes = Vec::new();
        for chunk in payload.chunks(piece_len) {
            piece_hashes.extend_from_slice(&tls::sha1(chunk));
        }
        let info = bencode::BVal::Dict(vec![
            (
                b"length".as_slice(),
                bencode::BVal::Int(payload.len() as i64),
            ),
            (b"name".as_slice(), bencode::BVal::Bytes(b"dl_only.bin")),
            (
                b"piece length".as_slice(),
                bencode::BVal::Int(piece_len as i64),
            ),
            (b"pieces".as_slice(), bencode::BVal::Bytes(&piece_hashes)),
        ]);
        let info_bytes = bencode::encode_bencode(&info);
        let ih = tls::sha1(&info_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let payload_srv = Arc::new(payload.clone());
        let saw_piece_upload = Arc::new(AtomicBool::new(false));
        let saw_unchoke = Arc::new(AtomicBool::new(false));
        let saw_piece_c = Arc::clone(&saw_piece_upload);
        let saw_unchoke_c = Arc::clone(&saw_unchoke);

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hs = [0u8; 68];
            sock.read_exact(&mut hs).unwrap();
            let resp_hs = peer::Handshake::new(ih, *b"-UT3500-000000000002").encode();
            sock.write_all(&resp_hs).unwrap();
            sock.write_all(&peer::PeerMsg::Bitfield(vec![0b1100_0000]).encode())
                .unwrap();
            sock.write_all(&peer::PeerMsg::Unchoke.encode()).unwrap();
            // Actively solicit an upload from Unduh by sending Interested + Request!
            sock.write_all(&peer::PeerMsg::Interested.encode()).unwrap();
            sock.write_all(
                &peer::PeerMsg::Request {
                    index: 0,
                    begin: 0,
                    length: 16_384,
                }
                .encode(),
            )
            .unwrap();

            loop {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    break;
                }
                match peer::PeerMsg::decode(&body) {
                    Ok(peer::PeerMsg::Piece { .. }) => {
                        saw_piece_c.store(true, core::sync::atomic::Ordering::Relaxed);
                    }
                    Ok(peer::PeerMsg::Unchoke) => {
                        saw_unchoke_c.store(true, core::sync::atomic::Ordering::Relaxed);
                    }
                    Ok(peer::PeerMsg::Request {
                        index,
                        begin,
                        length,
                    }) => {
                        let off = index as usize * piece_len + begin as usize;
                        let end = (off + length as usize).min(payload_srv.len());
                        let msg = peer::PeerMsg::Piece {
                            index,
                            begin,
                            block: payload_srv[off..end].to_vec(),
                        };
                        if sock.write_all(&msg.encode()).is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        });

        let tr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tr_addr = tr_listener.local_addr().unwrap();
        let tr_srv = thread::spawn(move || {
            let (mut s, _) = tr_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&[127, 0, 0, 1]);
            compact[4..6].copy_from_slice(&peer_addr.port().to_be_bytes());
            let body = bencode::encode_bencode(&bencode::BVal::Dict(vec![
                (b"interval".as_slice(), bencode::BVal::Int(60)),
                (b"peers".as_slice(), bencode::BVal::Bytes(&compact)),
            ]));
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        });

        let out_dir = format!("/tmp/unduh_bt_dlonly_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&out_dir);
        let mut meta = bencode::TorrentMeta::from_info_dict(&info_bytes, ih, vec![]).unwrap();
        meta.trackers.push(format!("http://{tr_addr}/announce"));

        let cancel = Arc::new(AtomicBool::new(false));
        let out = piece::download_torrent_with_mode(
            piece::TorrentSource::Meta(meta),
            &out_dir,
            1,
            peer::TransferMode::DownloadOnly,
            &cancel,
            |_| {},
        )
        .unwrap();
        let _ = tr_srv.join();
        let _ = srv.join();

        assert!(!saw_piece_upload.load(core::sync::atomic::Ordering::Relaxed));
        assert!(!saw_unchoke.load(core::sync::atomic::Ordering::Relaxed));
        let got = std::fs::read(&out.output_path).unwrap();
        assert_eq!(tls::sha256(&got), tls::sha256(&payload));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    // ==================== Phase 5: Audit Reliability & NEON Regression Tests ====================

    #[test]
    fn test_frame_reader_1byte_split_header_and_body() {
        let mut reader = peer::FrameReader::new();
        let m1 = peer::PeerMsg::KeepAlive;
        let m2 = peer::PeerMsg::Have(42);
        let m3 = peer::PeerMsg::Piece {
            index: 3,
            begin: 16_384,
            block: vec![0xAB; 512],
        };
        let mut wire = Vec::new();
        wire.extend_from_slice(&m1.encode());
        wire.extend_from_slice(&m2.encode());
        wire.extend_from_slice(&m3.encode());

        let mut decoded = Vec::new();
        for &b in &wire {
            reader.push_bytes(&[b]);
            while let Some(msg) = reader.try_pop_msg().unwrap() {
                decoded.push(msg);
            }
        }
        assert_eq!(decoded, vec![m1, m2, m3]);
        assert_eq!(reader.buffered_len(), 0);
    }

    #[test]
    fn test_frame_reader_oversized_length_rejected_before_body() {
        let mut reader = peer::FrameReader::with_max_msg_len(1024);
        let hdr = (1025u32).to_be_bytes();
        reader.push_bytes(&hdr[..2]);
        assert_eq!(reader.try_pop_msg().unwrap(), None);
        reader.push_bytes(&hdr[2..]);
        let err = reader.try_pop_msg().unwrap_err();
        assert!(err.contains("too large"), "unexpected error: {err}");
    }

    #[test]
    fn test_nonblocking_peer_conn_stalled_half_frame_returns_within_50ms() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_c = Arc::clone(&done);

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Send only 2 bytes of a 4-byte length prefix and then stall!
            sock.write_all(&[0x00, 0x00]).unwrap();
            while !done_c.load(core::sync::atomic::Ordering::Relaxed) {
                thread::sleep(std::time::Duration::from_millis(10));
            }
        });

        let paddr = tracker::PeerAddr {
            ip: [127, 0, 0, 1],
            port: addr.port(),
        };
        let mut conn = peer::PeerConn::connect(&paddr, 2_000).unwrap();
        conn.set_nonblocking(true).unwrap();

        // First poll wakes for the 2 partial header bytes; pump_rx must NOT block!
        let t0 = std::time::Instant::now();
        let _ = conn.poll_io(50).unwrap();
        let mut msgs = Vec::new();
        let eof = conn.pump_rx_nonblocking(&mut msgs, 16).unwrap();
        assert!(!eof);
        assert!(msgs.is_empty());

        // Second poll with 50 ms timeout must return promptly without blocking on the stalled peer.
        let ev = conn.poll_io(50).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(!ev.readable);
        assert!(
            elapsed_ms < 500,
            "stalled partial header blocked event loop for {elapsed_ms} ms"
        );

        done.store(true, core::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();
    }

    #[test]
    fn test_nonblocking_peer_conn_stalled_mid_payload_returns_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let release_c = Arc::clone(&release);

        let full_msg = peer::PeerMsg::Piece {
            index: 1,
            begin: 0,
            block: vec![0x5A; 16 * 1024],
        };
        let encoded = full_msg.encode();
        let split_at = 4 + 100; // header + partial payload
        let enc_srv = encoded.clone();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.write_all(&enc_srv[..split_at]).unwrap();
            while !release_c.load(core::sync::atomic::Ordering::Relaxed) {
                thread::sleep(std::time::Duration::from_millis(10));
            }
            sock.write_all(&enc_srv[split_at..]).unwrap();
            thread::sleep(std::time::Duration::from_millis(50));
        });

        let paddr = tracker::PeerAddr {
            ip: [127, 0, 0, 1],
            port: addr.port(),
        };
        let mut conn = peer::PeerConn::connect(&paddr, 2_000).unwrap();
        conn.set_nonblocking(true).unwrap();

        let t0 = std::time::Instant::now();
        let _ = conn.poll_io(50).unwrap();
        let mut msgs = Vec::new();
        assert!(!conn.pump_rx_nonblocking(&mut msgs, 16).unwrap());
        assert!(msgs.is_empty());
        assert!(t0.elapsed().as_millis() < 500);

        // Now release remaining payload bytes and verify complete frame assembly.
        release.store(true, core::sync::atomic::Ordering::Relaxed);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while msgs.is_empty() && std::time::Instant::now() < deadline {
            let ev = conn.poll_io(50).unwrap();
            if ev.readable || ev.hup {
                let _ = conn.pump_rx_nonblocking(&mut msgs, 16).unwrap();
            }
        }
        assert_eq!(msgs, vec![full_msg]);
        let _ = srv.join();
    }

    #[test]
    fn test_nonblocking_tx_queue_partial_write_and_bound() {
        let mut tx = peer::TxQueue::with_capacity_limit(128);
        assert!(tx.is_empty());
        tx.enqueue(&[1u8; 80]).unwrap();
        assert_eq!(tx.pending_len(), 80);
        tx.advance(30);
        assert_eq!(tx.pending_len(), 50);
        assert_eq!(tx.pending_slice().len(), 50);
        // Overflow rejected cleanly
        assert!(tx.enqueue(&[2u8; 80]).is_err());
        tx.advance(50);
        assert!(tx.is_empty());
        // After draining, full capacity is available again
        tx.enqueue(&[3u8; 128]).unwrap();
        assert_eq!(tx.pending_len(), 128);
    }

    #[test]
    fn test_nonblocking_peer_conn_eof_and_error_handling() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.write_all(&peer::PeerMsg::Unchoke.encode()).unwrap();
            drop(sock); // clean EOF immediately after message
        });

        let paddr = tracker::PeerAddr {
            ip: [127, 0, 0, 1],
            port: addr.port(),
        };
        let mut conn = peer::PeerConn::connect(&paddr, 2_000).unwrap();
        conn.set_nonblocking(true).unwrap();

        let mut msgs = Vec::new();
        let mut saw_eof = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !saw_eof && std::time::Instant::now() < deadline {
            let ev = conn.poll_io(50).unwrap();
            if ev.readable || ev.hup {
                saw_eof = conn.pump_rx_nonblocking(&mut msgs, 16).unwrap();
            }
        }
        assert_eq!(msgs, vec![peer::PeerMsg::Unchoke]);
        assert!(saw_eof);
        let _ = srv.join();
    }

    #[test]
    fn test_verify_and_commit_piece_disk_write_failure_clears_verifying_and_reschedules() {
        let data = vec![0x33u8; 16 * 1024];
        let hash = tls::sha1(&data);
        let mut meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        meta.pieces[0] = hash;

        let sched = sys::Mutex::new(piece::PieceScheduler::new(&meta));
        sched.lock().set_peer_bitfield(1, &[0b1000_0000]);
        let req = sched.lock().request_next_block(1, 100).unwrap();
        assert_eq!(req.key.piece, 0);

        let res = sched.lock().on_block_received(1, 0, 0, &data, 120);
        assert!(matches!(res, piece::BlockAcceptResult::PieceReady { .. }));
        assert!(sched.lock().is_verifying(0));

        // Simulate disk I/O error (ENOSPC/EIO): guard MUST clear verifying[0]!
        let err = piece::verify_and_commit_piece(&sched, 0, &hash, &data, |_| {
            Err(String::from("simulated ENOSPC"))
        });
        assert!(err.is_err());
        assert!(!sched.lock().is_verifying(0));
        assert!(!sched.lock().completed[0]);

        // Piece must be immediately re-schedulable and complete on retry.
        let req2 = sched.lock().request_next_block(1, 200).unwrap();
        assert_eq!(req2.key.piece, 0);
        let res2 = sched.lock().on_block_received(1, 0, 0, &data, 220);
        assert!(matches!(res2, piece::BlockAcceptResult::PieceReady { .. }));
        let committed =
            piece::verify_and_commit_piece(&sched, 0, &hash, &data, |_| Ok(())).unwrap();
        assert!(committed);
        assert!(sched.lock().is_done());
        assert!(!sched.lock().is_verifying(0));
    }

    #[test]
    fn test_verify_and_commit_piece_hash_mismatch_clears_verifying() {
        let good = vec![0x44u8; 16 * 1024];
        let bad = vec![0x99u8; 16 * 1024];
        let hash = tls::sha1(&good);
        let mut meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        meta.pieces[0] = hash;

        let sched = sys::Mutex::new(piece::PieceScheduler::new(&meta));
        sched.lock().set_peer_bitfield(1, &[0b1000_0000]);
        let _ = sched.lock().request_next_block(1, 100).unwrap();
        let _ = sched.lock().on_block_received(1, 0, 0, &bad, 120);
        assert!(sched.lock().is_verifying(0));

        let committed =
            piece::verify_and_commit_piece(&sched, 0, &hash, &bad, |_| panic!("must not write"))
                .unwrap();
        assert!(!committed);
        assert!(!sched.lock().is_verifying(0));
        assert!(!sched.lock().completed[0]);
        assert!(sched.lock().request_next_block(1, 200).is_some());
    }

    #[test]
    fn test_scheduler_max_active_pieces_orphan_eviction_prevents_deadlock() {
        // 70 pieces, 2 blocks each (32 KiB). max_active_pieces = 64.
        let num_pieces = 70usize;
        let meta = make_synthetic_meta(num_pieces, 32 * 1024, (num_pieces as u64) * 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_max_active_pieces(64);

        // Peer 1 has pieces 0..64. Activate all 64 pieces and receive block 0 of each.
        let mut bf1 = vec![0u8; (num_pieces + 7) / 8];
        for p in 0..64 {
            piece::set_peer_piece(&mut bf1, p);
        }
        sched.set_peer_bitfield(1, &bf1);

        let block_data = vec![0x11u8; 16 * 1024];
        for _ in 0..64 {
            // Request block 0 and block 1; complete block 0 so the piece stays active with partial data.
            let r0 = sched.request_next_block(1, 100).unwrap();
            let _r1 = sched.request_next_block(1, 100).unwrap();
            let _ = sched.on_block_received(1, r0.key.piece, r0.key.offset, &block_data, 110);
        }
        assert_eq!(sched.active_piece_count(), 64);

        // Peer 1 disconnects: all 64 active pieces now have availability == 0 and zero in-flight!
        let _ = sched.remove_peer(1);
        assert_eq!(sched.total_in_flight(), 0);
        for p in 0..64 {
            assert_eq!(sched.availability[p], 0);
        }

        // Peer 2 connects with pieces 64..70. Scheduler MUST evict orphaned pieces and schedule!
        let mut bf2 = vec![0u8; (num_pieces + 7) / 8];
        for p in 64..70 {
            piece::set_peer_piece(&mut bf2, p);
        }
        sched.set_peer_bitfield(2, &bf2);

        let req = sched
            .request_next_block(2, 200)
            .expect("scheduler deadlocked on max_active_pieces exhaustion");
        assert!((64..70).contains(&req.key.piece));
        assert!(sched.active_piece_count() <= 64);
    }

    #[test]
    fn test_scheduler_never_evicts_in_flight_or_verifying_pieces() {
        let meta = make_synthetic_meta(4, 32 * 1024, 4 * 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_max_active_pieces(2);

        // Peer 1 holds pieces 0 & 1 with active in-flight requests.
        sched.set_peer_bitfield(1, &[0b1100_0000]);
        let _ = sched.request_next_block(1, 100).unwrap();
        let _ = sched.request_next_block(1, 100).unwrap();
        let _ = sched.request_next_block(1, 100).unwrap();
        assert_eq!(sched.active_piece_count(), 2);
        assert_eq!(sched.total_in_flight(), 3);

        // Peer 2 only has pieces 2 & 3, but both active pieces have live in-flight requests -> MUST NOT evict!
        sched.set_peer_bitfield(2, &[0b0011_0000]);
        assert!(sched.request_next_block(2, 110).is_none());
        assert_eq!(sched.active_piece_count(), 2);
        assert_eq!(sched.total_in_flight(), 3);
    }

    #[test]
    fn test_concurrent_endgame_barrier_race_single_piece_ready_and_completion() {
        use std::sync::Barrier;

        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let sched = Arc::new(sys::Mutex::new(piece::PieceScheduler::new(&meta)));
        for pid in 1..=4u64 {
            sched.lock().set_peer_bitfield(pid, &[0b1000_0000]);
        }
        // Assign the single block to all 4 peers (1 normal + 3 endgame duplicates).
        for pid in 1..=4u64 {
            let r = sched.lock().request_next_block(pid, 1_000).unwrap();
            assert_eq!(r.key.piece, 0);
        }
        assert!(sched.lock().is_endgame());
        assert_eq!(sched.lock().total_in_flight(), 4);

        let barrier = Arc::new(Barrier::new(4));
        let ready_count = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let dup_count = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let finish_count = Arc::new(core::sync::atomic::AtomicUsize::new(0));

        let mut threads = Vec::new();
        for pid in 1..=4u64 {
            let s = Arc::clone(&sched);
            let b = Arc::clone(&barrier);
            let rc = Arc::clone(&ready_count);
            let dc = Arc::clone(&dup_count);
            let fc = Arc::clone(&finish_count);
            threads.push(thread::spawn(move || {
                let data = vec![0x7Au8; 16 * 1024];
                b.wait();
                let res = s.lock().on_block_received(pid, 0, 0, &data, 1_050);
                match res {
                    piece::BlockAcceptResult::PieceReady { cancel_targets, .. } => {
                        rc.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
                        assert_eq!(cancel_targets.len(), 3);
                        if s.lock().finish_verified_piece(0) {
                            fc.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    piece::BlockAcceptResult::DuplicateIgnored { .. } => {
                        dc.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
                    }
                    other => panic!("unexpected result: {other:?}"),
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(ready_count.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(dup_count.load(core::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(finish_count.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert!(sched.lock().is_done());
        assert!(!sched.lock().is_endgame());
    }

    #[test]
    fn test_scheduler_max_block_retries_enforced_without_infinite_churn() {
        let meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_max_block_retries(3);
        sched.set_peer_bitfield(1, &[0b1000_0000]);

        for attempt in 0..3u64 {
            let t_req = 1_000 + attempt * 20_000;
            let req = sched.request_next_block(1, t_req).unwrap();
            assert_eq!(req.retries, attempt as u32);
            let expired = sched.reap_timed_out_requests(1, t_req + 16_000, 16_000);
            assert_eq!(expired.len(), 1);
        }
        assert!(sched.is_block_retry_exhausted(0, 0));
        // Must NOT keep scheduling an exhausted block forever!
        assert!(sched.request_next_block(1, 100_000).is_none());
        assert!(!sched.is_endgame());
    }

    #[test]
    fn test_scheduler_steers_retry_away_from_timed_out_peer() {
        let meta = make_synthetic_meta(1, 32 * 1024, 32 * 1024);
        let mut sched = piece::PieceScheduler::new(&meta);
        sched.set_peer_bitfield(1, &[0b1000_0000]);
        sched.set_peer_bitfield(2, &[0b1000_0000]);

        // Peer 1 requests block 0 and times out.
        let r0 = sched.request_next_block(1, 1_000).unwrap();
        assert_eq!(r0.key.offset, 0);
        assert_eq!(sched.reap_timed_out_requests(1, 18_000, 16_000).len(), 1);

        // When Peer 1 asks again, it prefers fresh block 1 (where it has 0 failures) over block 0.
        let r1 = sched.request_next_block(1, 18_100).unwrap();
        assert_eq!(r1.key.offset, 16 * 1024);
        // Peer 2 cleanly picks up block 0.
        let r2 = sched.request_next_block(2, 18_100).unwrap();
        assert_eq!(r2.key.offset, 0);
        assert_eq!(r2.retries, 1);
    }

    #[test]
    fn test_adaptive_pipeline_missing_rtt_does_not_poison_min_rtt() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        // Feed 10 blocks with missing RTT (None) -> min_rtt_ms and ewma_rtt_ms must remain untouched.
        for i in 1..=10u64 {
            pipe.on_block_received(16 * 1024, None, i * 50);
        }
        assert_eq!(pipe.min_rtt_ms(), None);
        assert_eq!(pipe.ewma_rtt_ms(), 0);
        assert!(pipe.ewma_throughput_bps() > 0);

        // Now establish real 120 ms RTT, then receive a None-RTT block -> min_rtt_ms stays 120, not 10!
        for i in 1..=6u64 {
            pipe.on_block_received(16 * 1024, Some(120), 1_000 + i * 50);
        }
        assert_eq!(pipe.min_rtt_ms(), Some(120));
        pipe.on_block_received(16 * 1024, None, 1_400);
        assert_eq!(pipe.min_rtt_ms(), Some(120));
    }

    #[test]
    fn test_adaptive_pipeline_windowed_min_rtt_aging() {
        let mut pipe = peer::AdaptivePipeline::new(peer::PipelineConfig::default(), 0);
        pipe.on_block_received(16 * 1024, Some(10), 100);
        assert_eq!(pipe.min_rtt_ms(), Some(10));

        // Sustained 80 ms RTT for > 15 s -> windowed min_rtt_ms must age upward from 10 ms.
        for i in 1..=20u64 {
            pipe.on_block_received(16 * 1024, Some(80), 1_000 + i * 1_000);
        }
        assert!(
            pipe.min_rtt_ms().unwrap() > 10,
            "expected min_rtt_ms to age past 10ms, got {:?}",
            pipe.min_rtt_ms()
        );
    }

    #[test]
    fn test_adaptive_pipeline_timeout_batch_single_halving() {
        let mut pipe = peer::AdaptivePipeline::new(
            peer::PipelineConfig {
                initial_depth: 64,
                ..peer::PipelineConfig::default()
            },
            0,
        );
        // A batch of 32 simultaneous timeouts must halve depth ONCE (64 -> 32), not collapse to 8!
        pipe.on_timeout_batch(32, 10_000);
        assert_eq!(pipe.current_depth(), 32);
        assert_eq!(pipe.consecutive_timeouts(), 1);

        // Another timeout within the 500 ms cooldown must not double-halve.
        pipe.on_timeout_batch(16, 10_100);
        assert_eq!(pipe.current_depth(), 32);
    }

    #[test]
    fn test_adaptive_pipeline_rtt_backoff_rate_limited_in_burst() {
        let mut pipe = peer::AdaptivePipeline::new(
            peer::PipelineConfig {
                initial_depth: 64,
                ..peer::PipelineConfig::default()
            },
            0,
        );
        // Establish baseline 20 ms RTT
        for i in 1..=8u64 {
            pipe.on_block_received(16 * 1024, Some(20), i * 30);
        }
        let before = pipe.current_depth();
        assert!(before >= 32);

        // Burst of 16 high-RTT blocks within 16 ms: must back off at most ONCE (not collapse to min_depth).
        for i in 0..16u64 {
            pipe.on_block_received(16 * 1024, Some(400), 1_000 + i);
        }
        let after = pipe.current_depth();
        assert!(after < before);
        assert!(
            after >= (before * 3 / 4).saturating_sub(1),
            "burst collapsed depth too aggressively: before={before}, after={after}"
        );
    }

    #[test]
    fn test_verified_progress_never_exceeds_total_after_hash_failure() {
        let good = vec![0x66u8; 16 * 1024];
        let bad = vec![0xEEu8; 16 * 1024];
        let hash = tls::sha1(&good);
        let mut meta = make_synthetic_meta(1, 16 * 1024, 16 * 1024);
        meta.pieces[0] = hash;

        let sched = sys::Mutex::new(piece::PieceScheduler::new(&meta));
        sched.lock().set_peer_bitfield(1, &[0b1000_0000]);
        let mut verified_bytes = 0u64;

        // First attempt: corrupt piece fails SHA-1 -> verified_bytes stays 0.
        let _ = sched.lock().request_next_block(1, 100).unwrap();
        let _ = sched.lock().on_block_received(1, 0, 0, &bad, 110);
        if piece::verify_and_commit_piece(&sched, 0, &hash, &bad, |_| Ok(())).unwrap() {
            verified_bytes += bad.len() as u64;
        }
        assert_eq!(verified_bytes, 0);

        // Second attempt: valid piece passes SHA-1 -> verified_bytes == total_length.
        let _ = sched.lock().request_next_block(1, 200).unwrap();
        let _ = sched.lock().on_block_received(1, 0, 0, &good, 210);
        if piece::verify_and_commit_piece(&sched, 0, &hash, &good, |_| Ok(())).unwrap() {
            verified_bytes += good.len() as u64;
        }
        assert_eq!(verified_bytes, meta.total_length);
    }

    #[test]
    fn test_idle_workers_pick_up_dynamic_ut_pex_peer_end_to_end() {
        use std::io::Read;

        let piece_len = 16 * 1024usize;
        let payload: Vec<u8> = (0..(piece_len * 2))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let mut piece_hashes = Vec::new();
        for chunk in payload.chunks(piece_len) {
            piece_hashes.extend_from_slice(&tls::sha1(chunk));
        }
        let info = bencode::BVal::Dict(vec![
            (
                b"length".as_slice(),
                bencode::BVal::Int(payload.len() as i64),
            ),
            (b"name".as_slice(), bencode::BVal::Bytes(b"pex_test.bin")),
            (
                b"piece length".as_slice(),
                bencode::BVal::Int(piece_len as i64),
            ),
            (b"pieces".as_slice(), bencode::BVal::Bytes(&piece_hashes)),
        ]);
        let info_bytes = bencode::encode_bencode(&info);
        let ih = tls::sha1(&info_bytes);

        // Peer B only has piece 1 (NOT listed in tracker; discovered ONLY via ut_pex from Peer A!)
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let payload_b = Arc::new(payload.clone());
        let srv_b = thread::spawn(move || {
            let (mut sock, _) = listener_b.accept().unwrap();
            let mut hs = [0u8; 68];
            sock.read_exact(&mut hs).unwrap();
            sock.write_all(&peer::Handshake::new(ih, *b"-UT3500-00000000000B").encode())
                .unwrap();
            // Bitfield: only piece 1 (0b0100_0000)
            sock.write_all(&peer::PeerMsg::Bitfield(vec![0b0100_0000]).encode())
                .unwrap();
            sock.write_all(&peer::PeerMsg::Unchoke.encode()).unwrap();
            loop {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    break;
                }
                if let Ok(peer::PeerMsg::Request {
                    index,
                    begin,
                    length,
                }) = peer::PeerMsg::decode(&body)
                {
                    let off = index as usize * piece_len + begin as usize;
                    let end = (off + length as usize).min(payload_b.len());
                    let msg = peer::PeerMsg::Piece {
                        index,
                        begin,
                        block: payload_b[off..end].to_vec(),
                    };
                    if sock.write_all(&msg.encode()).is_err() {
                        break;
                    }
                }
            }
        });

        // Peer A only has piece 0, and sends ut_pex advertising Peer B after 80 ms!
        let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let payload_a = Arc::new(payload.clone());
        let srv_a = thread::spawn(move || {
            let (mut sock, _) = listener_a.accept().unwrap();
            let mut hs = [0u8; 68];
            sock.read_exact(&mut hs).unwrap();
            sock.write_all(&peer::Handshake::new(ih, *b"-UT3500-00000000000A").encode())
                .unwrap();
            // Bitfield: only piece 0 (0b1000_0000)
            sock.write_all(&peer::PeerMsg::Bitfield(vec![0b1000_0000]).encode())
                .unwrap();
            sock.write_all(&peer::PeerMsg::Unchoke.encode()).unwrap();

            // Delay slightly so idle worker threads have already checked the empty queue once
            thread::sleep(std::time::Duration::from_millis(80));
            let mut compact_b = [0u8; 6];
            compact_b[0..4].copy_from_slice(&[127, 0, 0, 1]);
            compact_b[4..6].copy_from_slice(&addr_b.port().to_be_bytes());
            let pex_payload = bencode::encode_bencode(&bencode::BVal::Dict(vec![(
                b"added".as_slice(),
                bencode::BVal::Bytes(&compact_b),
            )]));
            sock.write_all(
                &peer::PeerMsg::Extended {
                    ext_id: peer::LOCAL_UT_PEX_ID,
                    payload: pex_payload,
                }
                .encode(),
            )
            .unwrap();

            loop {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    break;
                }
                if let Ok(peer::PeerMsg::Request {
                    index,
                    begin,
                    length,
                }) = peer::PeerMsg::decode(&body)
                {
                    let off = index as usize * piece_len + begin as usize;
                    let end = (off + length as usize).min(payload_a.len());
                    let msg = peer::PeerMsg::Piece {
                        index,
                        begin,
                        block: payload_a[off..end].to_vec(),
                    };
                    if sock.write_all(&msg.encode()).is_err() {
                        break;
                    }
                }
            }
        });

        // Tracker returns ONLY Peer A
        let tr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tr_addr = tr_listener.local_addr().unwrap();
        let tr_srv = thread::spawn(move || {
            let (mut s, _) = tr_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let mut compact_a = [0u8; 6];
            compact_a[0..4].copy_from_slice(&[127, 0, 0, 1]);
            compact_a[4..6].copy_from_slice(&addr_a.port().to_be_bytes());
            let body = bencode::encode_bencode(&bencode::BVal::Dict(vec![
                (b"interval".as_slice(), bencode::BVal::Int(60)),
                (b"peers".as_slice(), bencode::BVal::Bytes(&compact_a)),
            ]));
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        });

        let out_dir = format!("/tmp/unduh_bt_pex_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&out_dir);
        let mut meta = bencode::TorrentMeta::from_info_dict(&info_bytes, ih, vec![]).unwrap();
        meta.trackers.push(format!("http://{tr_addr}/announce"));

        let cancel = Arc::new(AtomicBool::new(false));
        let out = piece::download_torrent_with_mode(
            piece::TorrentSource::Meta(meta),
            &out_dir,
            2,
            peer::TransferMode::DownloadOnly,
            &cancel,
            |_| {},
        )
        .unwrap();
        let _ = tr_srv.join();
        let _ = srv_a.join();
        let _ = srv_b.join();

        let got = std::fs::read(&out.output_path).unwrap();
        assert_eq!(tls::sha256(&got), tls::sha256(&payload));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn test_ext_handshake_reqq_download_only_and_remote_clamp() {
        // DownloadOnly advertises reqq = 0
        let dl_only_bytes = peer::build_ext_handshake_with_mode(
            peer::LOCAL_UT_METADATA_ID,
            peer::LOCAL_UT_PEX_ID,
            None,
            peer::TransferMode::DownloadOnly,
        );
        let (dl_val, _) = bencode::parse_bencode(&dl_only_bytes).unwrap();
        assert_eq!(dl_val.dict_get(b"reqq").and_then(|v| v.as_int()), Some(0));

        // Standard advertises DEFAULT_MAX_PIPELINE_DEPTH
        let std_bytes = peer::build_ext_handshake_with_mode(
            peer::LOCAL_UT_METADATA_ID,
            peer::LOCAL_UT_PEX_ID,
            None,
            peer::TransferMode::Standard,
        );
        let parsed = peer::parse_ext_handshake(&std_bytes).unwrap();
        assert_eq!(parsed.reqq, Some(peer::DEFAULT_MAX_PIPELINE_DEPTH));

        // Remote peer advertising reqq = 32 clamps pipeline depth & BDP target to <= 32
        let remote_payload = bencode::encode_bencode(&bencode::BVal::Dict(vec![(
            b"reqq".as_slice(),
            bencode::BVal::Int(32),
        )]));
        let remote_hs = peer::parse_ext_handshake(&remote_payload).unwrap();
        assert_eq!(remote_hs.reqq, Some(32));

        let mut pipe = peer::AdaptivePipeline::new(
            peer::PipelineConfig {
                initial_depth: 64,
                ..peer::PipelineConfig::default()
            },
            0,
        );
        pipe.set_remote_reqq(32);
        assert_eq!(pipe.current_depth(), 32);
        let mut t = 0u64;
        for _ in 0..40 {
            for _ in 0..64 {
                t += 1;
                pipe.on_block_received(16 * 1024, Some(200), t);
            }
        }
        assert!(pipe.current_depth() <= 32);
        assert!(pipe.compute_bdp_target_depth() <= 32);
    }

    #[test]
    fn test_download_only_queue_msg_blocks_piece_and_unchoke() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            thread::sleep(std::time::Duration::from_millis(50));
        });
        let paddr = tracker::PeerAddr {
            ip: [127, 0, 0, 1],
            port: addr.port(),
        };
        let mut conn =
            peer::PeerConn::connect_with_mode(&paddr, 2_000, peer::TransferMode::DownloadOnly)
                .unwrap();
        assert!(conn
            .queue_msg(&peer::PeerMsg::Piece {
                index: 0,
                begin: 0,
                block: vec![1, 2, 3],
            })
            .is_err());
        assert!(conn.queue_msg(&peer::PeerMsg::Unchoke).is_err());
        assert!(!conn.has_pending_tx());

        conn.queue_msg(&peer::PeerMsg::Interested).unwrap();
        conn.queue_msg(&peer::PeerMsg::Cancel {
            index: 0,
            begin: 0,
            length: 16_384,
        })
        .unwrap();
        assert!(conn.has_pending_tx());
        let _ = srv.join();
    }

    #[test]
    fn test_simd_bitfield_count_needed_exhaustive_lengths_and_alignments() {
        let lengths = [
            0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128, 255, 1024,
        ];
        for &len in &lengths {
            let mut peer_raw = vec![0u8; len + 16];
            let mut comp_raw = vec![0u8; len + 16];
            for i in 0..peer_raw.len() {
                peer_raw[i] = ((i.wrapping_mul(131) ^ (i >> 1) ^ 0x5A) & 0xFF) as u8;
                comp_raw[i] = ((i.wrapping_mul(73) ^ (i << 2) ^ 0xA5) & 0xFF) as u8;
            }
            for &off in &[0usize, 1, 3, 7] {
                let p = &peer_raw[off..off + len];
                let c = &comp_raw[off..off + len];
                let expected = simd::bitfield_count_needed_scalar(p, c);
                let actual = simd::bitfield_count_needed(p, c);
                assert_eq!(actual, expected, "mismatch at len={len}, off={off}");

                // Mismatched lengths: completed shorter and completed longer
                let c_short = &comp_raw[off..off + (len / 2)];
                assert_eq!(
                    simd::bitfield_count_needed(p, c_short),
                    simd::bitfield_count_needed_scalar(p, c_short)
                );
            }
        }
    }

    #[test]
    fn test_simd_bitfield_has_any_needed_edge_cases() {
        // Empty
        assert!(!simd::bitfield_has_any_needed(&[], &[]));
        // All covered
        let ones = vec![0xFFu8; 65];
        assert!(!simd::bitfield_has_any_needed(&ones, &ones));
        // Single needed bit at every position across 0..65 bytes (including unaligned offsets)
        for len in [1usize, 15, 16, 17, 33, 65] {
            let comp = vec![0u8; len];
            for pos in [0, len / 2, len - 1] {
                let mut peer = vec![0u8; len];
                peer[pos] = 0x01;
                assert!(simd::bitfield_has_any_needed(&peer, &comp));
                assert_eq!(
                    simd::bitfield_has_any_needed(&peer, &comp),
                    simd::bitfield_has_any_needed_scalar(&peer, &comp)
                );
            }
        }
    }

    #[test]
    fn test_simd_bitfield_apply_availability_delta_exact_equivalence() {
        for &num_pieces in &[0usize, 1, 7, 8, 9, 127, 128, 129, 255, 256, 257, 500] {
            let nbytes = (num_pieces + 7) / 8;
            let mut old_bf = vec![0u8; nbytes];
            let mut new_bf = vec![0u8; nbytes];
            for i in 0..nbytes {
                old_bf[i] = ((i.wrapping_mul(53) ^ 0x3C) & 0xFF) as u8;
                new_bf[i] = ((i.wrapping_mul(97) ^ 0xC3) & 0xFF) as u8;
            }
            // Start with non-zero availability (and some 0s to test saturating_sub)
            let init_avail: Vec<u32> = (0..num_pieces).map(|i| (i % 3) as u32).collect();
            let mut avail_scalar = init_avail.clone();
            let mut avail_dispatch = init_avail;

            simd::bitfield_apply_availability_delta_scalar(
                &old_bf,
                &new_bf,
                num_pieces,
                &mut avail_scalar,
            );
            simd::bitfield_apply_availability_delta(
                &old_bf,
                &new_bf,
                num_pieces,
                &mut avail_dispatch,
            );
            assert_eq!(
                avail_dispatch, avail_scalar,
                "availability delta mismatch at num_pieces={num_pieces}"
            );
        }
    }
}
