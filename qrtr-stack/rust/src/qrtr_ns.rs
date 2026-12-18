// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust `qrtr-ns`: Qualcomm IPC Router Name Service daemon for Yasvara OS.

use std::collections::HashSet;
use std::process::ExitCode;
use yasvara_qrtr::qrtr::{
    configure_node_id, QrtrCtrlPkt, QrtrSocket, SockAddrQrtr, QRTR_CTRL_PKT_SIZE,
    QRTR_NODE_BCAST, QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DEL_CLIENT, QRTR_TYPE_DEL_LOOKUP,
    QRTR_TYPE_DEL_SERVER, QRTR_TYPE_EXIT, QRTR_TYPE_HELLO, QRTR_TYPE_NEW_LOOKUP,
    QRTR_TYPE_NEW_SERVER, QRTR_TYPE_PING, QRTR_TYPE_RESUME_TX,
};
use yasvara_qrtr::sys::{
    self, EpollEvent, EAGAIN, EHOSTUNREACH, EINTR, ENETUNREACH, EPOLLIN, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD,
};
use yasvara_qrtr::{ylog_e, ylog_i, ylog_w};

const TAG: &str = "qrtr-ns";
const RECV_BUF_BYTES: i32 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ServerKey {
    service: u32,
    instance: u32,
    node: u32,
    port: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LookupKey {
    service: u32,
    instance: u32,
    client_node: u32,
    client_port: u32,
}

struct Registry {
    local_node: u32,
    known_nodes: HashSet<u32>,
    servers: HashSet<ServerKey>,
    lookups: HashSet<LookupKey>,
}

impl Registry {
    fn new(local_node: u32) -> Self {
        Self {
            local_node,
            known_nodes: HashSet::with_capacity(16),
            servers: HashSet::with_capacity(256),
            lookups: HashSet::with_capacity(256),
        }
    }

    fn matching_lookups(&self, service: u32, instance: u32) -> Vec<(u32, u32)> {
        self.lookups
            .iter()
            .filter(|l| {
                l.service == 0
                    || (l.service == service && (l.instance == 0 || l.instance == instance))
            })
            .map(|l| (l.client_node, l.client_port))
            .collect()
    }

    fn matching_servers(&self, service: u32, instance: u32) -> Vec<ServerKey> {
        self.servers
            .iter()
            .copied()
            .filter(|s| {
                service == 0
                    || (s.service == service && (instance == 0 || s.instance == instance))
            })
            .collect()
    }
}

fn send_ctrl(sock: &QrtrSocket, node: u32, port: u32, pkt: QrtrCtrlPkt) {
    if let Err(e) = sock.send_to(node, port, &pkt.to_le_bytes(), true) {
        if e != ENETUNREACH && e != EHOSTUNREACH && e != EAGAIN {
            ylog_w!(TAG, "sendto({node}:{port}) failed: errno={e}");
        }
    }
}

fn notify_lookups(sock: &QrtrSocket, reg: &Registry, cmd: u32, s: ServerKey) {
    let pkt = QrtrCtrlPkt::server(cmd, s.service, s.instance, s.node, s.port);
    for (cnode, cport) in reg.matching_lookups(s.service, s.instance) {
        send_ctrl(sock, cnode, cport, pkt);
    }
}

fn handle_packet(
    sock: &QrtrSocket,
    reg: &mut Registry,
    from: SockAddrQrtr,
    pkt: QrtrCtrlPkt,
    len: usize,
    running: &mut bool,
) {
    match pkt.cmd {
        QRTR_TYPE_HELLO => {
            if from.sq_node == reg.local_node {
                return;
            }
            if reg.known_nodes.insert(from.sq_node) {
                send_ctrl(
                    sock,
                    from.sq_node,
                    from.sq_port,
                    QrtrCtrlPkt::ctrl(QRTR_TYPE_HELLO),
                );
            }
            for s in reg.servers.iter().filter(|s| s.node == reg.local_node) {
                let p = QrtrCtrlPkt::server(
                    QRTR_TYPE_NEW_SERVER,
                    s.service,
                    s.instance,
                    s.node,
                    s.port,
                );
                send_ctrl(sock, from.sq_node, from.sq_port, p);
            }
        }
        QRTR_TYPE_BYE => {
            let dead = from.sq_node;
            reg.known_nodes.remove(&dead);
            let removed: Vec<ServerKey> =
                reg.servers.iter().copied().filter(|s| s.node == dead).collect();
            for s in &removed {
                reg.servers.remove(s);
            }
            reg.lookups.retain(|l| l.client_node != dead);
            for s in removed {
                notify_lookups(sock, reg, QRTR_TYPE_DEL_SERVER, s);
            }
            if dead != reg.local_node {
                let bye = QrtrCtrlPkt::ctrl(QRTR_TYPE_BYE);
                for s in reg
                    .servers
                    .iter()
                    .filter(|s| s.node == reg.local_node && s.port != QRTR_PORT_CTRL)
                {
                    send_ctrl(sock, s.node, s.port, bye);
                }
            }
        }
        QRTR_TYPE_DEL_CLIENT if len >= 12 => {
            if from.sq_node == reg.local_node && from.sq_port == QRTR_PORT_CTRL {
                return;
            }
            let (node, port) = (pkt.arg0, pkt.arg1);
            reg.lookups
                .retain(|l| !(l.client_node == node && l.client_port == port));
            let removed: Vec<ServerKey> = reg
                .servers
                .iter()
                .copied()
                .filter(|s| s.node == node && s.port == port)
                .collect();
            for s in &removed {
                reg.servers.remove(s);
            }
            for s in removed {
                notify_lookups(sock, reg, QRTR_TYPE_DEL_SERVER, s);
            }
            if node == reg.local_node && from.sq_node == reg.local_node {
                send_ctrl(
                    sock,
                    QRTR_NODE_BCAST,
                    QRTR_PORT_CTRL,
                    QrtrCtrlPkt::client(QRTR_TYPE_DEL_CLIENT, node, port),
                );
            }
        }
        QRTR_TYPE_NEW_SERVER if len >= QRTR_CTRL_PKT_SIZE => {
            if from.sq_node == reg.local_node && from.sq_port == QRTR_PORT_CTRL {
                return;
            }
            let mut node = pkt.arg2;
            let mut port = pkt.arg3;
            if node == 0 && port == 0 {
                node = from.sq_node;
                port = from.sq_port;
            }
            if pkt.arg0 == 0 && pkt.arg1 == 0 && node == 0 && port == 0 {
                return;
            }
            let key = ServerKey {
                service: pkt.arg0,
                instance: pkt.arg1,
                node,
                port,
            };
            if reg.servers.insert(key) {
                notify_lookups(sock, reg, QRTR_TYPE_NEW_SERVER, key);
                if node == reg.local_node && from.sq_node == reg.local_node {
                    send_ctrl(
                        sock,
                        QRTR_NODE_BCAST,
                        QRTR_PORT_CTRL,
                        QrtrCtrlPkt::server(
                            QRTR_TYPE_NEW_SERVER,
                            key.service,
                            key.instance,
                            key.node,
                            key.port,
                        ),
                    );
                }
            }
        }
        QRTR_TYPE_DEL_SERVER if len >= QRTR_CTRL_PKT_SIZE => {
            let mut node = pkt.arg2;
            let mut port = pkt.arg3;
            if node == 0 && port == 0 {
                node = from.sq_node;
                port = from.sq_port;
            }
            let key = ServerKey {
                service: pkt.arg0,
                instance: pkt.arg1,
                node,
                port,
            };
            if reg.servers.remove(&key) {
                notify_lookups(sock, reg, QRTR_TYPE_DEL_SERVER, key);
                if node == reg.local_node {
                    send_ctrl(
                        sock,
                        QRTR_NODE_BCAST,
                        QRTR_PORT_CTRL,
                        QrtrCtrlPkt::server(
                            QRTR_TYPE_DEL_SERVER,
                            key.service,
                            key.instance,
                            key.node,
                            key.port,
                        ),
                    );
                }
            }
        }
        QRTR_TYPE_NEW_LOOKUP if len >= QRTR_CTRL_PKT_SIZE => {
            let (service, instance) = (pkt.arg0, pkt.arg1);
            reg.lookups.insert(LookupKey {
                service,
                instance,
                client_node: from.sq_node,
                client_port: from.sq_port,
            });
            for s in reg.matching_servers(service, instance) {
                send_ctrl(
                    sock,
                    from.sq_node,
                    from.sq_port,
                    QrtrCtrlPkt::server(
                        QRTR_TYPE_NEW_SERVER,
                        s.service,
                        s.instance,
                        s.node,
                        s.port,
                    ),
                );
            }
            // Terminating zero sentinel
            send_ctrl(
                sock,
                from.sq_node,
                from.sq_port,
                QrtrCtrlPkt::server(QRTR_TYPE_NEW_SERVER, 0, 0, 0, 0),
            );
        }
        QRTR_TYPE_DEL_LOOKUP if len >= QRTR_CTRL_PKT_SIZE => {
            reg.lookups.remove(&LookupKey {
                service: pkt.arg0,
                instance: pkt.arg1,
                client_node: from.sq_node,
                client_port: from.sq_port,
            });
        }
        QRTR_TYPE_RESUME_TX | QRTR_TYPE_PING => {}
        QRTR_TYPE_EXIT => {
            if from.sq_node == reg.local_node {
                ylog_i!(TAG, "exiting cleanly");
                *running = false;
            }
        }
        other => {
            ylog_w!(
                TAG,
                "unhandled control cmd {other} from {}:{}",
                from.sq_node,
                from.sq_port
            );
        }
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

extern "C" {
    fn fork() -> std::ffi::c_int;
    fn setsid() -> std::ffi::c_int;
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut foreground = false;
    let mut node_id: Option<u32> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-f" => foreground = true,
            "-h" => {
                eprintln!(
                    "Usage: {} [options]\n\t-f,\tRun process in foreground\n\t-i,\tConfigure local node id to <node-id>\n\t-h,\tHelp option to print usage",
                    args[0]
                );
                return ExitCode::SUCCESS;
            }
            "-i" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("{}: missing node id for -i", args[0]);
                    return ExitCode::FAILURE;
                }
                let Some(v) = parse_u32_auto(&args[i]) else {
                    eprintln!("{}: invalid node id '{}'", args[0], args[i]);
                    return ExitCode::FAILURE;
                };
                node_id = Some(v);
            }
            other => {
                eprintln!("{}: unknown option '{other}'", args[0]);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    if let Some(nid) = node_id {
        if let Err(e) = configure_node_id(nid) {
            ylog_e!(TAG, "failed to configure node id {nid}: errno={e}");
            return ExitCode::FAILURE;
        }
    }

    if !foreground {
        let pid = unsafe { fork() };
        if pid < 0 {
            ylog_e!(TAG, "fork failed");
            return ExitCode::FAILURE;
        }
        if pid > 0 {
            return ExitCode::SUCCESS;
        }
        unsafe {
            let _ = setsid();
        }
    }

    let mut sock = match QrtrSocket::open(true) {
        Ok(s) => s,
        Err(e) => {
            ylog_e!(TAG, "unable to create control socket: errno={e}");
            return ExitCode::FAILURE;
        }
    };
    sock.set_rcvbuf(RECV_BUF_BYTES);
    if let Err(e) = sock.bind(0, QRTR_PORT_CTRL) {
        ylog_e!(TAG, "bind control socket failed: errno={e}");
        return ExitCode::FAILURE;
    }
    let local_node = sock.local_addr().sq_node;

    let epfd = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
    if epfd < 0 {
        ylog_e!(TAG, "epoll_create1 failed");
        return ExitCode::FAILURE;
    }

    let mut ev = EpollEvent {
        events: EPOLLIN,
        data: sock.as_raw_fd() as u64,
    };
    if unsafe { sys::epoll_ctl(epfd, EPOLL_CTL_ADD, sock.as_raw_fd(), &mut ev) } < 0 {
        ylog_e!(TAG, "epoll_ctl(sock) failed");
        unsafe { sys::close(epfd) };
        return ExitCode::FAILURE;
    }

    let sig_fd = sys::create_shutdown_signalfd();
    if let Some(sfd) = sig_fd {
        let mut sev = EpollEvent {
            events: EPOLLIN,
            data: sfd as u64,
        };
        unsafe {
            let _ = sys::epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &mut sev);
        }
    }

    let hello = QrtrCtrlPkt::ctrl(QRTR_TYPE_HELLO).to_le_bytes();
    if let Err(e) = sock.send_to(QRTR_NODE_BCAST, QRTR_PORT_CTRL, &hello, false) {
        ylog_e!(TAG, "unable to say hello: errno={e}");
        unsafe { sys::close(epfd) };
        return ExitCode::FAILURE;
    }

    ylog_i!(
        TAG,
        "qrtr-ns started on local node {local_node} (port 0x{QRTR_PORT_CTRL:x})"
    );

    let mut reg = Registry::new(local_node);
    let mut events = [EpollEvent::default(); 8];
    let mut pkt_buf = [0u8; QRTR_CTRL_PKT_SIZE];
    let mut running = true;

    while running {
        let n = unsafe { sys::epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, -1) };
        if n < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        for e in &events[..n as usize] {
            let fd = e.data as i32;
            if fd == sock.as_raw_fd() {
                while running {
                    match sock.recv_from(&mut pkt_buf, true) {
                        Ok((len, from)) => {
                            if let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&pkt_buf[..len]) {
                                handle_packet(&sock, &mut reg, from, pkt, len, &mut running);
                            }
                        }
                        Err(EAGAIN) => break,
                        Err(EINTR) => continue,
                        Err(_) => break,
                    }
                }
            } else if Some(fd) == sig_fd {
                let mut drain = [0u8; 128];
                while unsafe { sys::read(fd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
                ylog_i!(TAG, "exiting cleanly");
                running = false;
            }
        }
    }

    if let Some(sfd) = sig_fd {
        unsafe { sys::close(sfd) };
    }
    unsafe { sys::close(epfd) };
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_matching_wildcards() {
        let mut reg = Registry::new(1);
        let s1 = ServerKey { service: 0x40, instance: 0x101, node: 1, port: 10 };
        let s2 = ServerKey { service: 0x40, instance: 0x201, node: 2, port: 20 };
        let s3 = ServerKey { service: 0x18, instance: 1, node: 2, port: 30 };
        reg.servers.insert(s1);
        reg.servers.insert(s2);
        reg.servers.insert(s3);

        assert_eq!(reg.matching_servers(0, 0).len(), 3);
        assert_eq!(reg.matching_servers(0x40, 0).len(), 2);
        assert_eq!(reg.matching_servers(0x40, 0x101), vec![s1]);

        reg.lookups.insert(LookupKey { service: 0, instance: 0, client_node: 1, client_port: 99 });
        reg.lookups.insert(LookupKey { service: 0x40, instance: 0, client_node: 1, client_port: 88 });
        assert_eq!(reg.matching_lookups(0x40, 0x101).len(), 2);
        assert_eq!(reg.matching_lookups(0x18, 1).len(), 1);
    }
}
