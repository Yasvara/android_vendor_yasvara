// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

mod proto;

use core::mem::{size_of, zeroed};
use core::ptr;
use std::io;
use std::os::unix::io::RawFd;
use std::process;

use proto::{ProtoState, HANDSHAKE_FRAMES};

const MAX_CLIENTS: usize = 128;
const MAX_EVENTS: usize = 64;
const RX_BUF_SIZE: usize = 16384;

const _: () = assert!(size_of::<libc::sockaddr_un>() == 110);

#[inline]
fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

struct ClientTable {
    fds: [RawFd; MAX_CLIENTS],
    count: usize,
}

impl ClientTable {
    const fn new() -> Self {
        Self {
            fds: [-1; MAX_CLIENTS],
            count: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.count >= MAX_CLIENTS
    }

    fn insert(&mut self, fd: RawFd) -> bool {
        for slot in &mut self.fds {
            if *slot < 0 {
                *slot = fd;
                self.count += 1;
                return true;
            }
        }
        false
    }

    fn remove(&mut self, fd: RawFd) {
        for slot in &mut self.fds {
            if *slot == fd {
                *slot = -1;
                self.count -= 1;
                return;
            }
        }
    }
}

fn send_frame(fd: RawFd, frame: &[u8]) -> bool {
    loop {
        let rc = unsafe {
            libc::send(
                fd,
                frame.as_ptr().cast(),
                frame.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if rc >= 0 {
            return rc as usize == frame.len();
        }
        let err = last_errno();
        if err == libc::EINTR {
            continue;
        }
        return false;
    }
}

fn send_handshake(fd: RawFd) -> bool {
    for frame in HANDSHAKE_FRAMES {
        if !send_frame(fd, frame) {
            return false;
        }
    }
    true
}

fn disconnect_client(epfd: RawFd, clients: &mut ClientTable, fd: RawFd) {
    unsafe {
        libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fd, ptr::null_mut());
        libc::close(fd);
    }
    clients.remove(fd);
}

fn create_listener() -> Result<RawFd, i32> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }

    let mut addr: libc::sockaddr_un = unsafe { zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let addrlen = size_of::<libc::sockaddr_un>() as libc::socklen_t;

    let bind_rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addrlen,
        )
    };
    if bind_rc < 0 {
        let err = last_errno();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let listen_rc = unsafe { libc::listen(fd, MAX_CLIENTS as libc::c_int) };
    if listen_rc < 0 {
        let err = last_errno();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    Ok(fd)
}

fn accept_pending(epfd: RawFd, listen_fd: RawFd, clients: &mut ClientTable) {
    loop {
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            break;
        }

        if clients.is_full() || !send_handshake(client_fd) {
            unsafe { libc::close(client_fd) };
            continue;
        }

        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLERR | libc::EPOLLHUP) as u32,
            u64: client_fd as u64,
        };
        let ctl_rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, client_fd, &mut ev) };
        if ctl_rc < 0 || !clients.insert(client_fd) {
            unsafe {
                libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, client_fd, ptr::null_mut());
                libc::close(client_fd);
            }
        }
    }
}

fn handle_client_event(
    epfd: RawFd,
    fd: RawFd,
    events: u32,
    clients: &mut ClientTable,
    state: &mut ProtoState,
    rx_buf: &mut [u8; RX_BUF_SIZE],
) {
    if (events & (libc::EPOLLIN as u32)) != 0 {
        loop {
            let n = unsafe {
                libc::recv(
                    fd,
                    rx_buf.as_mut_ptr().cast(),
                    rx_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                if let Some(reply) = state.handle_packet(&rx_buf[..n as usize]) {
                    if !send_frame(fd, reply.as_slice()) {
                        disconnect_client(epfd, clients, fd);
                        return;
                    }
                }
            } else if n == 0 {
                disconnect_client(epfd, clients, fd);
                return;
            } else {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    break;
                }
                disconnect_client(epfd, clients, fd);
                return;
            }
        }
    }

    if (events & ((libc::EPOLLERR | libc::EPOLLHUP | libc::EPOLLRDHUP) as u32)) != 0 {
        disconnect_client(epfd, clients, fd);
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let listen_fd = match create_listener() {
        Ok(fd) => fd,
        Err(_) => process::exit(1),
    };

    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epfd < 0 {
        unsafe { libc::close(listen_fd) };
        process::exit(1);
    }

    let mut listen_ev = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: listen_fd as u64,
    };
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listen_fd, &mut listen_ev) } < 0 {
        unsafe {
            libc::close(epfd);
            libc::close(listen_fd);
        }
        process::exit(1);
    }

    let mut clients = ClientTable::new();
    let mut state = ProtoState::new();
    let mut rx_buf = [0u8; RX_BUF_SIZE];
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; MAX_EVENTS];

    loop {
        let ready = unsafe {
            libc::epoll_wait(
                epfd,
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                -1,
            )
        };
        if ready < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            process::exit(1);
        }

        for ev in &events[..ready as usize] {
            let fd = ev.u64 as RawFd;
            if fd == listen_fd {
                accept_pending(epfd, listen_fd, &mut clients);
            } else {
                handle_client_event(epfd, fd, ev.events, &mut clients, &mut state, &mut rx_buf);
            }
        }
    }
}
