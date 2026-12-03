use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::TcpListener;

#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 128]);

#[derive(Debug, Clone, Copy)]
pub struct RecvDatagramMeta {
    pub len: usize,
    pub peer: SocketAddr,
    pub local_ip: IpAddr,
    pub ifindex: u32,
}

pub struct PktInfoUdpSocket {
    inner: AsyncFd<std::net::UdpSocket>,
    is_ipv6: bool,
    bound_local_ip: IpAddr,
}

impl PktInfoUdpSocket {
    pub fn bind(addr: SocketAddr, freebind: bool) -> Result<Self> {
        let is_ipv6 = addr.is_ipv6();
        let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .context("failed to create UDP socket")?;

        sock.set_reuse_address(true)
            .context("failed setting SO_REUSEADDR on UDP socket")?;

        if is_ipv6 {
            sock.set_only_v6(true)
                .context("failed setting IPV6_V6ONLY on UDP socket")?;
            if freebind {
                set_sockopt_int(sock.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, 1)
                    .context("failed setting IPV6_FREEBIND on UDP socket")?;
            }
            set_sockopt_int(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                1,
            )
            .context("failed setting IPV6_RECVPKTINFO on UDP socket")?;
        } else {
            if freebind {
                set_sockopt_int(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_FREEBIND, 1)
                    .context("failed setting IP_FREEBIND on UDP socket")?;
            }
            set_sockopt_int(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
                .context("failed setting IP_PKTINFO on UDP socket")?;
        }

        sock.set_nonblocking(true)
            .context("failed setting O_NONBLOCK on UDP socket")?;
        sock.bind(&SockAddr::from(addr))
            .with_context(|| format!("failed binding UDP socket to {addr}"))?;

        let std_sock: std::net::UdpSocket = sock.into();
        let actual_local = std_sock
            .local_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|_| addr.ip());

        // SAFETY: `std_sock` uniquely owns the underlying UDP file descriptor and keeps it
        // open and unchanged for the entire lifetime of `AsyncFd`.
        let inner = unsafe { AsyncFd::register(std_sock) }
            .context("failed registering UDP socket with tokio")?;

        Ok(Self {
            inner,
            is_ipv6,
            bound_local_ip: actual_local,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.get_ref().local_addr()
    }

    pub async fn recv_pkt(&self, buf: &mut [u8]) -> io::Result<RecvDatagramMeta> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| {
                recvmsg_once(inner.as_raw_fd(), buf, self.is_ipv6, self.bound_local_ip)
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn send_pkt(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        local_ip: IpAddr,
        ifindex: u32,
    ) -> io::Result<usize> {
        loop {
            let mut guard = self.inner.writable().await?;
            match guard
                .try_io(|inner| sendmsg_once(inner.as_raw_fd(), payload, peer, local_ip, ifindex))
            {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }
}

pub fn bind_tcp_listener(addr: SocketAddr, freebind: bool) -> Result<TcpListener> {
    let is_ipv6 = addr.is_ipv6();
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("failed to create TCP socket")?;

    sock.set_reuse_address(true)
        .context("failed setting SO_REUSEADDR on TCP socket")?;
    if is_ipv6 {
        sock.set_only_v6(true)
            .context("failed setting IPV6_V6ONLY on TCP socket")?;
        if freebind {
            set_sockopt_int(sock.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, 1)
                .context("failed setting IPV6_FREEBIND on TCP socket")?;
        }
    } else if freebind {
        set_sockopt_int(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_FREEBIND, 1)
            .context("failed setting IP_FREEBIND on TCP socket")?;
    }

    sock.set_nonblocking(true)
        .context("failed setting O_NONBLOCK on TCP socket")?;
    sock.bind(&SockAddr::from(addr))
        .with_context(|| format!("failed binding TCP listener to {addr}"))?;
    sock.listen(1024)
        .with_context(|| format!("failed listening on TCP {addr}"))?;

    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener).context("failed registering TCP listener with tokio")
}

fn set_sockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `fd` is a valid socket descriptor owned by the caller, and `val` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const val).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn recvmsg_once(
    fd: libc::c_int,
    buf: &mut [u8],
    is_ipv6: bool,
    bound_local_ip: IpAddr,
) -> io::Result<RecvDatagramMeta> {
    let mut peer_storage = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 128]);

    // SAFETY: zeroed msghdr is valid on Linux; pointers stay live for the duration of `recvmsg`.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_name = peer_storage.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    // SAFETY: all pointers in `msg` reference stack buffers valid for this call.
    let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    if (msg.msg_flags & libc::MSG_TRUNC) != 0 || (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP datagram or control header",
        ));
    }

    // SAFETY: kernel populated `peer_storage` up to `msg.msg_namelen`.
    let peer = unsafe { sockaddr_to_std(peer_storage.assume_init_ref(), msg.msg_namelen)? };
    let mut pkt_local_ip: Option<IpAddr> = None;
    let mut ifindex = 0u32;

    let ctrl_end =
        (cmsg_buf.0.as_ptr() as usize).saturating_add(msg.msg_controllen.min(cmsg_buf.0.len()));

    // SAFETY: walking kernel-populated cmsg headers within `AlignedCmsgBuf` with explicit bounds checks.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            if is_ipv6
                && hdr.cmsg_level == libc::IPPROTO_IPV6
                && hdr.cmsg_type == libc::IPV6_PKTINFO
            {
                let min_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as usize;
                let data_ptr = libc::CMSG_DATA(cmsg);
                if (hdr.cmsg_len as usize) >= min_len
                    && (data_ptr as usize) + size_of::<libc::in6_pktinfo>() <= ctrl_end
                {
                    let info = std::ptr::read_unaligned(data_ptr.cast::<libc::in6_pktinfo>());
                    pkt_local_ip = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                    ifindex = info.ipi6_ifindex;
                    break;
                }
            } else if !is_ipv6
                && hdr.cmsg_level == libc::IPPROTO_IP
                && hdr.cmsg_type == libc::IP_PKTINFO
            {
                let min_len = libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as u32) as usize;
                let data_ptr = libc::CMSG_DATA(cmsg);
                if (hdr.cmsg_len as usize) >= min_len
                    && (data_ptr as usize) + size_of::<libc::in_pktinfo>() <= ctrl_end
                {
                    let info = std::ptr::read_unaligned(data_ptr.cast::<libc::in_pktinfo>());
                    pkt_local_ip = Some(IpAddr::V4(Ipv4Addr::from(
                        info.ipi_addr.s_addr.to_ne_bytes(),
                    )));
                    ifindex = info.ipi_ifindex as u32;
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }

    // Fail closed if PKTINFO is missing on a wildcard socket so AnyIP destination routing
    // and reply source selection can never silently degrade.
    let local_ip = match pkt_local_ip {
        Some(ip) => ip,
        None if !bound_local_ip.is_unspecified() => bound_local_ip,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing PKTINFO control message on wildcard UDP socket",
            ));
        }
    };

    Ok(RecvDatagramMeta {
        len: n as usize,
        peer,
        local_ip,
        ifindex,
    })
}

fn sendmsg_once(
    fd: libc::c_int,
    payload: &[u8],
    peer: SocketAddr,
    local_ip: IpAddr,
    ifindex: u32,
) -> io::Result<usize> {
    let raw_peer = SockAddr::from(peer);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 128]);

    // SAFETY: zeroed msghdr is valid on Linux.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_name = raw_peer.as_ptr().cast_mut().cast::<libc::c_void>();
    msg.msg_namelen = raw_peer.len();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    match (local_ip, peer) {
        (IpAddr::V6(src_v6), SocketAddr::V6(peer_v6)) if !src_v6.is_unspecified() => {
            let space = unsafe { libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as usize };
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = space as _;

            let out_ifindex = if peer_v6.ip().is_unicast_link_local() {
                ifindex
            } else {
                0
            };
            let pktinfo = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: src_v6.octets(),
                },
                ipi6_ifindex: out_ifindex,
            };

            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
                let data_ptr = libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>();
                std::ptr::write_unaligned(data_ptr, pktinfo);
            }
        }
        (IpAddr::V4(src_v4), SocketAddr::V4(_)) if !src_v4.is_unspecified() => {
            let space = unsafe { libc::CMSG_SPACE(size_of::<libc::in_pktinfo>() as u32) as usize };
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = space as _;

            let pktinfo = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(src_v4.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };

            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as u32) as _;
                let data_ptr = libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>();
                std::ptr::write_unaligned(data_ptr, pktinfo);
            }
        }
        _ => {}
    }

    // SAFETY: `msg` and its referenced buffers remain valid during `sendmsg`.
    let sent = unsafe { libc::sendmsg(fd, &raw const msg, 0) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

unsafe fn sockaddr_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            if (len as usize) < size_of::<libc::sockaddr_in>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short sockaddr_in",
                ));
            }
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if (len as usize) < size_of::<libc::sockaddr_in6>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short sockaddr_in6",
                ));
            }
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported address family {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pktinfo_preserves_anyip_v4_and_v6_source_addresses() {
        let srv_v4 = PktInfoUdpSocket::bind("0.0.0.0:0".parse().unwrap(), true).unwrap();
        let port_v4 = srv_v4.local_addr().unwrap().port();

        let client_v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_v4: SocketAddr = format!("127.0.0.42:{port_v4}").parse().unwrap();
        client_v4.send_to(b"ping-anyip", target_v4).await.unwrap();

        let mut buf = [0u8; 64];
        let meta = srv_v4.recv_pkt(&mut buf).await.unwrap();
        assert_eq!(&buf[..meta.len], b"ping-anyip");
        assert_eq!(meta.local_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42)));

        srv_v4
            .send_pkt(b"pong-anyip", meta.peer, meta.local_ip, meta.ifindex)
            .await
            .unwrap();
        let (n, from) = client_v4.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong-anyip");
        assert_eq!(from, target_v4);

        let srv_v6 = PktInfoUdpSocket::bind("[::]:0".parse().unwrap(), true).unwrap();
        let port_v6 = srv_v6.local_addr().unwrap().port();
        let client_v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let target_v6: SocketAddr = format!("[::1]:{port_v6}").parse().unwrap();
        client_v6.send_to(b"ping6", target_v6).await.unwrap();

        let meta6 = srv_v6.recv_pkt(&mut buf).await.unwrap();
        assert_eq!(meta6.local_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        srv_v6
            .send_pkt(b"pong6", meta6.peer, meta6.local_ip, meta6.ifindex)
            .await
            .unwrap();
        let (n6, from6) = client_v6.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n6], b"pong6");
        assert_eq!(from6, target_v6);
    }
}
