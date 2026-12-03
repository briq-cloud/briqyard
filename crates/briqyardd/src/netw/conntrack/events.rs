//! Conntrack `NEW` multicast events (ADR 0161), without a helper process.

use anyhow::{anyhow, bail, Context, Result};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::{unix::AsyncFd, Interest};

const NETLINK_NETFILTER: libc::c_int = 12;
const NFNLGRP_CONNTRACK_NEW: u32 = 1;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_MARK: u16 = 8;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;
const EGRESS_MARK: u32 = 0x8000_0000;
const RECV_INTEREST: Interest = Interest::READABLE.add(Interest::ERROR);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewFlow {
    pub tag: u32,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    /// Zero for a protocol without ports.
    pub port: u16,
}

impl NewFlow {
    pub fn protocol_name(&self) -> String {
        match self.protocol {
            1 => "icmp".into(),
            6 => "tcp".into(),
            17 => "udp".into(),
            other => other.to_string(),
        }
    }
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let raw: [u8; 2] = bytes
        .get(offset..offset + 2)
        .context("short netlink attribute")?
        .try_into()?;
    Ok(u16::from_ne_bytes(raw))
}

fn attrs<'a>(mut bytes: &'a [u8], mut next: impl FnMut(u16, &'a [u8]) -> Result<()>) -> Result<()> {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            bail!("short netlink attribute header");
        }
        let len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        if len < 4 || len > bytes.len() {
            bail!("invalid netlink attribute length {len}");
        }
        next(kind, &bytes[4..len])?;
        let step = align(len);
        if step > bytes.len() {
            if len != bytes.len() {
                bail!("truncated netlink attribute padding");
            }
            break;
        }
        bytes = &bytes[step..];
    }
    Ok(())
}

fn original_tuple(bytes: &[u8]) -> Result<Option<(Ipv4Addr, u8, u16)>> {
    let mut destination = None;
    let mut protocol = None;
    let mut port = None;
    attrs(bytes, |kind, value| match kind {
        CTA_TUPLE_IP => attrs(value, |kind, value| {
            if kind == CTA_IP_V4_DST {
                let octets: [u8; 4] = value.try_into().map_err(|_| anyhow!("short IPv4"))?;
                destination = Some(Ipv4Addr::from(octets));
            }
            Ok(())
        }),
        CTA_TUPLE_PROTO => attrs(value, |kind, value| {
            match kind {
                CTA_PROTO_NUM => {
                    protocol = Some(*value.first().context("missing protocol")?);
                }
                CTA_PROTO_DST_PORT => {
                    let raw: [u8; 2] = value.try_into().map_err(|_| anyhow!("short port"))?;
                    port = Some(u16::from_be_bytes(raw));
                }
                _ => {}
            }
            Ok(())
        }),
        _ => Ok(()),
    })?;
    Ok(Some((
        destination.context("marked conntrack event has no destination")?,
        protocol.context("marked conntrack event has no protocol")?,
        port.unwrap_or(0),
    )))
}

/// Every marked IPv4 `NEW` event in one datagram. Other subsystems, address families and
/// unmarked flows are not measurements and are ignored.
pub fn parse_datagram(bytes: &[u8]) -> Result<Vec<NewFlow>> {
    let mut flows = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.len() < 20 {
            bail!("short conntrack netlink header");
        }
        let len = u32::from_ne_bytes(rest[0..4].try_into()?) as usize;
        let kind = u16_at(rest, 4)?;
        if len < 20 || len > rest.len() {
            bail!("invalid conntrack netlink message length {len}");
        }
        let message = &rest[..len];
        if kind == (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW
            && message[16] == libc::AF_INET as u8
        {
            let mut mark = None;
            let mut tuple = None;
            attrs(&message[20..], |attribute, value| {
                match attribute {
                    CTA_MARK => {
                        let raw: [u8; 4] = value.try_into().map_err(|_| anyhow!("short mark"))?;
                        mark = Some(u32::from_be_bytes(raw));
                    }
                    CTA_TUPLE_ORIG => tuple = Some(value),
                    _ => {}
                }
                Ok(())
            })?;
            if let (Some(tag), Some(tuple)) = (mark, tuple) {
                if tag & EGRESS_MARK != 0 {
                    let (destination, protocol, port) =
                        original_tuple(tuple)?.context("marked event has no original tuple")?;
                    flows.push(NewFlow {
                        tag: tag & !EGRESS_MARK,
                        destination,
                        protocol,
                        port,
                    });
                }
            }
        }
        let step = align(len);
        if step > rest.len() {
            if len != rest.len() {
                bail!("truncated conntrack netlink padding");
            }
            break;
        }
        rest = &rest[step..];
    }
    Ok(flows)
}

/// A non-blocking subscription to `NFNLGRP_CONNTRACK_NEW` on this network namespace.
pub struct Socket {
    fd: AsyncFd<OwnedFd>,
}

impl Socket {
    pub fn join() -> io::Result<Self> {
        // SAFETY: bind borrows `address` only for the call. The successful descriptor is
        // owned only by `OwnedFd`, which is transferred intact to `AsyncFd`.
        unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            );
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let mut address: libc::sockaddr_nl = std::mem::zeroed();
            address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            address.nl_groups = 1 << (NFNLGRP_CONNTRACK_NEW - 1);
            let result = libc::bind(
                fd.as_raw_fd(),
                &address as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            );
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: AsyncFd::register_with_interest(fd, RECV_INTEREST)?,
            })
        }
    }

    pub fn recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        Self::recv_fd(self.fd.get_ref(), bytes)
    }

    pub async fn recv_ready(&self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.fd.ready(RECV_INTEREST).await?;
            if let Ok(result) = ready.try_io(|fd| Self::recv_fd(fd.get_ref(), bytes)) {
                return result;
            }
            tokio::task::consume_budget().await;
        }
    }

    fn recv_fd(fd: &OwnedFd, bytes: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `bytes` is writable for its full length and the descriptor stays owned.
        let read = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                libc::MSG_TRUNC,
            )
        };
        if read < 0 {
            Err(io::Error::last_os_error())
        } else if read as usize > bytes.len() {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated conntrack netlink datagram",
            ))
        } else {
            Ok(read as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn readiness_parks_on_an_empty_datagram_queue_and_wakes_for_data() {
        use std::future::{poll_fn, Future};
        use std::os::unix::net::UnixDatagram;
        use std::pin::pin;
        use std::task::Poll;
        use std::time::Duration;

        let (reader, writer) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let reader = OwnedFd::from(reader);
        // SAFETY: the registered OwnedFd exclusively owns the descriptor until deregistration.
        let fd = unsafe { AsyncFd::register_with_interest(reader, RECV_INTEREST) }.unwrap();
        let socket = Socket { fd };
        let mut bytes = [0; 4];
        let read = {
            let mut ready = pin!(socket.recv_ready(&mut bytes));
            poll_fn(|cx| {
                assert!(ready.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            writer.send(b"data").unwrap();
            tokio::time::timeout(Duration::from_secs(1), ready)
                .await
                .unwrap()
                .unwrap()
        };
        assert_eq!(&bytes[..read], b"data");
        {
            let mut ready = pin!(socket.recv_ready(&mut bytes));
            poll_fn(|cx| {
                assert!(ready.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert_eq!(
            socket.recv(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        writer.send(b"oversize").unwrap();
        assert_eq!(
            socket.recv(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    fn attr(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let len = 4 + value.len();
        bytes.extend_from_slice(&(len as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
    }

    fn datagram(mark: Option<u32>) -> Vec<u8> {
        let mut tuple = Vec::new();
        let mut ip = Vec::new();
        attr(&mut ip, CTA_IP_V4_DST, &[203, 0, 113, 9]);
        attr(&mut tuple, CTA_TUPLE_IP | 0x8000, &ip);
        let mut proto = Vec::new();
        attr(&mut proto, CTA_PROTO_NUM, &[6]);
        attr(&mut proto, CTA_PROTO_DST_PORT, &443u16.to_be_bytes());
        attr(&mut tuple, CTA_TUPLE_PROTO | 0x8000, &proto);
        let mut payload = Vec::new();
        attr(&mut payload, CTA_TUPLE_ORIG | 0x8000, &tuple);
        if let Some(mark) = mark {
            attr(&mut payload, CTA_MARK, &mark.to_be_bytes());
        }
        let len = 20 + payload.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(len as u32).to_ne_bytes());
        bytes.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW).to_ne_bytes());
        bytes.extend_from_slice(&0u16.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&[libc::AF_INET as u8, 0, 0, 0]);
        bytes.extend_from_slice(&payload);
        bytes
    }

    #[test]
    fn marked_new_flows_are_decoded_by_tag() {
        let bytes = datagram(Some(EGRESS_MARK | 42));
        assert_eq!(
            parse_datagram(&bytes).unwrap(),
            [NewFlow {
                tag: 42,
                destination: "203.0.113.9".parse().unwrap(),
                protocol: 6,
                port: 443,
            }]
        );
        assert_eq!(parse_datagram(&datagram(Some(0))).unwrap(), []);
        assert_eq!(parse_datagram(&datagram(None)).unwrap(), []);
    }

    #[test]
    fn consecutive_and_foreign_messages_are_bounded() {
        let mut bytes = datagram(Some(EGRESS_MARK | 1));
        bytes.extend_from_slice(&datagram(Some(EGRESS_MARK | 2)));
        assert_eq!(
            parse_datagram(&bytes)
                .unwrap()
                .into_iter()
                .map(|flow| flow.tag)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        let mut foreign = datagram(Some(EGRESS_MARK | 3));
        foreign[4..6].copy_from_slice(&99u16.to_ne_bytes());
        assert!(parse_datagram(&foreign).unwrap().is_empty());
        assert!(parse_datagram(&[]).unwrap().is_empty());
        for cut in [1, 3, 19, 24, 40] {
            assert!(
                parse_datagram(&bytes[..cut.min(bytes.len())]).is_err(),
                "{cut}"
            );
        }
        let mut bad = datagram(Some(EGRESS_MARK | 42));
        bad[20..22].copy_from_slice(&3u16.to_ne_bytes());
        assert!(parse_datagram(&bad).is_err());
    }
}
