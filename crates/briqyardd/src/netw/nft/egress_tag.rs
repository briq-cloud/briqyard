use anyhow::{anyhow, Context, Result};
use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use anyhow::ensure;
    use nix::errno::Errno;
    use nix::sys::{
        socket::{
            recvfrom, sendto, setsockopt, socket, sockopt, AddressFamily, MsgFlags, NetlinkAddr,
            SockFlag, SockProtocol, SockType,
        },
        time::TimeVal,
    };
    use std::os::fd::{AsRawFd, RawFd};

    const NETFILTER_HEADER: usize = 20;
    const NF_TABLES: u16 = (libc::NFNL_SUBSYS_NFTABLES as u16) << 8;
    const NESTED: u16 = 1 << 15;
    const ELEMENTS: u16 = 3;
    const LIST_ELEMENT: u16 = 1;
    const ELEMENT_KEY: u16 = 1;
    const DATA_VALUE: u16 = 1;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = value.len() + 4;
        let mut bytes = Vec::with_capacity(len.next_multiple_of(4));
        bytes.extend_from_slice(&(len as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize(len.next_multiple_of(4), 0);
        bytes
    }

    fn request(family: u8, seq: u32, ip: Option<Ipv4Addr>) -> Vec<u8> {
        let mut bytes = vec![0; NETFILTER_HEADER];
        let cmd = if ip.is_some() {
            libc::NFT_MSG_GETSETELEM
        } else {
            libc::NFT_MSG_GETSET
        };
        bytes[4..6].copy_from_slice(&(NF_TABLES | cmd as u16).to_ne_bytes());
        bytes[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
        bytes[16] = family;
        bytes.extend(attribute(1, b"briqyard\0"));
        bytes.extend(attribute(2, b"egress_tags\0"));
        if let Some(ip) = ip {
            let value = attribute(DATA_VALUE, &ip.octets());
            let key = attribute(NESTED | ELEMENT_KEY, &value);
            let element = attribute(NESTED | LIST_ELEMENT, &key);
            bytes.extend(attribute(NESTED | ELEMENTS, &element));
        }
        let len = bytes.len() as u32;
        bytes[..4].copy_from_slice(&len.to_ne_bytes());
        bytes
    }

    fn response(bytes: &[u8], seq: u32, expected: libc::c_int) -> Result<bool> {
        ensure!(bytes.len() >= NETFILTER_HEADER, "short nft netlink reply");
        let len = u32::from_ne_bytes(bytes[..4].try_into()?) as usize;
        ensure!(
            len >= NETFILTER_HEADER && len == bytes.len(),
            "invalid nft netlink reply length"
        );
        ensure!(
            u32::from_ne_bytes(bytes[8..12].try_into()?) == seq,
            "unexpected nft netlink reply sequence"
        );
        let kind = u16::from_ne_bytes(bytes[4..6].try_into()?);
        if kind == libc::NLMSG_ERROR as u16 {
            let status = i32::from_ne_bytes(bytes[16..20].try_into()?);
            return match status {
                x if x == -libc::ENOENT => Ok(false),
                x if x < 0 => {
                    let errno = x.checked_neg().context("invalid nft netlink errno")?;
                    Err(std::io::Error::from_raw_os_error(errno).into())
                }
                _ => Err(anyhow!("unexpected nft netlink status {status}")),
            };
        }
        ensure!(
            kind == (NF_TABLES | expected as u16),
            "unexpected nft netlink reply type {kind}"
        );
        Ok(true)
    }

    fn exchange(
        fd: RawFd,
        bytes: &mut [u8],
        seq: u32,
        family: u8,
        ip: Option<Ipv4Addr>,
    ) -> Result<usize> {
        let request = request(family, seq, ip);
        let kernel = NetlinkAddr::new(0, 0);
        ensure!(
            sendto(fd, &request, &kernel, MsgFlags::empty())? == request.len(),
            "short nft netlink send"
        );
        let (len, sender) = recvfrom::<NetlinkAddr>(fd, bytes).map_err(|err| {
            if err == Errno::EAGAIN {
                anyhow!("nft netlink lookup timed out")
            } else {
                err.into()
            }
        })?;
        ensure!(
            sender == Some(kernel) && len < bytes.len(),
            "invalid nft netlink datagram"
        );
        Ok(len)
    }

    pub(super) fn contains(family: u8, ip: Ipv4Addr) -> Result<bool> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkNetFilter,
        )?;
        let timeout = TimeVal::new(1, 0);
        setsockopt(&fd, sockopt::SendTimeout, &timeout)?;
        setsockopt(&fd, sockopt::ReceiveTimeout, &timeout)?;
        let mut bytes = [0; 4096];
        let len = exchange(fd.as_raw_fd(), &mut bytes, 1, family, Some(ip))?;
        if response(&bytes[..len], 1, libc::NFT_MSG_NEWSETELEM)? {
            return Ok(true);
        }
        let len = exchange(fd.as_raw_fd(), &mut bytes, 2, family, None)?;
        ensure!(
            response(&bytes[..len], 2, libc::NFT_MSG_NEWSET)?,
            "nft egress_tags map is missing"
        );
        Ok(false)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn requests_an_exact_key_without_a_dump() {
            let ip = Ipv4Addr::new(10, 64, 1, 2);
            let bytes = request(libc::NFPROTO_INET as u8, 1, Some(ip));
            assert_eq!(u16::from_ne_bytes(bytes[6..8].try_into().unwrap()), 1);
            assert_eq!(bytes[16], 1);
            assert_eq!(
                u16::from_ne_bytes(bytes[4..6].try_into().unwrap()),
                NF_TABLES | libc::NFT_MSG_GETSETELEM as u16
            );
            let metadata = request(libc::NFPROTO_INET as u8, 2, None);
            assert_eq!(
                u16::from_ne_bytes(metadata[4..6].try_into().unwrap()),
                NF_TABLES | libc::NFT_MSG_GETSET as u16
            );
            assert_eq!(&metadata[20..], &bytes[20..metadata.len()]);
            let key = &bytes[metadata.len()..];
            assert_eq!(key.len(), 20);
            assert_eq!(
                u16::from_ne_bytes(key[2..4].try_into().unwrap()),
                NESTED | 3
            );
            assert_eq!(
                u16::from_ne_bytes(key[6..8].try_into().unwrap()),
                NESTED | 1
            );
            assert_eq!(
                u16::from_ne_bytes(key[10..12].try_into().unwrap()),
                NESTED | 1
            );
            assert_eq!(u16::from_ne_bytes(key[14..16].try_into().unwrap()), 1);
            assert_eq!(&key[16..], &ip.octets());
        }

        #[test]
        fn distinguishes_absence_from_a_failed_lookup() {
            let mut error = [0u8; 36];
            error[..4].copy_from_slice(&36u32.to_ne_bytes());
            error[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
            error[8..12].copy_from_slice(&1u32.to_ne_bytes());
            error[16..20].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
            assert!(!response(&error, 1, libc::NFT_MSG_NEWSETELEM).unwrap());
            error[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
            assert!(response(&error, 1, libc::NFT_MSG_NEWSETELEM).is_err());
            assert!(response(&error, 2, libc::NFT_MSG_NEWSETELEM).is_err());
        }
    }
}

/// Does the address have a binding? nft 1.0.9's CLI dumps the whole map before a keyed get.
pub(super) async fn contains(ip: &str) -> Result<bool> {
    let ip: Ipv4Addr = ip.parse().context("parse egress tag lookup address")?;
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || linux::contains(libc::NFPROTO_INET as u8, ip))
            .await
            .context("join nft egress tag lookup")?
            .with_context(|| format!("look up nft egress tag for {ip}"))
    }
    #[cfg(not(target_os = "linux"))]
    Err(anyhow!("nft egress tag lookup for {ip} requires Linux"))
}
