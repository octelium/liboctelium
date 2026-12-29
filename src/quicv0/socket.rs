// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::debug;

use crate::errors::{Error, Result};
use crate::host::Host;
use crate::profile::Profile;
use crate::socket::{allow_fragmentation, bind_udp, is_segmentation_err};

// QuicSocket lets the network fragment the datagrams since the MTU of the
// tunnel is fixed regardless of that of the network.
#[derive(Debug)]
pub struct QuicSocket {
    io: UdpSocket,
    state: UdpSocketState,
}

impl QuicSocket {
    pub fn bind(host: &Host, profile: &Profile) -> Result<Arc<QuicSocket>> {
        QuicSocket::new(bind_udp(host, profile)?)
            .map(Arc::new)
            .map_err(|e| Error::platform(format!("Could not create the QUIC UDP socket: {e}")))
    }

    fn new(sock: std::net::UdpSocket) -> io::Result<QuicSocket> {
        let state = UdpSocketState::new((&sock).into())?;

        if let Err(err) = allow_fragmentation(&sock) {
            debug!("Could not allow the fragmentation of the QUIC datagrams: {err}");
        }

        Ok(QuicSocket {
            io: UdpSocket::from_std(sock)?,
            state,
        })
    }

    fn do_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.state.try_send((&self.io).into(), transmit)
        })
    }

    // send_segments sends the coalesced datagrams separately. They are only
    // sent again as long as none of them is sent.
    fn send_segments(&self, transmit: &Transmit, segment_size: usize) -> io::Result<()> {
        for (i, contents) in transmit.contents.chunks(segment_size).enumerate() {
            let ret = self.do_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents,
                segment_size: None,
                src_ip: transmit.src_ip,
            });

            match ret {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && i > 0 => return Ok(()),
                Err(err) => return Err(err),
                Ok(()) => {}
            }
        }

        Ok(())
    }
}

impl AsyncUdpSocket for QuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            sock: self,
            writable: None,
        })
    }

    // try_send only reports whether the socket is writable since the lost
    // datagrams are handled by QUIC.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let ret = match (self.do_send(transmit), transmit.segment_size) {
            (Err(err), Some(segment_size)) if is_segmentation_err(&err) => {
                self.send_segments(transmit, segment_size)
            }
            (ret, _) => ret,
        };

        match ret {
            Err(err) if err.kind() != io::ErrorKind::WouldBlock => {
                debug!("Could not send to: {}: {err}", transmit.destination);
                Ok(())
            }
            ret => ret,
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;

            let ret = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            });
            if let Ok(ret) = ret {
                return Poll::Ready(Ok(ret));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

struct Poller {
    sock: Arc<QuicSocket>,
    writable: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let sock = self.sock.clone();
        let writable = self
            .writable
            .get_or_insert_with(|| Box::pin(async move { sock.io.writable().await }));

        let ret = ready!(writable.as_mut().poll(cx));
        self.writable = None;

        Poll::Ready(ret)
    }
}

impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poller").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::UdpSocket as StdUdpSocket;
    use std::time::Duration;

    #[tokio::test]
    async fn test_quic_socket() {
        let peer = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let sock = Arc::new(QuicSocket::new(sock).unwrap());

        let get_transmit = |contents, segment_size| Transmit {
            destination: peer.local_addr().unwrap(),
            ecn: None,
            contents,
            segment_size,
            src_ip: None,
        };

        let mut poller = sock.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();

        let mut buf = [0u8; 2048];
        sock.try_send(&get_transmit(&[1; 100], None)).unwrap();
        assert_eq!(peer.recv(&mut buf).unwrap(), 100);

        sock.send_segments(&get_transmit(&[1; 250], Some(100)), 100)
            .unwrap();
        for len in [100, 100, 50] {
            assert_eq!(peer.recv(&mut buf).unwrap(), len);
        }

        let large = vec![1; 70000];
        assert!(sock.do_send(&get_transmit(&large, None)).is_err());
        sock.try_send(&get_transmit(&large, None)).unwrap();

        peer.send_to(&[2; 10], sock.local_addr().unwrap()).unwrap();
        let mut meta = [RecvMeta::default()];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        let n = std::future::poll_fn(|cx| sock.poll_recv(cx, &mut bufs, &mut meta))
            .await
            .unwrap();
        assert_eq!((n, meta[0].len), (1, 10));
        assert_eq!(meta[0].addr, peer.local_addr().unwrap());
    }
}
