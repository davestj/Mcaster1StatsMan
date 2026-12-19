//! Keeps strangers from using up connections. Every connection costs an open
//! file, and running out of those would stop collecting as well.

use axum_server::accept::Accept;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const PER_ADDRESS: usize = 40;

/// One person's addresses: IPv6 users get a whole /64 to pick from, and an
/// IPv4 address may arrive written as IPv6.
pub fn who(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 64 << 64).into()),
        v4 => v4,
    }
}

#[derive(Default)]
struct Open {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
}

/// Counts a connection for as long as it lives.
pub struct Ticket {
    open: Arc<Mutex<Open>>,
    from: IpAddr,
}

impl Ticket {
    fn take(open: &Arc<Mutex<Open>>, max_total: usize, from: IpAddr) -> Option<Self> {
        let from = who(from);
        let mut counts = open.lock().unwrap();
        let mine = counts.by_address.get(&from).copied().unwrap_or(0);
        if counts.total >= max_total || mine >= PER_ADDRESS {
            return None;
        }
        counts.total += 1;
        counts.by_address.insert(from, mine + 1);
        Some(Self { open: open.clone(), from })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut counts = self.open.lock().unwrap();
        counts.total -= 1;
        if let Some(mine) = counts.by_address.get_mut(&self.from) {
            *mine -= 1;
            if *mine == 0 {
                counts.by_address.remove(&self.from);
            }
        }
    }
}

/// Refuses connections over the limit before any TLS work is done.
#[derive(Clone)]
pub struct Limited<A> {
    inner: A,
    open: Arc<Mutex<Open>>,
    max_total: usize,
}

impl<A> Limited<A> {
    pub fn new(inner: A) -> Self {
        // Leave most files to the rest of StatsMan.
        let files = rlimit::increase_nofile_limit(4096).unwrap_or(256);
        let max_total = (files / 3).clamp(40, 600) as usize;
        Self { inner, open: Arc::default(), max_total }
    }
}

impl<A, S> Accept<TcpStream, S> for Limited<A>
where
    A: Accept<TcpStream, S> + Clone + Send + 'static,
    A::Future: Send,
    A::Stream: Send,
    A::Service: Send,
    S: Send + 'static,
{
    type Stream = Counted<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let ticket = stream.peer_addr().map(|a| Ticket::take(&self.open, self.max_total, a.ip()));
        let inner = self.inner.clone();
        Box::pin(async move {
            let ticket = ticket?.ok_or_else(|| io::Error::other("too many connections"))?;
            let (stream, service) = inner.accept(stream, service).await?;
            Ok((Counted { stream, _ticket: ticket }, service))
        })
    }
}

pin_project_lite::pin_project! {
    pub struct Counted<T> {
        #[pin]
        stream: T,
        _ticket: Ticket,
    }
}

impl<T: AsyncRead> AsyncRead for Counted<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().stream.poll_read(cx, buf)
    }
}

impl<T: AsyncWrite> AsyncWrite for Counted<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().stream.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_person_and_in_total() {
        let open = Arc::default();
        let take = |ip: &str| Ticket::take(&open, 60, ip.parse().unwrap());
        let mut held: Vec<_> =
            (0..40).map(|i| take(&format!("2001:db8::{i:x}")).unwrap()).collect();
        assert!(take("2001:db8::ffff").is_none(), "same /64");
        held.extend((0..20).map(|_| take("192.0.2.1").unwrap()));
        assert!(take("192.0.2.2").is_none(), "total");
        held.clear();
        assert!(take("2001:db8::1").is_some());
        assert!(open.lock().unwrap().by_address.is_empty());
    }

    #[test]
    fn mapped_addresses_are_the_same_person() {
        let ip = |s: &str| who(s.parse().unwrap());
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
    }
}
