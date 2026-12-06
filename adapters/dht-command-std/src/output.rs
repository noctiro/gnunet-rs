//! One retained result, backpressured before taking another native delivery.
use crate::Cause;
use gnunet_dht_client_host::{
    MonitorKind,
    ipc::{self, ResultMessage},
};
use gnunet_program_host::{binary_io, diagnostics};
use gnunet_wire::dht::Path;
use std::{
    future::Future,
    io::{self, Write},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
const SHORT_PEER_LEN: usize = 4;

// C prints TEST blocks with %.*s: bytes need not be UTF-8, and the first NUL ends the field.
fn test_data(block_type: u32, payload: &[u8]) -> Option<&[u8]> {
    (block_type == gnunet_types::BlockType::TEST.0)
        .then(|| payload.split(|&byte| byte == 0).next().unwrap_or_default())
}

fn append_peer(bytes: &mut Vec<u8>, peer: &[u8]) -> Result<(), Cause> {
    // GNUNET_i2s copies the first four base32 digits (20 bits) of the public key.
    let mut prefix = [0; 5];
    let head = peer
        .first_chunk::<3>()
        .ok_or(gnunet_types::Error::InvalidInput)?;
    gnunet_types::base32::encode(head, &mut prefix)?;
    bytes.extend_from_slice(&prefix[..SHORT_PEER_LEN]);
    Ok(())
}

fn append_path(bytes: &mut Vec<u8>, path: Path<'_>) -> Result<(), Cause> {
    for (i, element) in path.elements().enumerate() {
        if i != 0 {
            bytes.push(b'-');
        }
        append_peer(bytes, element.signer())?;
    }
    Ok(())
}

pub(super) struct Output {
    native: Option<binary_io::Output>,
    pending: bool,
    bytes: Vec<u8>,
    offset: usize,
    alarm: Pin<Box<Sleep>>,
}
impl Output {
    pub fn new() -> Self {
        Self {
            native: None,
            pending: false,
            bytes: Vec::new(),
            offset: 0,
            alarm: Box::pin(tokio::time::sleep(Duration::ZERO)),
        }
    }
    pub fn finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
    fn begin(&mut self, needed: usize) -> Result<(), Cause> {
        if !self.finished() {
            return Err("previous DHT output remains retained".into());
        }
        if needed > 128 * 1024 {
            return Err(gnunet_types::Error::TooLarge.into());
        }
        self.bytes.clear();
        self.offset = 0;
        // Grow only for the current observation. Small replies and HELLO
        // absence do not allocate the full worst-case output budget.
        self.bytes.try_reserve_exact(needed)?;
        self.alarm.as_mut().reset(Instant::now());
        Ok(())
    }
    pub fn hello(&mut self, url: Option<&[u8]>) -> Result<(), Cause> {
        self.begin(url.map_or(0, |url| url.len().saturating_add(1)))?;
        if let Some(url) = url {
            self.bytes.extend_from_slice(url);
            self.bytes.push(b'\n');
        }
        Ok(())
    }
    pub fn monitor(&mut self, kind: MonitorKind, frame: &[u8], count: u64) -> Result<(), Cause> {
        let (label, block_type, key, data, expiration) = match kind {
            MonitorKind::Get => {
                let m = ipc::MonitorGet::decode(frame)?;
                ("GET #", m.block_type, m.key, None, None)
            }
            MonitorKind::Result => {
                let m = ipc::MonitorResult::decode(frame)?;
                (
                    "RESPONSE #",
                    m.block_type,
                    m.key,
                    test_data(m.block_type, m.payload),
                    Some(m.expiration),
                )
            }
            MonitorKind::Put => {
                let m = ipc::MonitorPut::decode(frame)?;
                (
                    "PUT ",
                    m.block_type,
                    m.key,
                    test_data(m.block_type, m.payload),
                    Some(m.expiration),
                )
            }
        };
        let time = expiration.map(diagnostics::absolute_time).transpose()?;
        self.begin(256 + time.as_ref().map_or(0, Vec::len) + data.map_or(0, <[u8]>::len))?;
        write!(self.bytes, "{label}{}", count as u32)?;
        if let Some(time) = time {
            self.bytes.extend_from_slice(b" (");
            self.bytes.extend_from_slice(&time);
            self.bytes.push(b')');
        }
        write!(self.bytes, ": type {}, key `", block_type.cast_signed())?;
        let mut key_text = [0; 103];
        let len = gnunet_types::base32::encode(key, &mut key_text)?;
        self.bytes.extend_from_slice(&key_text[..len]);
        self.bytes.push(b'\'');
        if let Some(data) = data {
            self.bytes.extend_from_slice(b", data `");
            self.bytes.extend_from_slice(data);
            self.bytes.push(b'\'');
        }
        self.bytes.push(b'\n');
        Ok(())
    }
    pub fn result(
        &mut self,
        result: ResultMessage<'_>,
        count: u64,
        paths: bool,
    ) -> Result<(), Cause> {
        let data = test_data(result.block_type, result.payload);
        let path_bytes = if paths {
            (result.get_path.len() + result.put_path.len()) * (SHORT_PEER_LEN + 1)
        } else {
            0
        };
        self.begin(256 + data.map_or(0, <[u8]>::len) + path_bytes)?;
        writeln!(
            self.bytes,
            "Result {}, type {}:",
            (count as u32).cast_signed(),
            result.block_type.cast_signed()
        )?;
        if let Some(data) = data {
            self.bytes.extend_from_slice(data);
            self.bytes.push(b'\n');
        }
        if paths {
            self.bytes.extend_from_slice(b"  GET path: ");
            append_path(&mut self.bytes, result.get_path)?;
            self.bytes.extend_from_slice(b"\n  PUT path: ");
            append_path(&mut self.bytes, result.put_path)?;
            if let Some(peer) = result.truncated_peer {
                self.bytes.push(b'!');
                append_peer(&mut self.bytes, peer)?;
            }
            self.bytes.push(b'\n');
        }
        Ok(())
    }
    /// Stop admission while retaining the actual transfer and close receivers.
    pub fn retire(self) -> Option<binary_io::Retirement> {
        self.native.map(binary_io::Output::retire)
    }
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.finished() {
            return Poll::Pending;
        }
        if !self.pending && self.alarm.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        if self.native.is_none() {
            // DHT TEST payloads are arbitrary bytes, including on Windows.
            self.native = Some(binary_io::Output::stdout(512).map_err(io::Error::other)?);
        }
        let native = self
            .native
            .as_mut()
            .ok_or_else(|| io::Error::other("missing original DHT stdout"))?;
        if !self.pending {
            let end = self.bytes.len().min(self.offset + 512);
            native.begin(&self.bytes[self.offset..end])?;
            self.pending = true;
        }
        let step = {
            let completion = native.complete();
            let mut completion = std::pin::pin!(completion);
            completion.as_mut().poll(cx)
        };
        if let Poll::Ready(result) = step {
            self.pending = false;
            match result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    self.alarm
                        .as_mut()
                        .reset(Instant::now() + Duration::from_millis(25));
                }
                Err(error) => return Poll::Ready(Err(error)),
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "DHT stdout zero write",
                    )));
                }
                Ok(n) if n <= 512 && n <= self.bytes.len() - self.offset => {
                    self.offset += n;
                    self.alarm.as_mut().reset(Instant::now());
                    return Poll::Ready(Ok(n));
                }
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::other("invalid original DHT stdout count")));
                }
            }
        }
        if !self.pending {
            let _registered = self.alarm.as_mut().poll(cx);
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests;
