use std::io;

use rustsec_common::BodyRef;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::http::BodyFraming;

const CHUNK_BUF: usize = 16 * 1024;
const MAX_CHUNK_SIZE_LINE: usize = 1024;
const MAX_TRAILERS: usize = 8 * 1024;

#[derive(Debug)]
pub(crate) struct BodyCapture {
    limit: usize,
    captured: Vec<u8>,
    observed_len: u64,
}

impl BodyCapture {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            captured: Vec::new(),
            observed_len: 0,
        }
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.observed_len += bytes.len() as u64;
        let room = self.limit.saturating_sub(self.captured.len());
        let take = room.min(bytes.len());
        self.captured.extend_from_slice(&bytes[..take]);
    }

    pub(crate) fn finish(&self) -> BodyRef {
        let truncated = self.observed_len > self.captured.len() as u64;
        let mut hasher = Sha256::new();
        hasher.update(&self.captured);
        let digest: [u8; 32] = hasher.finalize().into();
        BodyRef {
            captured: self.captured.clone(),
            observed_len: self.observed_len,
            truncated,
            sha256: digest,
        }
    }
}

async fn with_idle<T, F>(idle: Option<std::time::Duration>, fut: F) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    match idle {
        Some(duration) => tokio::time::timeout(duration, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle timeout"))?,
        None => fut.await,
    }
}

pub(crate) async fn relay_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: &BodyFraming,
    capture: &mut BodyCapture,
    idle: Option<std::time::Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        BodyFraming::None => Ok(0),
        BodyFraming::ContentLength(total) => {
            relay_exact(reader, writer, *total, capture, idle).await
        }
        BodyFraming::CloseDelimited => relay_to_eof(reader, writer, capture, idle).await,
        BodyFraming::Chunked => relay_chunked(reader, writer, capture, idle).await,
    }
}

/// Reads a fixed-length body into memory for inspection. The caller has
/// already bounded `total`, so this cannot grow without limit.
pub(crate) async fn read_fixed_body<R>(
    reader: &mut R,
    total: u64,
    idle: Option<std::time::Duration>,
) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    let mut remaining = total;
    let mut buf = vec![0u8; CHUNK_BUF];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(CHUNK_BUF as u64)).unwrap_or(CHUNK_BUF);
        let read = with_idle(idle, reader.read(&mut buf[..want])).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body ended early",
            ));
        }
        out.extend_from_slice(&buf[..read]);
        remaining -= read as u64;
    }
    Ok(out)
}

async fn relay_exact<R, W>(
    reader: &mut R,
    writer: &mut W,
    total: u64,
    capture: &mut BodyCapture,
    idle: Option<std::time::Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut remaining = total;
    let mut buf = vec![0u8; CHUNK_BUF];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(CHUNK_BUF as u64)).unwrap_or(CHUNK_BUF);
        let read = with_idle(idle, reader.read(&mut buf[..want])).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body ended early",
            ));
        }
        with_idle(idle, writer.write_all(&buf[..read])).await?;
        capture.push(&buf[..read]);
        remaining -= read as u64;
    }
    with_idle(idle, writer.flush()).await?;
    Ok(total)
}

async fn relay_to_eof<R, W>(
    reader: &mut R,
    writer: &mut W,
    capture: &mut BodyCapture,
    idle: Option<std::time::Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; CHUNK_BUF];
    let mut total = 0u64;
    loop {
        let read = with_idle(idle, reader.read(&mut buf)).await?;
        if read == 0 {
            break;
        }
        with_idle(idle, writer.write_all(&buf[..read])).await?;
        capture.push(&buf[..read]);
        total += read as u64;
    }
    with_idle(idle, writer.flush()).await?;
    Ok(total)
}

async fn read_line<R>(
    reader: &mut BufReader<R>,
    idle: Option<std::time::Duration>,
) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    with_idle(idle, reader.read_until(b'\n', &mut line)).await?;
    Ok(line)
}

async fn relay_chunked<R, W>(
    reader: &mut R,
    writer: &mut W,
    capture: &mut BodyCapture,
    idle: Option<std::time::Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffered = BufReader::new(reader);
    let mut total = 0u64;
    loop {
        let line = read_line(&mut buffered, idle).await?;
        if line.is_empty() || line.len() > MAX_CHUNK_SIZE_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size line",
            ));
        }
        with_idle(idle, writer.write_all(&line)).await?;
        let text = String::from_utf8_lossy(&line);
        let size_text = text
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("");
        let size = u64::from_str_radix(size_text.trim(), 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size == 0 {
            // Trailers until an empty line, bounded.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_line(&mut buffered, idle).await?;
                if trailer.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunked body ended in trailers",
                    ));
                }
                trailer_bytes += trailer.len();
                if trailer_bytes > MAX_TRAILERS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailers too large",
                    ));
                }
                with_idle(idle, writer.write_all(&trailer)).await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            with_idle(idle, writer.flush()).await?;
            return Ok(total);
        }
        let copied = relay_exact(&mut buffered, writer, size, capture, idle).await?;
        total += copied;
        // Trailing CRLF after chunk data, relayed raw.
        let mut crlf = [0u8; 2];
        with_idle(idle, buffered.read_exact(&mut crlf)).await?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing chunk CRLF",
            ));
        }
        with_idle(idle, writer.write_all(&crlf)).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn content_length_relay_captures_all_bytes() {
        let mut input: &[u8] = b"hello";
        let mut output: Vec<u8> = Vec::new();
        let mut capture = BodyCapture::new(1024);
        let sent = relay_body(
            &mut input,
            &mut output,
            &BodyFraming::ContentLength(5),
            &mut capture,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sent, 5);
        assert_eq!(output, b"hello");
        assert_eq!(capture.finish().captured, b"hello");
    }

    #[tokio::test]
    async fn large_body_is_forwarded_but_capture_truncates() {
        let data = vec![b'x'; 256 * 1024];
        let mut input: &[u8] = &data;
        let mut output: Vec<u8> = Vec::new();
        let mut capture = BodyCapture::new(1024);
        relay_body(
            &mut input,
            &mut output,
            &BodyFraming::ContentLength(data.len() as u64),
            &mut capture,
            None,
        )
        .await
        .unwrap();
        assert_eq!(output.len(), data.len());
        let body = capture.finish();
        assert_eq!(body.captured.len(), 1024);
        assert_eq!(body.observed_len, data.len() as u64);
        assert!(body.truncated);
    }

    #[tokio::test]
    async fn chunked_relay_preserves_frames_and_decodes_capture() {
        let mut input: &[u8] = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let mut output: Vec<u8> = Vec::new();
        let mut capture = BodyCapture::new(1024);
        relay_body(
            &mut input,
            &mut output,
            &BodyFraming::Chunked,
            &mut capture,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            output,
            b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"
        );
        assert_eq!(capture.finish().captured, b"hello world");
    }

    #[tokio::test]
    async fn close_delimited_reads_to_eof() {
        let mut input: &[u8] = b"until-eof";
        let mut output: Vec<u8> = Vec::new();
        let mut capture = BodyCapture::new(64);
        relay_body(
            &mut input,
            &mut output,
            &BodyFraming::CloseDelimited,
            &mut capture,
            None,
        )
        .await
        .unwrap();
        assert_eq!(output, b"until-eof");
    }

    #[tokio::test]
    async fn short_content_length_is_an_error() {
        let mut input: &[u8] = b"hi";
        let mut output: Vec<u8> = Vec::new();
        let mut capture = BodyCapture::new(64);
        let result = relay_body(
            &mut input,
            &mut output,
            &BodyFraming::ContentLength(10),
            &mut capture,
            None,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fixed_body_read_returns_every_byte() {
        let mut input: &[u8] = b"hello";
        let body = read_fixed_body(&mut input, 5, None).await.unwrap();
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn fixed_body_read_rejects_a_short_body() {
        let mut input: &[u8] = b"hi";
        assert!(read_fixed_body(&mut input, 5, None).await.is_err());
    }
}
