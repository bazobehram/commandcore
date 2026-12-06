//! Non-elevating Windows helper endpoint. No network listener or executor.
//! A caller must supply locally trusted owner configuration and key bytes.
//! Service installation, key ACL validation and execution remain separate gates.
use crate::{
    windows_helper_auth::{sign_probe_reply, WindowsProbeGate, MAX_FRAME},
    windows_helper_pipe::{create_next_probe_pipe, peer_matches, WindowsAccountSid},
};
use std::{
    io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::NamedPipeServer,
    time::{timeout, Duration},
};
use tokio_util::sync::CancellationToken;

pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound memory before reading, rather than checking an unbounded read_line.
pub(crate) async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    let mut bounded = BufReader::new(reader.take(MAX_FRAME as u64 + 1));
    bounded.read_until(b'\n', &mut frame).await?;
    if frame.is_empty() || frame.len() > MAX_FRAME || frame.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid probe frame",
        ));
    }
    Ok(frame)
}

/// Keep the first-instance namespace continuously reserved and reuse one replay cache.
/// Each connection gets a fresh overlapped handle, rather than resetting an
/// already-used Tokio named pipe registration.
/// Cancellation closes a waiting/active connection without waiting for a peer.
pub async fn serve_probe_pipe(
    mut pipe: NamedPipeServer,
    path: &Path,
    owner: WindowsAccountSid,
    secret: &[u8],
    stop: CancellationToken,
    mut authorize: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if crate::helper::normalized_helper_secret(secret).len() < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid probe key",
        ));
    }
    let mut gate = WindowsProbeGate::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            result = pipe.connect() => result?,
        }
        let one = async {
            let frame = read_frame(&mut pipe).await?;
            // Synchronous token check immediately after read; do not await
            // while impersonating a client.
            if !peer_matches(&pipe, &owner)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer denied",
                ));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs();
            gate.authenticate_probe(&frame, secret, now)
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "probe denied"))?;
            authorize()?;
            let reply = sign_probe_reply(&frame, secret).map_err(io::Error::other)?;
            pipe.write_all(&reply).await?;
            pipe.flush().await?;
            // The client closes after reading its single response. Wait for
            // that close before disconnecting, which can discard unread bytes.
            // No additional request can execute on this connection.
            let mut unused = [0u8; 1];
            let _ = pipe.read(&mut unused).await;
            Ok::<(), io::Error>(())
        };
        let outcome = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            result = timeout(IO_TIMEOUT, one) => result,
        };
        #[cfg(test)]
        if let Ok(Err(error)) = &outcome {
            eprintln!(
                "probe fixture rejected connection: {:?}, OS {:?}",
                error.kind(),
                error.raw_os_error()
            );
        }
        let _ = outcome;
        // Create a listening replacement BEFORE releasing the current instance.
        // The owner DACL excludes FILE_CREATE_PIPE_INSTANCE, so clients cannot
        // create competing server handles. No unreserved namespace gap.
        pipe = create_next_probe_pipe(path, &owner)?;
    }
}
