use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

// Abstract sockets disappear with the reviewer and stay outside the child's
// network namespace. Both ends authenticate the local OS user independently.
pub(super) fn address(root: &Path) -> io::Result<String> {
    let meta = root.metadata()?;
    if !meta.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    Ok(format!(
        "\0mcptun.review.{}.{}.{}",
        rustix::process::geteuid().as_raw(),
        meta.dev(),
        meta.ino()
    ))
}

fn same_user(stream: &UnixStream) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|peer| peer.uid() == rustix::process::geteuid().as_raw())
}

pub(super) async fn ask(address: &str, host: &str) -> bool {
    let request = async {
        let mut stream = UnixStream::connect(address).await?;
        if !same_user(&stream) {
            return Ok(false);
        }
        stream.write_u8(host.len() as u8).await?;
        stream.write_all(host.as_bytes()).await?;
        Ok::<_, io::Error>(stream.read_u8().await? == 1)
    };
    matches!(
        timeout(Duration::from_secs(10), request).await,
        Ok(Ok(true))
    )
}

async fn review(
    mut stream: UnixStream,
    tty: &AsyncFd<std::fs::File>,
    number: u64,
) -> io::Result<()> {
    if !same_user(&stream) {
        return Ok(());
    }
    let read_host = async {
        let mut bytes = vec![0; stream.read_u8().await? as usize];
        stream.read_exact(&mut bytes).await?;
        String::from_utf8(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    };
    let host: String = timeout(Duration::from_secs(1), read_host).await??;
    if !super::valid_host(&host) {
        return Ok(());
    }
    let mut terminal = tty.get_ref();
    // A late reply to an expired prompt must never approve the next destination.
    let expected = format!("yes {number}\n");
    write!(
        terminal,
        "Allow one HTTPS connection to {host}:443? Type yes {number} within 10s [no] "
    )?;
    let mut answer = [0; 128];
    tokio::select! {
        biased;
        _ = stream.read_u8() => writeln!(terminal, "Request expired."),
        result = tty.async_io(tokio::io::Interest::READABLE, |mut file| file.read(&mut answer)) => {
            let yes = &answer[..result?] == expected.as_bytes();
            stream.write_u8(u8::from(yes)).await
        }
    }
}

/// Review requests on the Agent host. Each answer belongs to one connection.
pub async fn review_network(root: &Path) -> io::Result<()> {
    if !io::stdin().is_terminal() {
        return Err(io::Error::other(
            "run network review in an interactive terminal",
        ));
    }
    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/tty")?;
    // SAFETY: AsyncFd owns the open File and only lends shared references.
    let tty = unsafe { AsyncFd::register(terminal) }?;
    let root = root.canonicalize()?;
    let _directory = std::fs::File::open(&root)?;
    let listener = UnixListener::bind(address(&root)?)?;
    eprintln!("Reviewing HTTPS for {root:?} across local mounts. Ctrl+C to stop.");
    for number in 1.. {
        let (stream, _) = listener.accept().await?;
        if let Err(error) = review(stream, &tty, number).await {
            eprintln!("Request closed or expired: {error}");
        }
    }
    Ok(())
}
