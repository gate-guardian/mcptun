//! The host owns the policy and all upstream sockets. Only the listening
//! socket is created inside the otherwise disconnected network namespace.
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, TcpListener as StdListener};
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

mod approval;
pub use approval::review_network;

static LAUNCHER: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
const HANDOFF: &str = "/run/mcptun-listener";
const HELPER: &str = "/run/mcptun-launch";
pub const REGISTRIES: &[&str] = &[
    "index.crates.io",
    "static.crates.io",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
];

pub trait NetworkReviewer: std::fmt::Debug + Send + Sync {
    fn ask(&self, host: String) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

#[derive(Debug, Clone)]
pub struct RegistryPolicy {
    hosts: std::sync::Arc<[String]>,
    strict: bool,
    reviewer: Option<std::sync::Arc<dyn NetworkReviewer>>,
}

impl Default for RegistryPolicy {
    fn default() -> Self {
        Self {
            hosts: REGISTRIES.iter().map(|name| name.to_string()).collect(),
            strict: false,
            reviewer: None,
        }
    }
}
fn valid_host(host: &str) -> bool {
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(valid_label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()))
        && host.parse::<std::net::IpAddr>().is_err()
}

impl RegistryPolicy {
    pub fn with_reviewer(mut self, reviewer: std::sync::Arc<dyn NetworkReviewer>) -> Self {
        self.reviewer = Some(reviewer);
        self
    }

    /// An explicit host list replaces the defaults. Each redirected request
    /// is authorized separately against the same immutable list.
    pub fn new(hosts: &[String]) -> Result<Self, String> {
        if !(1..=128).contains(&hosts.len()) {
            return Err("registry_hosts requires 1 to 128 exact DNS names".into());
        }
        let mut names = Vec::new();
        for host in hosts {
            if !valid_host(host) {
                return Err("registry_hosts accepts exact DNS names only, without schemes, ports, wildcards or IP addresses".into());
            }
            names.push(host.to_ascii_lowercase());
        }
        names.sort();
        names.dedup();
        Ok(Self {
            hosts: names.into(),
            strict: true,
            reviewer: None,
        })
    }
}

/// Called by the CLI before starting its runtime. No inherited host socket
/// or daemon process survives exec in the sandbox.
pub fn launch_if_helper() -> io::Result<()> {
    let mut args = std::env::args_os();
    if args.next().as_deref() != Some(std::ffi::OsStr::new(HELPER)) {
        // Only re-exec a binary that has registered this entry point.
        let _ = LAUNCHER.set(std::env::current_exe()?);
        return Ok(());
    }
    let program = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let listener = StdListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let proxy = format!("http://{addr}");
    let java_proxy = format!(
        "-Dhttps.proxyHost={} -Dhttps.proxyPort={}",
        addr.ip(),
        addr.port()
    );
    let control = UnixDatagram::unbound()?;
    control.connect(HANDOFF)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let fds = [listener.as_fd()];
    let mut message = SendAncillaryBuffer::new(&mut space);
    if !message.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("cannot pass proxy listener"));
    }
    sendmsg(
        &control,
        &[IoSlice::new(b"L")],
        &mut message,
        SendFlags::empty(),
    )?;
    Err(Command::new(program)
        .args(args)
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env("JAVA_TOOL_OPTIONS", java_proxy)
        .exec())
}

pub struct RegistryProxy(JoinHandle<()>);

impl Drop for RegistryProxy {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RegistryProxy {
    pub(crate) fn attach(
        cmd: &mut Command,
        policy: RegistryPolicy,
        workspace: &std::path::Path,
    ) -> io::Result<Self> {
        let review = approval::address(workspace)?;
        let launcher = LAUNCHER.get().ok_or_else(|| {
            io::Error::other("registry proxy requires launch_if_helper() at application startup")
        })?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("listener");
        let socket = tokio::net::UnixDatagram::bind(&path)?;
        cmd.arg("--ro-bind")
            .arg(path)
            .arg(HANDOFF)
            .arg("--ro-bind")
            .arg(launcher)
            .arg(HELPER)
            .args(["--", HELPER]);
        Ok(Self(tokio::spawn(async move {
            let listener = receive_listener(socket).await;
            drop(dir);
            if let Ok(listener) = listener {
                serve(listener, policy, review).await;
            }
        })))
    }
}

async fn receive_listener(socket: tokio::net::UnixDatagram) -> io::Result<TcpListener> {
    loop {
        socket.readable().await?;
        let received = socket.try_io(Interest::READABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            recvmsg(
                &socket,
                &mut [IoSliceMut::new(&mut [0])],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )?;
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(mut fds) = message
                    && let Some(fd) = fds.next()
                {
                    return Ok(StdListener::from(fd));
                }
            }
            Err(io::ErrorKind::InvalidData.into())
        });
        match received {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return TcpListener::from_std(result?),
        }
    }
}

async fn serve(listener: TcpListener, policy: RegistryPolicy, review: String) {
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if requests.len() < 32 => {
                let Ok((client, _)) = result else { break };
                let policy=policy.clone();
                let review = review.clone();
                requests.spawn(async move {
                    let _ = timeout(Duration::from_secs(600), relay(client,policy,&review)).await;
                });
            }
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

fn authority(header: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(header).ok()?.lines().next()?;
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let host = parts.next()?.strip_suffix(":443")?;
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return None;
    }
    valid_host(host).then_some(host)
}

async fn destination(policy: &RegistryPolicy, header: &[u8], review: &str) -> Option<String> {
    let host = authority(header)?.to_ascii_lowercase();
    if policy.hosts.contains(&host) {
        return Some(host);
    }
    if policy.strict {
        return None;
    }
    let allowed = match &policy.reviewer {
        Some(reviewer) => reviewer.ask(host.clone()).await,
        None => approval::ask(review, &host).await,
    };
    allowed.then_some(host)
}

async fn relay(mut client: TcpStream, policy: RegistryPolicy, review: &str) -> io::Result<()> {
    let setup = async {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() >= 8192 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            header.push(client.read_u8().await?);
        }
        let Some(host) = destination(&policy, &header, review).await else {
            client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await?;
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let hello = verified_hello(&mut client, &host).await?;
        // Only resolve the canonical registry name. Pin the vetted numeric address.
        let addresses: Vec<_> = lookup_host((host.as_str(), 443))
            .await?
            .filter(|addr| match addr.ip() {
                std::net::IpAddr::V4(ip) => {
                    !ip.is_private()
                        && !ip.is_link_local()
                        && !ip.is_documentation()
                        && !matches!(
                            ip.octets(),
                            [0 | 127 | 224..=255, ..]
                                | [100, 64..=127, ..]
                                | [192, 0, 0, _]
                                | [192, 88, 99, _]
                        )
                }
                std::net::IpAddr::V6(ip) => {
                    matches!(ip.segments()[0], 0x2000..=0x3fff)
                        && !matches!(
                            ip.segments(),
                            [0x2001, 0..=0x1ff | 0xdb8, ..]
                                | [0x2002, ..]
                                | [0x3fff, 0..=0xfff, ..]
                        )
                }
            })
            .collect();
        let mut upstream = TcpStream::connect(addresses.as_slice()).await?;
        upstream.write_all(&hello).await?;
        Ok::<_, io::Error>(upstream)
    };
    let budget = if policy.reviewer.is_some() { 75 } else { 15 };
    let mut upstream = timeout(Duration::from_secs(budget), setup).await??;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

// Inspect the TLS handshake without terminating TLS or installing a CA.
async fn verified_hello(client: &mut TcpStream, host: &str) -> io::Result<Vec<u8>> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut hello = Vec::new();
    let mut buf = [0; 4096];
    while hello.len() < 65536 {
        let n = client.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hello.extend_from_slice(&buf[..n]);
        let mut input = &buf[..n];
        while !input.is_empty() {
            if acceptor.read_tls(&mut input)? == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if let Some(handshake) = acceptor.accept().map_err(|_| io::ErrorKind::InvalidData)? {
                if handshake
                    .client_hello()
                    .server_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case(host))
                {
                    return Ok(hello);
                }
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_non_tls_and_mismatched_server_names_before_connecting() {
        #[expect(
            deprecated,
            reason = "generate a ClientHello fixture with the workspace ring provider"
        )]
        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            "pypi.org".try_into().unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        for (data, allowed) in [
            (b"plaintext".as_slice(), false),
            (hello.as_slice(), false),
            (hello.as_slice(), true),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut sender = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut receiver, _) = listener.accept().await.unwrap();
            sender.write_all(data).await.unwrap();
            sender.shutdown().await.unwrap();
            let host = if allowed {
                "pypi.org"
            } else {
                "index.crates.io"
            };
            assert_eq!(verified_hello(&mut receiver, host).await.is_ok(), allowed);
        }
    }

    async fn resolve(policy: &RegistryPolicy, header: &[u8]) -> Option<String> {
        destination(policy, header, "").await
    }

    #[tokio::test]
    async fn review_is_scoped_to_one_copy_and_connection() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let address = approval::address(root.path()).unwrap();
        let listener = tokio::net::UnixListener::bind(&address).unwrap();
        let policy = RegistryPolicy::default();
        let strict = RegistryPolicy::new(&["example.org".into()]).unwrap();
        let request = b"CONNECT SERVICES.GRADLE.ORG:443 HTTP/1.1\r\n\r\n";
        assert!(destination(&strict, request, &address).await.is_none());
        assert!(
            destination(&policy, request, &approval::address(other.path()).unwrap())
                .await
                .is_none()
        );
        for allow in [true, false] {
            let answer = async {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut host = vec![0; client.read_u8().await.unwrap() as usize];
                client.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"services.gradle.org");
                client.write_u8(u8::from(allow)).await.unwrap();
            };
            let (result, ()) = tokio::join!(destination(&policy, request, &address), answer);
            assert_eq!(result.as_deref(), allow.then_some("services.gradle.org"));
        }
        drop(listener);
        assert!(destination(&policy, request, &address).await.is_none());
    }

    #[tokio::test]
    async fn explicit_registry_hosts_recheck_redirects() {
        let policy = RegistryPolicy::new(&["services.gradle.org".into()]).unwrap();
        assert_eq!(
            resolve(&policy, b"CONNECT services.gradle.org:443 HTTP/1.1\r\n\r\n")
                .await
                .as_deref(),
            Some("services.gradle.org")
        );
        assert!(
            resolve(&policy, b"CONNECT github.com:443 HTTP/1.1\r\n\r\n")
                .await
                .is_none()
        );
        assert!(
            resolve(&policy, b"CONNECT index.crates.io:443 HTTP/1.1\r\n\r\n")
                .await
                .is_none()
        );
        for bad in [
            "*.org",
            "127.0.0.1",
            "[::1]",
            "host:443",
            "a..b",
            "https://repo.com",
            "local",
        ] {
            assert!(RegistryPolicy::new(&[bad.into()]).is_err());
        }
    }
    #[tokio::test]
    async fn exact_https_registry_authorities_only() {
        assert_eq!(
            resolve(
                &RegistryPolicy::default(),
                b"CONNECT INDEX.CRATES.IO:443 HTTP/1.1\r\n\r\n"
            )
            .await
            .as_deref(),
            Some("index.crates.io")
        );
        for authority in [
            "index.crates.io:80",
            "index.crates.io.example.org:443",
            "127.0.0.1:443",
            "index.crates.io@localhost:443",
            "[::1]:443",
            "example.org:443",
        ] {
            assert!(
                resolve(
                    &RegistryPolicy::default(),
                    format!("CONNECT {authority} HTTP/1.1\r\n\r\n").as_bytes()
                )
                .await
                .is_none()
            );
        }
        assert!(
            resolve(
                &RegistryPolicy::default(),
                b"GET https://index.crates.io HTTP/1.1\r\n\r\n"
            )
            .await
            .is_none()
        );
    }
}
