use std::env;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{self as tokio_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;
const COMMAND_CONNECT: u8 = 0x01;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x03;
const ADDRESS_IPV6: u8 = 0x04;

type Result<T> = std::result::Result<T, ProxyError>;

#[derive(Debug)]
enum ProxyError {
    Io(io::Error),
    Protocol(String),
    SocksReply { reply: Reply, message: String },
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Protocol(msg) => write!(f, "{msg}"),
            Self::SocksReply { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ProxyError {}

impl From<io::Error> for ProxyError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl ProxyError {
    fn is_unexpected_eof(&self) -> bool {
        matches!(self, Self::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Config {
    listen: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TargetAddr {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    ConnectionNotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let config = match parse_args(env::args().skip(1)) {
        Ok(config) => config,
        Err(ProxyError::Protocol(msg)) if msg == "help" => {
            print_help();
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    run(config).await
}

async fn run(config: Config) -> Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    let listen = listener.local_addr()?;
    eprintln!("socks5-wasip2 listening on {listen}");

    loop {
        let (stream, peer) = listener.accept().await?;
        eprintln!("accepted client {peer}");

        tokio::spawn(async move {
            if let Err(err) = handle_client(stream).await
                && !err.is_unexpected_eof()
            {
                eprintln!("client {peer}: {err}");
            }
        });
    }
}

async fn handle_client(mut client: TcpStream) -> Result<()> {
    handshake(&mut client).await?;

    let (_command, target) = match read_request(&mut client).await {
        Ok(request) => request,
        Err(err) => {
            let reply = match &err {
                ProxyError::SocksReply { reply, .. } => *reply,
                _ => Reply::GeneralFailure,
            };
            let _ = write_reply(&mut client, reply, None).await;
            return Err(err);
        }
    };

    let mut upstream = match connect_target(&target).await {
        Ok(stream) => stream,
        Err(err) => {
            let reply = reply_for_connect_error(&err);
            write_reply(&mut client, reply, None).await?;
            return Err(ProxyError::Io(err));
        }
    };

    let bound = upstream.local_addr().ok();
    write_reply(&mut client, Reply::Succeeded, bound).await?;
    eprintln!("proxying {target}");

    tokio_io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn handshake<S>(stream: &mut S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = stream.read_u8().await?;
    if version != SOCKS_VERSION {
        return Err(ProxyError::Protocol(format!(
            "unsupported SOCKS version 0x{version:02x}"
        )));
    }

    let method_count = stream.read_u8().await? as usize;
    if method_count == 0 {
        return Err(ProxyError::Protocol(
            "client offered no auth methods".into(),
        ));
    }

    let mut methods = vec![0_u8; method_count];
    stream.read_exact(&mut methods).await?;

    let method = if methods.contains(&METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    };

    stream.write_all(&[SOCKS_VERSION, method]).await?;
    stream.flush().await?;

    if method == METHOD_NO_ACCEPTABLE {
        return Err(ProxyError::Protocol(
            "client did not offer SOCKS5 no-auth method".into(),
        ));
    }

    Ok(())
}

async fn read_request<S>(stream: &mut S) -> Result<(u8, TargetAddr)>
where
    S: AsyncRead + Unpin,
{
    let version = stream.read_u8().await?;
    if version != SOCKS_VERSION {
        return Err(ProxyError::Protocol(format!(
            "unsupported request version 0x{version:02x}"
        )));
    }

    let command = stream.read_u8().await?;
    let reserved = stream.read_u8().await?;
    if reserved != 0 {
        return Err(ProxyError::Protocol(format!(
            "invalid reserved byte 0x{reserved:02x}"
        )));
    }

    let target = read_target_addr(stream).await?;
    if command != COMMAND_CONNECT {
        return Err(ProxyError::SocksReply {
            reply: Reply::CommandNotSupported,
            message: format!("unsupported SOCKS5 command 0x{command:02x}"),
        });
    }

    Ok((command, target))
}

async fn read_target_addr<S>(stream: &mut S) -> Result<TargetAddr>
where
    S: AsyncRead + Unpin,
{
    let atyp = stream.read_u8().await?;

    match atyp {
        ADDRESS_IPV4 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets).await?;
            let port = stream.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::from((
                Ipv4Addr::from(octets),
                port,
            ))))
        }
        ADDRESS_IPV6 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets).await?;
            let port = stream.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::from((
                Ipv6Addr::from(octets),
                port,
            ))))
        }
        ADDRESS_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            if len == 0 {
                return Err(ProxyError::Protocol("empty domain name".into()));
            }

            let mut bytes = vec![0_u8; len];
            stream.read_exact(&mut bytes).await?;
            let port = stream.read_u16().await?;
            let host = String::from_utf8(bytes)
                .map_err(|err| ProxyError::Protocol(format!("invalid domain name: {err}")))?;

            Ok(TargetAddr::Domain { host, port })
        }
        _ => Err(ProxyError::SocksReply {
            reply: Reply::AddressTypeNotSupported,
            message: format!("unsupported address type 0x{atyp:02x}"),
        }),
    }
}

async fn connect_target(target: &TargetAddr) -> io::Result<TcpStream> {
    match target {
        TargetAddr::Ip(addr) => TcpStream::connect(*addr).await,
        TargetAddr::Domain { host, port } => {
            let mut last_err = None;

            for addr in resolve_domain(host, *port)? {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last_err = Some(err),
                }
            }

            Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no address resolved for {host}:{port}"),
                )
            }))
        }
    }
}

#[cfg(all(target_os = "wasi", target_env = "p2"))]
fn resolve_domain(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    use wasip2::clocks::monotonic_clock;
    use wasip2::io::poll;
    use wasip2::sockets::instance_network;
    use wasip2::sockets::ip_name_lookup;
    use wasip2::sockets::network::{ErrorCode, IpAddress};

    const DNS_TIMEOUT_NS: u64 = 10_000_000_000;

    let network = instance_network::instance_network();
    let stream = ip_name_lookup::resolve_addresses(&network, host).map_err(wasi_dns_error)?;
    let timeout = monotonic_clock::subscribe_duration(DNS_TIMEOUT_NS);
    let pollable = stream.subscribe();
    let mut addrs = Vec::new();

    loop {
        match stream.resolve_next_address() {
            Ok(Some(IpAddress::Ipv4((a, b, c, d)))) => {
                addrs.push(SocketAddr::from((Ipv4Addr::new(a, b, c, d), port)));
            }
            Ok(Some(IpAddress::Ipv6((a, b, c, d, e, f, g, h)))) => {
                addrs.push(SocketAddr::from((
                    Ipv6Addr::from([a, b, c, d, e, f, g, h]),
                    port,
                )));
            }
            Ok(None) if addrs.is_empty() => {
                return Err(wasi_dns_error(ErrorCode::NameUnresolvable));
            }
            Ok(None) => return Ok(addrs),
            Err(ErrorCode::WouldBlock) => {
                // WASI poll is synchronous here. On the current-thread Tokio runtime, a slow
                // DNS lookup can block every proxy task until the lookup or timeout completes.
                // Replace this with an executor-aware WASI poll bridge when one is available.
                let ready = poll::poll(&[&pollable, &timeout]);
                match ready.first().copied() {
                    Some(0) => {}
                    Some(1) => return Err(wasi_dns_error(ErrorCode::Timeout)),
                    _ => return Err(wasi_dns_error(ErrorCode::Unknown)),
                }
            }
            Err(err) => return Err(wasi_dns_error(err)),
        }
    }
}

#[cfg(all(target_os = "wasi", target_env = "p2"))]
fn wasi_dns_error(err: wasip2::sockets::network::ErrorCode) -> io::Error {
    let kind = match err {
        wasip2::sockets::network::ErrorCode::AccessDenied => io::ErrorKind::PermissionDenied,
        wasip2::sockets::network::ErrorCode::InvalidArgument => io::ErrorKind::InvalidInput,
        wasip2::sockets::network::ErrorCode::NameUnresolvable => io::ErrorKind::NotFound,
        wasip2::sockets::network::ErrorCode::TemporaryResolverFailure
        | wasip2::sockets::network::ErrorCode::Timeout => io::ErrorKind::TimedOut,
        wasip2::sockets::network::ErrorCode::OutOfMemory => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::Other,
    };

    io::Error::new(kind, format!("WASI DNS lookup failed: {err}"))
}

#[cfg(not(all(target_os = "wasi", target_env = "p2")))]
fn resolve_domain(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;

    (host, port).to_socket_addrs().map(|iter| iter.collect())
}

async fn write_reply<S>(stream: &mut S, reply: Reply, bound: Option<SocketAddr>) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let bound = bound.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    let mut response = Vec::with_capacity(22);
    response.push(SOCKS_VERSION);
    response.push(reply as u8);
    response.push(0);

    match bound {
        SocketAddr::V4(addr) => {
            response.push(ADDRESS_IPV4);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            response.push(ADDRESS_IPV6);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
    }

    stream.write_all(&response).await?;
    stream.flush().await
}

fn reply_for_connect_error(err: &io::Error) -> Reply {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset => {
            Reply::ConnectionRefused
        }
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::NotFound => Reply::HostUnreachable,
        io::ErrorKind::TimedOut => Reply::TtlExpired,
        io::ErrorKind::PermissionDenied => Reply::ConnectionNotAllowed,
        io::ErrorKind::NetworkUnreachable => Reply::NetworkUnreachable,
        _ => Reply::HostUnreachable,
    }
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Config> {
    let mut listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080));
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(ProxyError::Protocol("help".into())),
            "-l" | "--listen" => {
                let value = args.next().ok_or_else(|| {
                    ProxyError::Protocol(format!("{arg} requires an address:port value"))
                })?;
                listen = parse_socket_addr(&value)?;
            }
            _ if arg.starts_with("--listen=") => {
                let value = arg.trim_start_matches("--listen=");
                listen = parse_socket_addr(value)?;
            }
            _ => {
                return Err(ProxyError::Protocol(format!(
                    "unrecognized argument {arg}; use --help"
                )));
            }
        }
    }

    Ok(Config { listen })
}

fn parse_socket_addr(value: &str) -> Result<SocketAddr> {
    value
        .parse()
        .map_err(|err| ProxyError::Protocol(format!("invalid listen address {value:?}: {err}")))
}

fn print_help() {
    println!(
        "socks5-wasip2\n\nUSAGE:\n    socks5-wasip2 [--listen <address:port>]\n\nOPTIONS:\n    -l, --listen <address:port>    Listen address, default 127.0.0.1:1080\n    -h, --help                     Print help\n\nOnly SOCKS5 NO AUTH + TCP CONNECT is supported."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn handshake_accepts_no_auth() {
        let (mut client, mut server) = duplex(64);

        let client_task = async {
            client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
            let mut response = [0_u8; 2];
            client.read_exact(&mut response).await.unwrap();
            response
        };

        let server_task = async { handshake(&mut server).await.unwrap() };
        let (response, _) = tokio::join!(client_task, server_task);

        assert_eq!(response, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn reads_domain_connect_request() {
        let (mut client, mut server) = duplex(128);

        let client_task = async {
            client
                .write_all(&[
                    0x05, 0x01, 0x00, 0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
                    b'c', b'o', b'm', 0x01, 0xbb,
                ])
                .await
                .unwrap();
        };

        let server_task = async { read_request(&mut server).await.unwrap() };
        let (_, (command, target)) = tokio::join!(client_task, server_task);

        assert_eq!(command, COMMAND_CONNECT);
        assert_eq!(
            target,
            TargetAddr::Domain {
                host: "example.com".into(),
                port: 443
            }
        );
    }

    #[test]
    fn parses_listen_argument() {
        let config = parse_args(
            ["--listen", "127.0.0.1:18080"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(config.listen, "127.0.0.1:18080".parse().unwrap());
    }
}
