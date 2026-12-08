//! A minimal RouterOS API client (verified TLS by default, login method of RouterOS 6.43+).

use crate::config::Device;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
mod reply;
use reply::Reply;
pub use reply::Row;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

// Put the deadline below TLS so each underlying socket operation uses the time left.
#[derive(Debug)]
struct Socket {
    tcp: TcpStream,
    deadline: Instant,
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "API command deadline exceeded"))
}

fn deadline_result(result: io::Result<usize>) -> io::Result<usize> {
    result.map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            io::Error::new(io::ErrorKind::TimedOut, "API command deadline exceeded")
        }
        _ => error,
    })
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(time_left(self.deadline)?))?;
        deadline_result(self.tcp.read(buf))
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(time_left(self.deadline)?))?;
        deadline_result(self.tcp.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

trait ApiStream: Read + Write + Send {
    fn socket(&mut self) -> &mut Socket;
}
impl ApiStream for Socket {
    fn socket(&mut self) -> &mut Socket {
        self
    }
}
impl ApiStream for openssl::ssl::SslStream<Socket> {
    fn socket(&mut self) -> &mut Socket {
        self.get_mut()
    }
}

pub struct Api {
    stream: Option<BufReader<Box<dyn ApiStream>>>,
    local: Option<IpAddr>,
    peer: Option<IpAddr>,
}

pub fn encode_len(n: usize) -> Vec<u8> {
    let n = n as u32;
    match n {
        0..=0x7F => vec![n as u8],
        0x80..=0x3FFF => (n | 0x8000).to_be_bytes()[2..].to_vec(),
        0x4000..=0x1F_FFFF => (n | 0xC0_0000).to_be_bytes()[1..].to_vec(),
        0x20_0000..=0x0FFF_FFFF => (n | 0xE000_0000).to_be_bytes().to_vec(),
        _ => [&[0xF0][..], &n.to_be_bytes()].concat(),
    }
}

impl Api {
    pub fn connect(device: &Device) -> Result<Api, String> {
        let host = device.host.as_str();
        if device.allow_plain_api {
            if device.ca_file.is_some() {
                return Err("ca_file cannot be combined with allow_plain_api".into());
            }
            eprintln!("mtcap: WARNING: allow_plain_api is enabled for {}; the RouterOS password will be sent without TLS", device.name);
        }
        let addr = (host, device.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .next()
            .ok_or_else(|| format!("cannot resolve {host}"))?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let local = stream.local_addr().ok().map(|addr| addr.ip());
        let peer = stream.peer_addr().ok().map(|addr| addr.ip());
        let stream = Socket {
            tcp: stream,
            deadline: Instant::now() + COMMAND_TIMEOUT,
        };
        let stream: Box<dyn ApiStream> = if device.allow_plain_api {
            Box::new(stream)
        } else {
            let tls_error = |e| format!("configure API-SSL: {e}");
            let mut connector =
                SslConnector::builder(SslMethod::tls_client()).map_err(tls_error)?;
            connector
                .set_min_proto_version(Some(SslVersion::TLS1_2))
                .map_err(tls_error)?;
            if let Some(path) = &device.ca_file {
                connector.set_ca_file(path).map_err(tls_error)?;
            }
            let tls = connector
                .build()
                .connect(host, stream)
                .map_err(|e| format!("API-SSL handshake with {host} failed: {e}"))?;
            Box::new(tls)
        };
        Ok(Api {
            stream: Some(BufReader::new(stream)),
            local,
            peer,
        })
    }

    /// Our address as the router sees it: the natural target for the stream.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.local
    }

    pub fn peer_ip(&self) -> Option<IpAddr> {
        self.peer
    }

    pub fn login(&mut self, user: &str, password: &str) -> Result<(), String> {
        let rows = self.run(&[
            "/login",
            &format!("=name={user}"),
            &format!("=password={password}"),
        ])?;
        if rows.iter().any(|r| r.contains_key("ret")) {
            return Err("RouterOS older than 6.43 is not supported".into());
        }
        Ok(())
    }

    /// Only a fully consumed reply can be followed by another command.
    pub fn run(&mut self, words: &[&str]) -> Result<Vec<Row>, String> {
        self.run_until(words, Instant::now() + COMMAND_TIMEOUT)
    }

    fn run_until(&mut self, words: &[&str], deadline: Instant) -> Result<Vec<Row>, String> {
        let mut stream = self
            .stream
            .take()
            .ok_or("API connection is closed; reconnect before retrying")?;
        stream.get_mut().socket().deadline = deadline;
        let mut buf = Vec::new();
        for word in words {
            buf.extend(encode_len(word.len()));
            buf.extend(word.as_bytes());
        }
        buf.push(0);
        stream
            .get_mut()
            .write_all(&buf)
            .map_err(|e| format!("API write failed: {e}"))?;
        let reply = reply::read_reply(&mut stream)
            .and_then(|reply| time_left(deadline).map(|_| reply))
            .map_err(|e| format!("API read failed: {e}"))?;
        self.stream = Some(stream);
        match reply {
            Reply::Rows(rows) => Ok(rows),
            Reply::Trap(message) => Err(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn sentence(words: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        for w in words {
            buf.extend(encode_len(w.len()));
            buf.extend(w.as_bytes());
        }
        buf.push(0);
        buf
    }

    #[test]
    fn partial_reads_do_not_extend_the_command_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_millis(120);
        let mut api = Api {
            stream: Some(BufReader::new(Box::new(Socket { tcp, deadline }))),
            local: None,
            peer: None,
        };
        let server = std::thread::spawn(move || {
            for byte in sentence(&["!done"]) {
                std::thread::sleep(Duration::from_millis(30));
                if peer.write_all(&[byte]).is_err() {
                    break;
                }
            }
        });
        assert!(api
            .run_until(&["/test"], deadline)
            .unwrap_err()
            .contains("deadline"));
        assert!(api.run(&["/again"]).unwrap_err().contains("closed"));
        server.join().unwrap();
    }

    #[test]
    fn talks_to_a_router() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let read_command =
                |s: &mut TcpStream| reply::read_sentence(s, &mut reply::Budget::default()).unwrap();
            let login = read_command(&mut stream);
            assert_eq!(login, ["/login", "=name=admin", "=password=secret"]);
            stream.write_all(&sentence(&["!done"])).unwrap();
            assert_eq!(read_command(&mut stream), ["/tool/sniffer/print"]);
            stream
                .write_all(&sentence(&[
                    "!re",
                    "=running=false",
                    "=filter-port=",
                    "=streaming-server=0.0.0.0:37008",
                ]))
                .unwrap();
            stream.write_all(&sentence(&["!done"])).unwrap();
            assert_eq!(
                read_command(&mut stream),
                ["/tool/sniffer/set", "=filter-port=nonsense"]
            );
            stream
                .write_all(&sentence(&["!trap", "=category=1", "=message=bad port"]))
                .unwrap();
            stream.write_all(&sentence(&["!done"])).unwrap();
            assert_eq!(read_command(&mut stream), ["/next"]);
            stream.write_all(&sentence(&["!empty"])).unwrap();
            stream.write_all(&sentence(&["!done", "=ret=ok"])).unwrap();
            assert_eq!(read_command(&mut stream), ["/last"]);
            stream.write_all(&sentence(&["!fatal"])).unwrap();
        });
        let device = Device {
            name: "test".into(),
            host: "127.0.0.1".into(),
            user: "test".into(),
            port,
            allow_plain_api: true,
            ca_file: None,
            stream_to: None,
            source: None,
        };
        let mut api = Api::connect(&device).unwrap();
        api.login("admin", "secret").unwrap();
        let rows = api.run(&["/tool/sniffer/print"]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["streaming-server"], "0.0.0.0:37008");
        assert_eq!(rows[0]["filter-port"], "");
        assert_eq!(
            api.run(&["/tool/sniffer/set", "=filter-port=nonsense"])
                .unwrap_err(),
            "bad port"
        );
        assert_eq!(api.run(&["/next"]).unwrap()[0]["ret"], "ok");
        assert!(api.run(&["/last"]).is_err());
        assert!(api.run(&["/again"]).unwrap_err().contains("closed"));
        server.join().unwrap();
    }
}
