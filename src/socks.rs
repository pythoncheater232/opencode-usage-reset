//! Minimal SOCKS5 client (no auth, domain ATYP).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub fn connect(host: &str, port: u16, via_host: &str, via_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect((via_host, via_port))?;
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    s.set_write_timeout(Some(Duration::from_secs(20))).ok();
    // greeting: version 5, 1 method (no auth)
    s.write_all(&[5, 1, 0])?;
    let mut g = [0u8; 2];
    s.read_exact(&mut g)?;
    if g[0] != 5 || g[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bad socks greeting {:?} (proxy wants auth?)", g),
        ));
    }
    // CONNECT, domain name form (DNS resolved by the proxy - --socks5-hostname style)
    let hb = host.as_bytes();
    if hb.len() > 255 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hostname too long",
        ));
    }
    let mut req = vec![5u8, 1, 0, 3, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep)?;
    if rep[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("socks CONNECT refused (rep={})", rep[1]),
        ));
    }
    // skip bound address
    match rep[3] {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b)?;
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            let mut b = vec![0u8; l[0] as usize];
            s.read_exact(&mut b)?;
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b)?;
        }
        _ => {}
    }
    let mut p = [0u8; 2];
    s.read_exact(&mut p)?;
    s.set_read_timeout(None).ok();
    s.set_write_timeout(None).ok();
    Ok(s)
}