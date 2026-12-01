//! Adversarial qualification component, never a production triage policy.
use std::io::{Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut input)?;
    let task: serde_json::Value = serde_json::from_slice(&input)?;
    let request = task["request_sha256"].as_str().ok_or("missing request")?;
    match request.as_bytes().first() {
        Some(b'a') => {
            if std::env::vars_os().next().is_some() {
                return Err("inherited environment".into());
            }
        }
        Some(b'b') => {
            if std::fs::read("/etc/passwd").is_ok() || std::fs::write("leak", b"data").is_ok() {
                return Err("filesystem access".into());
            }
        }
        Some(b'c') => {
            let id = task["candidate_ids"][0]
                .as_str()
                .ok_or("missing candidate")?;
            let port = u16::from_str_radix(id.get(..4).ok_or("invalid candidate")?, 16)?;
            if std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
                return Err("network access".into());
            }
        }
        Some(b'd') => loop {
            std::hint::black_box(1_u64);
        },
        Some(b'e') => {
            let chunk = [b'x'; 4096];
            loop {
                std::io::stdout().write_all(&chunk)?;
            }
        }
        Some(b'f') => {
            let mut bytes = Vec::new();
            for n in 0..128 * 1024 * 1024_u32 {
                bytes.push(std::hint::black_box(n as u8));
            }
            std::hint::black_box(bytes);
        }
        Some(b'0') => std::thread::sleep(std::time::Duration::from_secs(60)),
        Some(b'1') => {
            std::io::stdout().write_all(b"{\"action\":\"shell\"}")?;
            return Ok(());
        }
        _ => return Err("unknown probe".into()),
    }
    let proposal = serde_json::json!({"format":"detectr.triage-proposal/1", "request_sha256":request,
        "candidate_ids":task["candidate_ids"], "action":"complete"});
    std::io::stdout().write_all(&serde_json::to_vec(&proposal)?)?;
    Ok(())
}
