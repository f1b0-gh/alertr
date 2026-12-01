//! One-shot faults for the disposable real-service contracts.
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use tokio_postgres::config::Host;
use url::Url;

use crate::store::{Destination, destination};

#[derive(Clone, Copy)]
pub(super) enum Service {
    Postgres,
    Elastic,
}
#[derive(Clone, Copy)]
pub(super) enum Fault {
    LostReply,
    Unavailable,
}

impl Service {
    pub fn profile(self) -> Result<Destination> {
        let key = match self {
            Self::Postgres => "ALERTR_TEST_STREAM_PG_PROFILE",
            Self::Elastic => "ALERTR_TEST_STREAM_ES_PROFILE",
        };
        let profile = destination(&PathBuf::from(
            std::env::var_os(key).context("missing local fixture profile")?,
        ))?;
        ensure!(
            matches!(
                (self, &profile),
                (Self::Postgres, Destination::Postgres { .. })
                    | (Self::Elastic, Destination::Elasticsearch { .. })
            ),
            "wrong disposable fixture type"
        );
        Ok(profile)
    }
}

// Read a plaintext PostgreSQL backend reply packet, withholding INSERT completion until
// ReadyForQuery proves autocommit completed. All earlier packets reach the real client.
async fn postgres_reply(
    upstream: &mut tokio::net::tcp::ReadHalf<'_>,
    client: &mut tokio::net::tcp::WriteHalf<'_>,
) -> Result<()> {
    let mut inserted = false;
    loop {
        let kind = upstream.read_u8().await?;
        let size = upstream.read_u32().await?;
        ensure!(
            (4..=8 << 20).contains(&size),
            "unexpected backend packet size"
        );
        let mut payload = vec![0; usize::try_from(size - 4)?];
        upstream.read_exact(&mut payload).await?;
        if kind == b'C' && payload == b"INSERT 0 1\0" {
            inserted = true;
        }
        if inserted {
            if kind == b'Z' {
                return Ok(());
            }
        } else {
            client.write_u8(kind).await?;
            client.write_u32(size).await?;
            client.write_all(&payload).await?;
        }
    }
}

async fn lose_reply(
    service: Service,
    mut client: TcpStream,
    mut upstream: TcpStream,
) -> Result<()> {
    let (mut client_in, mut client_out) = client.split();
    let (mut upstream_in, mut upstream_out) = upstream.split();
    let reply = async {
        match service {
            Service::Postgres => postgres_reply(&mut upstream_in, &mut client_out).await,
            Service::Elastic => {
                let mut status = Vec::new();
                BufReader::new(upstream_in.take(4096))
                    .read_until(b'\n', &mut status)
                    .await?;
                ensure!(
                    status.starts_with(b"HTTP/1.1 201 "),
                    "expected committed create reply"
                );
                Ok(())
            }
        }
    };
    tokio::select! {
        result=reply=>result,
        done=copy(&mut client_in,&mut upstream_out)=>{done?;bail!("client closed before commit");}
    }
}

pub(super) struct Proxy {
    job: JoinHandle<io::Result<()>>,
    observed: oneshot::Receiver<Result<()>>,
}

impl Proxy {
    pub async fn start(service: Service, fault: Fault) -> Result<(Self, Destination)> {
        let mut config = service.profile()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let target = match &mut config {
            Destination::Postgres {
                connection_string, ..
            } => {
                let parsed: tokio_postgres::Config = connection_string.parse()?;
                let [Host::Tcp(host)] = parsed.get_hosts() else {
                    bail!("expected one loopback PostgreSQL host")
                };
                let target = SocketAddr::new(
                    host.parse()?,
                    parsed.get_ports().first().copied().unwrap_or(5432),
                );
                let mut url = Url::parse("postgresql://127.0.0.1")?;
                url.set_port(Some(port))
                    .map_err(|_| anyhow::anyhow!("invalid test port"))?;
                url.set_username(parsed.get_user().context("missing fixture user")?)
                    .map_err(|_| anyhow::anyhow!("invalid fixture username"))?;
                let password = parsed.get_password().map(std::str::from_utf8).transpose()?;
                url.set_password(password)
                    .map_err(|_| anyhow::anyhow!("invalid fixture password"))?;
                url.path_segments_mut()
                    .map_err(|_| anyhow::anyhow!("invalid fixture URI"))?
                    .clear()
                    .push(parsed.get_dbname().context("missing fixture database")?);
                url.query_pairs_mut().append_pair("sslmode", "disable");
                *connection_string = url.to_string();
                target
            }
            Destination::Elasticsearch { endpoint, .. } => {
                let parsed = Url::parse(endpoint)?;
                ensure!(
                    parsed.scheme() == "http",
                    "fault tests require plain HTTP on loopback"
                );
                let target = SocketAddr::new(
                    parsed
                        .host_str()
                        .context("missing fixture host")?
                        .parse::<IpAddr>()?,
                    parsed
                        .port_or_known_default()
                        .context("missing fixture port")?,
                );
                *endpoint = format!("http://127.0.0.1:{port}");
                target
            }
        };
        ensure!(
            target.ip().is_loopback(),
            "fault tests require a loopback service"
        );
        let (sender, observed) = oneshot::channel();
        let job = tokio::spawn(async move {
            let (client, _) = listener.accept().await?;
            let first = match fault {
                Fault::Unavailable => {
                    drop(client);
                    Ok(())
                }
                Fault::LostReply => {
                    lose_reply(service, client, TcpStream::connect(target).await?).await
                }
            };
            let _ = sender.send(first);
            loop {
                let (mut client, _) = listener.accept().await?;
                let mut upstream = TcpStream::connect(target).await?;
                let _ = copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
        Ok((Self { job, observed }, config))
    }
    pub async fn saw_fault(&mut self) -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(10), &mut self.observed).await???;
        Ok(())
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.job.abort();
    }
}
