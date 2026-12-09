//! A single WASI 0.3 command invocation forwards one admitted ticket lookup.
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::{Value, json};
use wasip3::http_compat::{http_from_wasi_response, http_into_wasi_request};

const MAX_REQUEST: usize = 64 * 1024;
const MAX_RESPONSE: usize = 16 * 1024;

struct Executor;
wasip3::cli::command::export!(Executor);

async fn request_body() -> Result<Vec<u8>, ()> {
    let (mut stream, completion) = wasip3::cli::stdin::read_via_stream();
    let mut body = Vec::new();
    loop {
        let (_, chunk) = stream.read(Vec::with_capacity(4096)).await;
        if chunk.is_empty() {
            break;
        }
        if body.len() + chunk.len() > MAX_REQUEST {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    drop(stream);
    completion.await.map_err(|_| ())?;
    Ok(body)
}

#[derive(Debug)]
enum Failure {
    InvalidReply,
    BeforeDispatch,
    Unavailable,
}

async fn consult(endpoint: &str, body: Vec<u8>) -> Result<Value, Failure> {
    let request = Request::post(endpoint)
        .header("content-type", "application/json")
        .header("content-length", body.len())
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| Failure::Unavailable)?;
    let outgoing = http_into_wasi_request(request).map_err(|_| Failure::Unavailable)?;
    let incoming = wasip3::http::client::send(outgoing)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let response = http_from_wasi_response(incoming).map_err(|_| Failure::Unavailable)?;
    match response.status() {
        StatusCode::UNPROCESSABLE_ENTITY => return Err(Failure::InvalidReply),
        StatusCode::BAD_REQUEST
        | StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::NOT_FOUND
        | StatusCode::CONFLICT
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNSUPPORTED_MEDIA_TYPE
        | StatusCode::SERVICE_UNAVAILABLE => return Err(Failure::BeforeDispatch),
        StatusCode::OK => {}
        _ => return Err(Failure::Unavailable),
    }
    let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|_| Failure::Unavailable)?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidReply)
}

impl wasip3::exports::cli::run::Guest for Executor {
    async fn run() -> Result<(), ()> {
        let args = wasip3::cli::environment::get_arguments();
        let [_, endpoint] = args.as_slice() else {
            return Err(());
        };
        let request = request_body().await?;
        let reply = match consult(endpoint, request).await {
            Ok(answer) => json!({"status":"ok","answer":answer}),
            Err(Failure::InvalidReply) => json!({"status":"invalid"}),
            Err(Failure::BeforeDispatch) => json!({"status":"not_dispatched"}),
            Err(Failure::Unavailable) => json!({"status":"unavailable"}),
        };
        let data = serde_json::to_vec(&reply).map_err(|_| ())?;
        let (mut sender, receiver) = wasip3::wit_stream::new();
        let (written, remaining) = futures::join!(
            async move { wasip3::cli::stdout::write_via_stream(receiver).await },
            async {
                let rest = sender.write_all(data).await;
                drop(sender);
                rest
            },
        );
        written.map_err(|_| ())?;
        if remaining.is_empty() {
            Ok(())
        } else {
            Err(())
        }
    }
}
