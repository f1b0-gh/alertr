use std::{io::Read, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Certificate, Method, Url,
    blocking::Client,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde::Deserialize;
use serde_json::Value;

use crate::codec::{is_digest, parse, read};

pub(super) const STATE_SCHEMA: &[u8] = include_bytes!("../../schema/elastic-state.json");
pub(super) const ALERT_SCHEMA: &[u8] = include_bytes!("../../schema/elastic-siem-index.json");
pub(super) const LEGACY_SCHEMA: &[u8] = include_bytes!("../../schema/elastic-index.json");
const MAX_RESPONSE: u64 = 16 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientConfig {
    pub endpoint: String,
    pub api_key: Option<String>,
    pub ca_file: Option<PathBuf>,
}

pub(crate) fn valid_index(name: &str, profile: bool) -> bool {
    let lowercase_or_digit = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let max = if profile { 128 } else { 255 };
    !name.is_empty()
        && name.len() <= max
        && name.bytes().next().is_some_and(lowercase_or_digit)
        && name
            .bytes()
            .all(|b| lowercase_or_digit(b) || matches!(b, b'_' | b'-') || (!profile && b == b'.'))
}

pub(super) struct Elastic {
    client: Client,
    origin: Url,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    Indexed,
    Replayed,
    Stale,
}

fn same_index_doc(result: &Value, index: &str, id: &str) -> Result<()> {
    ensure!(
        result["_index"] == index && result["_id"] == id,
        "unexpected Elasticsearch document identity"
    );
    Ok(())
}

pub(super) struct Document {
    pub source: Value,
    sequence: u64,
    term: u64,
}

pub(crate) fn valid_origin(endpoint: &str, origin: &Url, authenticated: bool) -> bool {
    let authority = endpoint
        .split_once("://")
        .map(|(_, rest)| rest.trim_end_matches('/'));
    matches!(origin.scheme(), "http" | "https")
        && origin.has_host()
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.port() != Some(0)
        && origin.query().is_none()
        && origin.fragment().is_none()
        && origin.path() == "/"
        && authority.is_some_and(|s| !s.contains(['@', '/', '\\']))
        && (!authenticated || origin.scheme() == "https")
}
pub(crate) fn elastic_headers(
    key: Option<&str>,
) -> Result<HeaderMap, reqwest::header::InvalidHeaderValue> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(key) = key {
        let mut auth = HeaderValue::from_str(&format!("ApiKey {key}"))?;
        auth.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth);
    }
    Ok(headers)
}

impl Elastic {
    pub fn new(config: ClientConfig, timeout_ms: u64) -> Result<Self> {
        let origin = Url::parse(&config.endpoint)?;
        ensure!(
            valid_origin(&config.endpoint, &origin, config.api_key.is_some())
                && (1..=120000).contains(&timeout_ms),
            "invalid Elasticsearch origin, credentials or deadline"
        );
        let headers =
            elastic_headers(config.api_key.as_deref()).context("invalid API key header")?;
        let mut client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .timeout(Duration::from_millis(timeout_ms));
        if let Some(file) = config.ca_file.filter(|_| origin.scheme() == "https") {
            let pem = read(&file, 8 << 20)?;
            let certificates = Certificate::from_pem_bundle(&pem)?;
            ensure!(!certificates.is_empty(), "empty certificate authority file");
            client = client.tls_built_in_root_certs(false);
            for cert in certificates {
                client = client.add_root_certificate(cert);
            }
        }
        Ok(Self {
            client: client.build()?,
            origin,
        })
    }

    pub fn request(
        &self,
        method: Method,
        index: &str,
        suffix: &str,
        payload: Option<&Value>,
        max: u64,
    ) -> Result<(u16, Value)> {
        let url = self.origin.join(&format!("/{index}{suffix}"))?;
        let mut request = self.client.request(method, url);
        if let Some(body) = payload {
            request = request.json(body);
        }
        let response = request
            .send()
            .map_err(reqwest::Error::without_url)
            .context("Elasticsearch request failed")?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        response
            .take(max + 1)
            .read_to_end(&mut bytes)
            .context("Elasticsearch response read failed")?;
        ensure!(
            bytes.len() as u64 <= max,
            "Elasticsearch response exceeds size limit"
        );
        let value = parse(&bytes).context("invalid Elasticsearch response")?;
        ensure!(value.is_object(), "invalid Elasticsearch response");
        Ok((status, value))
    }

    pub fn ensure_index(&self, index: &str, schema: &[u8], create: bool) -> Result<()> {
        let definition = parse(schema)?;
        let get = || {
            self.request(
                Method::GET,
                index,
                "?flat_settings=true",
                None,
                MAX_RESPONSE,
            )
        };
        let (mut status, mut target) = get()?;
        if status == 404 && create {
            let (code, response) =
                self.request(Method::PUT, index, "", Some(&definition), MAX_RESPONSE)?;
            ensure!(
                code == 200 || response["error"]["type"] == "resource_already_exists_exception",
                "Elasticsearch index creation returned HTTP {code}"
            );
            (status, target) = get()?;
        }
        ensure!(
            status == 200,
            "Elasticsearch index lookup returned HTTP {status}"
        );
        let settings = &target[index]["settings"];
        ensure!(
            target.as_object().is_some_and(|m| m.len() == 1)
                && target[index]["mappings"] == definition["mappings"]
                && settings
                    .get("index.mapping.source.mode")
                    .is_none_or(|v| v == "stored")
                && settings
                    .get("index.final_pipeline")
                    .is_none_or(|v| v == "_none"),
            "Elasticsearch index differs from the expected mapping"
        );
        Ok(())
    }

    pub fn read(&self, index: &str, id: &str) -> Result<Option<Document>> {
        let (code, mut hit) = self.request(
            Method::GET,
            index,
            &format!("/_doc/{id}"),
            None,
            MAX_RESPONSE,
        )?;
        if code == 404 && hit["found"] == false {
            same_index_doc(&hit, index, id)?;
            return Ok(None);
        }
        ensure!(
            code == 200,
            "Elasticsearch document lookup returned HTTP {code}"
        );
        same_index_doc(&hit, index, id)?;
        Ok(Some(Document {
            sequence: hit["_seq_no"]
                .as_u64()
                .context("missing Elasticsearch sequence")?,
            term: hit["_primary_term"]
                .as_u64()
                .context("missing Elasticsearch primary term")?,
            source: hit
                .get_mut("_source")
                .context("missing Elasticsearch source")?
                .take(),
        }))
    }

    pub fn write(
        &self,
        index: &str,
        id: &str,
        source: &Value,
        before: Option<&Document>,
    ) -> Result<bool> {
        let path = match before {
            None => format!("/_create/{id}?pipeline=_none"),
            Some(doc) => format!(
                "/_doc/{id}?pipeline=_none&if_seq_no={}&if_primary_term={}",
                doc.sequence, doc.term
            ),
        };
        let (code, response) =
            self.request(Method::PUT, index, &path, Some(source), MAX_RESPONSE)?;
        match code {
            200 | 201 => {
                same_index_doc(&response, index, id)?;
                Ok(true)
            }
            409 if response["error"]["type"] == "version_conflict_engine_exception" => Ok(false),
            _ => bail!("Elasticsearch conditional write returned HTTP {code}"),
        }
    }

    pub fn claim(&self, index: &str, id: &str, source: &Value) -> Result<bool> {
        if self.write(index, id, source, None)? {
            return Ok(true);
        }
        Ok(self.read(index, id)?.is_some_and(|d| d.source == *source))
    }

    pub fn deliver(&self, index: &str, generation: i64, alert: &Value) -> Result<Delivery> {
        let finding = super::string(alert, "/event/id")?;
        ensure!(
            is_digest(finding) && generation > 0,
            "invalid committed alert identity or generation"
        );
        let path = format!("/_doc/{finding}");
        let (code, response) = self.request(
            Method::PUT,
            index,
            &format!("{path}?version_type=external&version={generation}&pipeline=_none"),
            Some(alert),
            MAX_RESPONSE,
        )?;
        if matches!(code, 200 | 201) {
            same_index_doc(&response, index, finding)?;
            return Ok(Delivery::Indexed);
        }
        ensure!(
            code == 409 && response["error"]["type"] == "version_conflict_engine_exception",
            "Elasticsearch document write returned HTTP {code}"
        );
        let (code, stored) = self.request(Method::GET, index, &path, None, MAX_RESPONSE)?;
        ensure!(
            code == 200,
            "Elasticsearch conflict read returned HTTP {code}"
        );
        same_index_doc(&stored, index, finding)?;
        let version = stored["_version"]
            .as_i64()
            .context("invalid Elasticsearch generation")?;
        if version > generation {
            return Ok(Delivery::Stale);
        }
        ensure!(
            version == generation && stored["_source"] == *alert,
            "Elasticsearch content conflicts with the committed generation"
        );
        Ok(Delivery::Replayed)
    }
}
