//! OCI Distribution HTTP API.
//!
//! Names the ORAS library and does not pin a crate version.
//! This client speaks the distribution HTTP API directly. It does not
//! read a Docker config and it does not encrypt blobs. One repository
//! per tenant: `{repository}/{tenant}`.

use std::io::Read;
use std::time::{Duration, SystemTime};

use crate::store::{BlobInfo, BlobStore};

/// OCI image manifest media type. This string is the OCI image spec.
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

pub struct OciStore {
    agent: ureq::Agent,
    registry: String,
    repository: String,
    username: Option<String>,
    password: Option<String>,
}

pub struct OciConfig {
    pub registry: String,
    pub repository: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl OciStore {
    pub fn new(config: OciConfig) -> Result<Self, String> {
        if config.registry.is_empty() || config.repository.is_empty() {
            return Err("oci needs --registry and --repository".to_string());
        }
        if !config.registry.starts_with("https://") && !config.registry.starts_with("http://") {
            return Err(format!(
                "oci registry {} must start with https:// or http://",
                config.registry
            ));
        }
        Ok(Self {
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(60))
                .build(),
            registry: config.registry.trim_end_matches('/').to_string(),
            repository: config.repository.trim_matches('/').to_string(),
            username: config.username,
            password: config.password,
        })
    }

    fn repo(&self, tenant: &str) -> String {
        format!("{}/{}", self.repository, tenant)
    }
}

impl BlobStore for OciStore {
    fn head(&self, key: &str) -> Result<Option<BlobInfo>, String> {
        let target = parse_key(key)?;
        let url = match &target {
            Target::Blob { tenant, digest } => {
                format!("{}/v2/{}/blobs/{digest}", self.registry, self.repo(tenant))
            }
            Target::Manifest { tenant, snapshot } => {
                format!(
                    "{}/v2/{}/manifests/{snapshot}",
                    self.registry,
                    self.repo(tenant)
                )
            }
        };
        match call(
            &self.agent,
            "HEAD",
            &url,
            &self.username,
            &self.password,
            &[],
            None,
        )? {
            Call::Missing => Ok(None),
            Call::Bytes { headers, .. } => {
                let len = header(&headers, "content-length")?
                    .parse::<u64>()
                    .map_err(|e| format!("oci content-length for {key}: {e}"))?;
                // The distribution spec does not require Last-Modified.
                // A missing date is "just written": gc must not delete a
                // blob whose age it cannot prove. OCI gc refuses to list
                // instead of sweeping.
                let modified = headers
                    .iter()
                    .find(|(name, _)| name == "last-modified")
                    .map(|(_, value)| crate::s3::parse_http_date(value))
                    .transpose()?
                    .unwrap_or_else(SystemTime::now);
                Ok(Some(BlobInfo { len, modified }))
            }
        }
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), String> {
        let target = parse_key(key)?;
        match target {
            Target::Blob { tenant, digest } => {
                let url = format!(
                    "{}/v2/{}/blobs/uploads/?digest={}",
                    self.registry,
                    self.repo(&tenant),
                    digest
                );
                let status = send(
                    &self.agent,
                    "POST",
                    &url,
                    &self.username,
                    &self.password,
                    &[("content-type", "application/octet-stream")],
                    bytes,
                )?;
                if status == 201 || status == 202 {
                    Ok(())
                } else {
                    Err(format!("oci blob upload {digest} returned {status}"))
                }
            }
            Target::Manifest { tenant, snapshot } => {
                let url = format!(
                    "{}/v2/{}/manifests/{snapshot}",
                    self.registry,
                    self.repo(&tenant)
                );
                let status = send(
                    &self.agent,
                    "PUT",
                    &url,
                    &self.username,
                    &self.password,
                    &[("content-type", OCI_MANIFEST_MEDIA_TYPE)],
                    bytes,
                )?;
                if status == 201 || status == 200 {
                    Ok(())
                } else {
                    Err(format!("oci manifest put {snapshot} returned {status}"))
                }
            }
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, String> {
        let target = parse_key(key)?;
        let (url, accept) = match &target {
            Target::Blob { tenant, digest } => (
                format!("{}/v2/{}/blobs/{digest}", self.registry, self.repo(tenant)),
                "application/octet-stream",
            ),
            Target::Manifest { tenant, snapshot } => (
                format!(
                    "{}/v2/{}/manifests/{snapshot}",
                    self.registry,
                    self.repo(tenant)
                ),
                OCI_MANIFEST_MEDIA_TYPE,
            ),
        };
        match call(
            &self.agent,
            "GET",
            &url,
            &self.username,
            &self.password,
            &[("accept", accept)],
            None,
        )? {
            Call::Missing => Err(format!("oci object {key} is missing")),
            Call::Bytes { status, body, .. } => {
                if status == 200 {
                    Ok(body)
                } else {
                    Err(format!("oci get {key} returned {status}"))
                }
            }
        }
    }

    fn list(&self, _prefix: &str) -> Result<Vec<String>, String> {
        Err(
            "the OCI distribution API has no blob listing, so gc cannot mark unreferenced blobs; use an s3 target for gc"
                .to_string(),
        )
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let target = parse_key(key)?;
        let url = match target {
            Target::Blob { tenant, digest } => {
                format!("{}/v2/{}/blobs/{digest}", self.registry, self.repo(&tenant))
            }
            Target::Manifest { tenant, snapshot } => {
                format!(
                    "{}/v2/{}/manifests/{snapshot}",
                    self.registry,
                    self.repo(&tenant)
                )
            }
        };
        match call(
            &self.agent,
            "DELETE",
            &url,
            &self.username,
            &self.password,
            &[],
            None,
        )? {
            Call::Missing => Err(format!("oci object {key} is missing")),
            Call::Bytes { status, .. } => {
                if status == 202 || status == 200 {
                    Ok(())
                } else {
                    Err(format!("oci delete {key} returned {status}"))
                }
            }
        }
    }
}

enum Target {
    Blob { tenant: String, digest: String },
    Manifest { tenant: String, snapshot: String },
}

fn parse_key(key: &str) -> Result<Target, String> {
    let tenant_and_rest = if let Some(at) = key.find("/tenants/") {
        &key[at + "/tenants/".len()..]
    } else if let Some(rest) = key.strip_prefix("tenants/") {
        rest
    } else {
        return Err(format!("oci key {key} is not a tenant object key"));
    };
    let (tenant, rest) = tenant_and_rest
        .split_once('/')
        .ok_or_else(|| format!("oci key {key} has no tenant"))?;
    if tenant.is_empty() {
        return Err(format!("oci key {key} has an empty tenant"));
    }
    if let Some(hex) = rest.strip_prefix("blobs/sha256/") {
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("oci blob digest in {key} is not sha256 hex"));
        }
        return Ok(Target::Blob {
            tenant: tenant.to_string(),
            digest: format!("sha256:{hex}"),
        });
    }
    if let Some(snapshot) = rest.strip_prefix("manifests/") {
        return Ok(Target::Manifest {
            tenant: tenant.to_string(),
            snapshot: snapshot.to_string(),
        });
    }
    Err(format!("oci key {key} is neither a blob nor a manifest"))
}

enum Call {
    Missing,
    Bytes {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

fn call(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    username: &Option<String>,
    password: &Option<String>,
    extra: &[(&str, &str)],
    _body: Option<&[u8]>,
) -> Result<Call, String> {
    let mut request = agent.request(method, url);
    for (name, value) in extra {
        request = request.set(name, value);
    }
    if let (Some(user), Some(pass)) = (username, password) {
        let token = base64(&format!("{user}:{pass}"));
        request = request.set("Authorization", &format!("Basic {token}"));
    }
    match request.call() {
        Ok(response) => {
            let status = response.status();
            let headers = response
                .headers_names()
                .into_iter()
                .filter_map(|name| {
                    response
                        .header(&name)
                        .map(|value| (name.to_ascii_lowercase(), value.to_string()))
                })
                .collect();
            let mut body = Vec::new();
            response
                .into_reader()
                .read_to_end(&mut body)
                .map_err(|e| format!("oci body: {e}"))?;
            Ok(Call::Bytes {
                status,
                headers,
                body,
            })
        }
        Err(ureq::Error::Status(404, _)) => Ok(Call::Missing),
        Err(ureq::Error::Status(status, response)) => {
            let text = response.into_string().unwrap_or_default();
            Err(format!("oci {method} {url} returned {status}: {text}"))
        }
        Err(err) => Err(format!("oci {method} {url}: {err}")),
    }
}

fn send(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    username: &Option<String>,
    password: &Option<String>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Result<u16, String> {
    let mut request = agent.request(method, url);
    for (name, value) in extra {
        request = request.set(name, value);
    }
    if let (Some(user), Some(pass)) = (username, password) {
        let token = base64(&format!("{user}:{pass}"));
        request = request.set("Authorization", &format!("Basic {token}"));
    }
    match request.send_bytes(body) {
        Ok(response) => Ok(response.status()),
        Err(ureq::Error::Status(status, response)) => {
            let text = response.into_string().unwrap_or_default();
            Err(format!("oci {method} {url} returned {status}: {text}"))
        }
        Err(err) => Err(format!("oci {method} {url}: {err}")),
    }
}

fn header(headers: &[(String, String)], name: &str) -> Result<String, String> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| format!("oci response is missing {name}"))
}

fn base64(value: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_url_is_the_tenant_repository() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut socket, &mut buf).unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let response = b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n";
            std::io::Write::write_all(&mut socket, response).unwrap();
            text
        });
        let store = OciStore::new(OciConfig {
            registry: format!("http://127.0.0.1:{port}"),
            repository: "katakate".into(),
            username: None,
            password: None,
        })
        .unwrap();
        let digest = "ab".repeat(32);
        BlobStore::put(
            &store,
            &format!("tenants/team/blobs/sha256/{digest}"),
            b"chunk",
        )
        .unwrap();
        let request = handle.join().unwrap();
        assert!(
            request.contains(&format!(
                "/v2/katakate/team/blobs/uploads/?digest=sha256:{digest}"
            )),
            "{request}"
        );
    }
}
