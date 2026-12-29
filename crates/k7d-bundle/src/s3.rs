//! Path-style S3. Credentials come from the caller. There is no
//! `~/.aws` lookup and no default endpoint.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::hmac::hmac_sha256;
use crate::store::{BlobInfo, BlobStore};

pub struct S3Store {
    agent: ureq::Agent,
    endpoint: String,
    region: String,
    bucket: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl S3Store {
    pub fn new(config: S3Config) -> Result<Self, String> {
        if config.endpoint.is_empty()
            || config.region.is_empty()
            || config.bucket.is_empty()
            || config.access_key.is_empty()
            || config.secret_key.is_empty()
        {
            return Err(
                "s3 needs --endpoint, --region, --bucket, --access-key-file, and --secret-key-file"
                    .to_string(),
            );
        }
        let endpoint = config.endpoint.trim_end_matches('/').to_string();
        if !endpoint.starts_with("https://") && !endpoint.starts_with("http://") {
            return Err(format!(
                "s3 endpoint {endpoint} must start with https:// or http://"
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        Ok(Self {
            agent,
            endpoint,
            region: config.region,
            bucket: config.bucket,
            access_key: config.access_key,
            secret_key: config.secret_key,
            session_token: config.session_token,
        })
    }

    fn object_url(&self, key: &str) -> String {
        format!("{}/{}/{}", self.endpoint, self.bucket, encode_key(key))
    }
}

impl BlobStore for S3Store {
    fn head(&self, key: &str) -> Result<Option<BlobInfo>, String> {
        let url = self.object_url(key);
        let response = signed(&self.agent, "HEAD", &url, self, &[], None)?;
        match response {
            SignedResponse::Missing => Ok(None),
            SignedResponse::Bytes { headers, .. } => {
                let len = header(&headers, "content-length")?
                    .parse::<u64>()
                    .map_err(|e| format!("content-length for {key}: {e}"))?;
                let modified = parse_http_date(&header(&headers, "last-modified")?)?;
                Ok(Some(BlobInfo { len, modified }))
            }
        }
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), String> {
        let url = self.object_url(key);
        match signed(&self.agent, "PUT", &url, self, bytes, None)? {
            SignedResponse::Missing => Err(format!("s3 put {key} returned 404")),
            SignedResponse::Bytes { status, .. } => {
                if (200..300).contains(&status) {
                    Ok(())
                } else {
                    Err(format!("s3 put {key} returned {status}"))
                }
            }
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, String> {
        let url = self.object_url(key);
        match signed(&self.agent, "GET", &url, self, &[], None)? {
            SignedResponse::Missing => Err(format!("s3 object {key} is missing")),
            SignedResponse::Bytes { status, body, .. } => {
                if status == 200 {
                    Ok(body)
                } else {
                    Err(format!("s3 get {key} returned {status}"))
                }
            }
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut pairs = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ];
            if let Some(token) = &token {
                pairs.push(("continuation-token".to_string(), token.clone()));
            }
            pairs.sort();
            let query = pairs
                .iter()
                .map(|(key, value)| {
                    format!("{}={}", uri_encode(key, true), uri_encode(value, true))
                })
                .collect::<Vec<_>>()
                .join("&");
            let url = format!("{}/{}/?{query}", self.endpoint, self.bucket);
            let SignedResponse::Bytes { status, body, .. } =
                signed(&self.agent, "GET", &url, self, &[], Some(query))?
            else {
                return Err("s3 list returned 404".to_string());
            };
            if status != 200 {
                return Err(format!("s3 list returned {status}"));
            }
            let page = parse_list(
                &String::from_utf8(body).map_err(|e| format!("s3 list is not utf-8: {e}"))?,
            )?;
            out.extend(page.keys);
            if !page.truncated {
                return Ok(out);
            }
            token = Some(
                page.next
                    .ok_or("s3 list is truncated without a continuation token")?,
            );
        }
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let url = self.object_url(key);
        match signed(&self.agent, "DELETE", &url, self, &[], None)? {
            SignedResponse::Missing => Err(format!("s3 object {key} is missing")),
            SignedResponse::Bytes { status, .. } => {
                if status == 204 || status == 200 {
                    Ok(())
                } else {
                    Err(format!("s3 delete {key} returned {status}"))
                }
            }
        }
    }
}

struct ListPage {
    keys: Vec<String>,
    truncated: bool,
    next: Option<String>,
}

fn parse_list(xml: &str) -> Result<ListPage, String> {
    let truncated = tag(xml, "IsTruncated")? == "true";
    let next = match tag(xml, "NextContinuationToken") {
        Ok(value) => Some(xml_unescape(&value)?),
        Err(_) if !truncated => None,
        Err(err) => return Err(err),
    };
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + "<Contents>".len()..];
        let end = after
            .find("</Contents>")
            .ok_or("s3 list Contents is not closed")?;
        let block = &after[..end];
        keys.push(xml_unescape(&tag(block, "Key")?)?);
        rest = &after[end + "</Contents>".len()..];
    }
    Ok(ListPage {
        keys,
        truncated,
        next,
    })
}

fn tag(xml: &str, name: &str) -> Result<String, String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml
        .find(&open)
        .ok_or_else(|| format!("s3 list is missing <{name}>"))?;
    let rest = &xml[start + open.len()..];
    let end = rest
        .find(&close)
        .ok_or_else(|| format!("s3 list <{name}> is not closed"))?;
    Ok(rest[..end].to_string())
}

/// Named and numeric references, each read once: `&amp;lt;` is `&lt;`. Many
/// servers write the quotes of an ETag as `&#34;`.
fn xml_unescape(value: &str) -> Result<String, String> {
    let mut parts = value.split('&');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let (name, rest) = part
            .split_once(';')
            .ok_or_else(|| format!("s3 list has an open reference &{part}"))?;
        let code = match name.strip_prefix('#') {
            Some(hex) if hex.starts_with(['x', 'X']) => u32::from_str_radix(&hex[1..], 16).ok(),
            Some(decimal) => decimal.parse().ok(),
            None => match name {
                "amp" => Some(u32::from('&')),
                "lt" => Some(u32::from('<')),
                "gt" => Some(u32::from('>')),
                "quot" => Some(u32::from('"')),
                "apos" => Some(u32::from('\'')),
                _ => None,
            },
        };
        let char = code
            .and_then(char::from_u32)
            .ok_or_else(|| format!("s3 list has an unknown reference &{name};"))?;
        out.push(char);
        out.push_str(rest);
    }
    Ok(out)
}

enum SignedResponse {
    Missing,
    Bytes {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

fn signed(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    store: &S3Store,
    body: &[u8],
    query: Option<String>,
) -> Result<SignedResponse, String> {
    let (host, canonical_uri, canonical_query) = split_url(url, query)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?;
    let amz_date = format_amz(now);
    let payload = hex(&Sha256::digest(body));
    let mut headers = vec![
        ("host".to_string(), host.clone()),
        ("x-amz-content-sha256".to_string(), payload.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if let Some(token) = &store.session_token {
        headers.push(("x-amz-security-token".to_string(), token.clone()));
    }
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let authorization = sigv4_authorization(&SigV4Request {
        method,
        canonical_uri: &canonical_uri,
        canonical_query: &canonical_query,
        headers: &header_refs,
        payload_hash: &payload,
        region: &store.region,
        access_key: &store.access_key,
        secret_key: &store.secret_key,
        amz_date: &amz_date,
    })?;
    let mut request = agent.request(method, url);
    for (name, value) in &headers {
        if name != "host" {
            request = request.set(name, value);
        }
    }
    request = request.set("Authorization", &authorization);
    let response = if method == "PUT" {
        request.send_bytes(body)
    } else {
        request.call()
    };
    match response {
        Ok(response) => read_response(response),
        Err(ureq::Error::Status(404, _)) => Ok(SignedResponse::Missing),
        Err(ureq::Error::Status(status, response)) => {
            let text = response.into_string().unwrap_or_default();
            Err(format!("s3 {method} {url} returned {status}: {text}"))
        }
        Err(err) => Err(format!("s3 {method} {url}: {err}")),
    }
}

fn read_response(response: ureq::Response) -> Result<SignedResponse, String> {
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
        .map_err(|e| format!("s3 body: {e}"))?;
    Ok(SignedResponse::Bytes {
        status,
        headers,
        body,
    })
}

fn header(headers: &[(String, String)], name: &str) -> Result<String, String> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| format!("s3 response is missing {name}"))
}

fn split_url(url: &str, query: Option<String>) -> Result<(String, String, String), String> {
    let rest = url
        .split("://")
        .nth(1)
        .ok_or_else(|| format!("s3 url {url} has no scheme"))?;
    let (host, path) = rest
        .split_once('/')
        .ok_or_else(|| format!("s3 url {url} has no path"))?;
    let (path, found_query) = path.split_once('?').unwrap_or((path, ""));
    let query = query.unwrap_or_else(|| found_query.to_string());
    let canonical_uri = if path.is_empty() {
        "/".to_string()
    } else {
        format!("/{path}")
    };
    Ok((host.to_string(), canonical_uri, query))
}

fn signing_key(
    secret: &str,
    day: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<[u8; 32], String> {
    let date = hmac_sha256(format!("AWS4{secret}").as_bytes(), day.as_bytes())?;
    let region = hmac_sha256(&date, region.as_bytes())?;
    let service = hmac_sha256(&region, b"s3")?;
    let signing = hmac_sha256(&service, b"aws4_request")?;
    hmac_sha256(&signing, string_to_sign.as_bytes())
}

/// One request the SigV4 signer covers.
struct SigV4Request<'a> {
    method: &'a str,
    canonical_uri: &'a str,
    canonical_query: &'a str,
    /// `(name, value)` pairs. Names must already be lowercase.
    headers: &'a [(&'a str, &'a str)],
    payload_hash: &'a str,
    region: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
    amz_date: &'a str,
}

/// AWS SigV4 `Authorization` value for one request.
///
/// This is the same function the S3 client uses. The AWS documentation
/// example drives it with a fixed date.
fn sigv4_authorization(req: &SigV4Request<'_>) -> Result<String, String> {
    let mut headers: Vec<(&str, &str)> = req.headers.to_vec();
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut canonical_headers = String::new();
    for (key, value) in &headers {
        canonical_headers.push_str(key);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
    }
    let signed_headers = headers
        .iter()
        .map(|(key, _)| *key)
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        req.method, req.canonical_uri, req.canonical_query, req.payload_hash
    );
    let day = &req.amz_date[..8];
    let scope = format!("{day}/{}/s3/aws4_request", req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        req.amz_date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let signature = hex(&signing_key(
        req.secret_key,
        day,
        req.region,
        &string_to_sign,
    )?);
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        req.access_key
    ))
}

fn format_amz(since_epoch: Duration) -> String {
    let secs = since_epoch.as_secs();
    let days = secs / 86_400;
    let time = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

pub(crate) fn parse_http_date(value: &str) -> Result<SystemTime, String> {
    // Last-Modified is IMF-fix: "Wed, 21 Oct 2015 07:28:00 GMT".
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return Err(format!("s3 last-modified {value} is not IMF-fix"));
    }
    let day: u32 = parts[1]
        .parse()
        .map_err(|_| format!("s3 last-modified day {value}"))?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        other => return Err(format!("s3 last-modified month {other}")),
    };
    let year: i64 = parts[3]
        .parse()
        .map_err(|_| format!("s3 last-modified year {value}"))?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return Err(format!("s3 last-modified time {value}"));
    }
    let hour: u64 = hms[0].parse().map_err(|_| format!("hour {value}"))?;
    let minute: u64 = hms[1].parse().map_err(|_| format!("minute {value}"))?;
    let second: u64 = hms[2].parse().map_err(|_| format!("second {value}"))?;
    let days = days_from_civil(year, month, day)?;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    Ok(UNIX_EPOCH + Duration::from_secs(secs))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Result<u64, String> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("date {year}-{month}-{day} is invalid"));
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as u64;
    Ok((era as u64) * 146_097 + doe - 719_468)
}

fn encode_key(key: &str) -> String {
    key.split('/')
        .map(|part| uri_encode(part, false))
        .collect::<Vec<_>>()
        .join("/")
}

fn uri_encode(value: &str, encode_slash: bool) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved || (byte == b'/' && !encode_slash) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    crate::cpu::hex_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_with_numeric_references_is_read() {
        let page = parse_list(
            "<ListBucketResult><IsTruncated>true</IsTruncated>\
             <NextContinuationToken>a&#43;b&amp;lt;</NextContinuationToken>\
             <Contents><Key>t/a&#x26;b</Key><ETag>&#34;d41d&#34;</ETag></Contents></ListBucketResult>",
        )
        .unwrap();
        assert_eq!(page.keys, ["t/a&b"]);
        assert_eq!(page.next.as_deref(), Some("a+b&lt;"));
        assert!(xml_unescape("&nbsp;").is_err());
        assert!(xml_unescape("a&b").is_err());
    }

    #[test]
    fn path_style_put_sends_sigv4() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = std::io::Read::read(&mut socket, &mut buf).unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            std::io::Write::write_all(&mut socket, response).unwrap();
            text
        });
        let store = S3Store::new(S3Config {
            endpoint: format!("http://127.0.0.1:{port}"),
            region: "us-east-1".into(),
            bucket: "bucket".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        })
        .unwrap();
        let key = "tenants/t/blobs/sha256/ab";
        let url = store.object_url(key);
        assert!(url.ends_with(&format!(":{port}/bucket/{key}")), "{url}");
        BlobStore::put(&store, key, b"hi").unwrap();
        let request = handle.join().unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("put /bucket/tenants/t/blobs/sha256/ab http/1.1"),
            "{request}"
        );
        assert!(
            request.contains("authorization: aws4-hmac-sha256 "),
            "{request}"
        );
        let digest = hex(&Sha256::digest(b"hi"));
        assert!(
            request.contains(&format!("x-amz-content-sha256: {digest}")),
            "{request}"
        );
    }

    /// AWS header-auth example: GET /test.txt, us-east-1, 20130524T000000Z.
    ///
    /// <https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html>
    #[test]
    fn aws_sigv4_header_example() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let authorization = sigv4_authorization(&SigV4Request {
            method: "GET",
            canonical_uri: "/test.txt",
            canonical_query: "",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", empty),
                ("x-amz-date", "20130524T000000Z"),
            ],
            payload_hash: empty,
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            amz_date: "20130524T000000Z",
        })
        .unwrap();
        assert!(
            authorization.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{authorization}"
        );
        assert!(
            authorization.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"),
            "{authorization}"
        );
    }
}
