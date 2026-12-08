//! Projection between typed HTTP/3 heads and the canonical GNUnet profile.
use super::{Failure, Protocol, profile};
use http::{
    header::{HeaderName, HeaderValue},
    uri::{Authority, PathAndQuery, Scheme},
};
use std::net::SocketAddr;

const ROOT: PathAndQuery = PathAndQuery::from_static("/");
const PRODUCT: HeaderValue = HeaderValue::from_static(profile::PRODUCT);
const FRAME_MEDIA_TYPE: HeaderValue = HeaderValue::from_static(profile::FRAME_MEDIA_TYPE);

/// The official numeric authority, prepared once for the initiator.
pub(super) struct Target(Authority);

impl Target {
    pub(super) fn new(remote: SocketAddr) -> Result<Self, Failure> {
        Ok(Self(
            Authority::try_from(gnunet_service_runtime::network::numeric_label(remote).to_string())
                .map_err(http::Error::from)?,
        ))
    }

    pub(super) fn request(
        &self,
        kind: profile::Kind,
        len: usize,
    ) -> Result<http::Request<()>, Failure> {
        let mut digits = [0u8; 20];
        let fields = profile::request_headers(kind, self.0.as_str().as_bytes(), len, &mut digits)?;
        let mut request = http::Request::new(());
        *request.method_mut() = if kind == profile::Kind::Get {
            http::Method::GET
        } else {
            http::Method::POST
        };
        *request.uri_mut() = http::Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(self.0.clone())
            .path_and_query(ROOT)
            .build()?;
        ordinary_headers(request.headers_mut(), fields.as_slice())?;
        Ok(request)
    }
}

pub(super) fn response(status: u16, len: usize) -> Result<http::Response<()>, Failure> {
    let mut digits = [0u8; 20];
    let fields = profile::response_headers(status, Some(len), &mut digits)?;
    let mut response = http::Response::builder().status(status).body(())?;
    ordinary_headers(response.headers_mut(), fields.as_slice())?;
    Ok(response)
}
fn ordinary_headers(
    output: &mut http::HeaderMap,
    fields: &[profile::Header<'_>],
) -> Result<(), Failure> {
    for field in fields {
        if field.name.first() == Some(&b':') {
            continue;
        }
        let name = HeaderName::from_bytes(field.name).map_err(Failure::HeaderName)?;
        let value = match field.value {
            value if value == profile::PRODUCT.as_bytes() => PRODUCT,
            value if value == profile::FRAME_MEDIA_TYPE.as_bytes() => FRAME_MEDIA_TYPE,
            value => HeaderValue::from_bytes(value).map_err(Failure::HeaderValue)?,
        };
        output.append(name, value);
    }
    Ok(())
}
pub(super) fn with_request_headers<T>(
    request: &http::Request<()>,
    apply: impl FnOnce(&[profile::Header<'_>]) -> Result<T, Protocol>,
) -> Result<T, Failure> {
    let empty = profile::Header {
        name: b"",
        value: b"",
    };
    let mut fields = [empty; profile::MAX_HEADERS];
    fields[0] = profile::Header {
        name: b":method",
        value: request.method().as_str().as_bytes(),
    };
    fields[1] = profile::Header {
        name: b":scheme",
        value: request
            .uri()
            .scheme_str()
            .ok_or(Protocol::Malformed)?
            .as_bytes(),
    };
    fields[2] = profile::Header {
        name: b":authority",
        value: request
            .uri()
            .authority()
            .ok_or(Protocol::Malformed)?
            .as_str()
            .as_bytes(),
    };
    fields[3] = profile::Header {
        name: b":path",
        value: request
            .uri()
            .path_and_query()
            .ok_or(Protocol::Malformed)?
            .as_str()
            .as_bytes(),
    };
    let n = decoded_headers(&mut fields, 4, request.headers())?;
    Ok(apply(&fields[..n])?)
}
pub(super) fn with_response_headers<T>(
    response: &http::Response<()>,
    apply: impl FnOnce(&[profile::Header<'_>]) -> Result<T, Protocol>,
) -> Result<T, Failure> {
    let empty = profile::Header {
        name: b"",
        value: b"",
    };
    let mut fields = [empty; profile::MAX_HEADERS];
    let status = response.status();
    fields[0] = profile::Header {
        name: b":status",
        value: status.as_str().as_bytes(),
    };
    let n = decoded_headers(&mut fields, 1, response.headers())?;
    Ok(apply(&fields[..n])?)
}
fn decoded_headers<'a>(
    output: &mut [profile::Header<'a>],
    mut n: usize,
    headers: &'a http::HeaderMap,
) -> Result<usize, Failure> {
    for (name, value) in headers {
        let next = output.get_mut(n).ok_or(Protocol::TooLarge)?;
        *next = profile::Header {
            name: name.as_str().as_bytes(),
            value: value.as_bytes(),
        };
        n = n.checked_add(1).ok_or(Protocol::Overflow)?;
    }
    Ok(n)
}
pub(super) fn check_trailers(
    headers: Option<&http::HeaderMap>,
    budget: usize,
) -> Result<(), Failure> {
    let Some(headers) = headers else {
        return Ok(());
    };
    let mut bytes = 0usize;
    let mut count = 0usize;
    for (name, value) in headers {
        count = count.checked_add(1).ok_or(Protocol::Overflow)?;
        bytes = bytes
            .checked_add(name.as_str().len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(Protocol::Overflow)?;
        if count > profile::MAX_HEADERS || bytes > budget {
            return Err(Protocol::TooLarge.into());
        }
        if matches!(name.as_str(), "content-length" | "content-type") {
            return Err(Protocol::Malformed.into());
        }
    }
    Ok(())
}
