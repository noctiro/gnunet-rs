use super::{RequestTarget, request_uri};
use crate::{Error, Proxy, ProxyKind};
use url::Url;

#[test]
fn only_forward_proxy_receives_the_absolute_target() -> Result<(), Error> {
    let url = Url::parse("http://user:secret@example.test:8080/p%2Fq?a=b%20c#client")?;
    let proxy = Proxy::new(ProxyKind::Http, b"proxy.test", None, None)?;
    assert_eq!(request_uri(&url, RequestTarget::Origin)?, "/p%2Fq?a=b%20c");
    assert_eq!(
        request_uri(&url, RequestTarget::ForwardProxy(&proxy))?,
        "http://example.test:8080/p%2Fq?a=b%20c"
    );
    Ok(())
}
