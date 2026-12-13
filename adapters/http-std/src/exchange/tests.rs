use super::{RequestTarget, basic, request_uri};
use crate::{Error, Proxy, ProxyKind};
use url::Url;

#[test]
fn basic_auth_encodes_the_separator_across_block_boundaries() -> Result<(), Error> {
    assert_eq!(&**basic(b"", b"")?, b"Basic Og==");
    assert_eq!(&**basic(b"a", b"")?, b"Basic YTo=");
    assert_eq!(&**basic(b"ab", b"")?, b"Basic YWI6");
    assert_eq!(&**basic(b"abc", b"\xfb\xff")?, b"Basic YWJjOvv/");
    assert_eq!(
        &**basic(b"Aladdin", b"open sesame")?,
        b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
    Ok(())
}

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
