use super::*;

#[test]
fn ipv6_origins_match_bracketed_hosts_and_enforce_the_effective_port() -> Result<(), Error> {
    let limits = Limits::default();
    let origins = Origins::new(
        View {
            browser_host: "2001:db8::1",
            upstream_host: "2001:db8::2",
            port: 443,
            tls: true,
        },
        limits,
    )?;
    let mut request = Request::builder()
        .uri("https://[2001:db8::1]:443/path")
        .body(())
        .map_err(|_| Fault::InvalidInput)?;
    super::request(&mut request, &origins, limits)?;
    assert_eq!(request.headers()[header::HOST], "[2001:db8::2]");

    let mut fields = HeaderMap::new();
    fields.append(
        header::LOCATION,
        HeaderValue::from_static("https://[2001:db8::2]/here"),
    );
    fields.append(
        header::LOCATION,
        HeaderValue::from_static("https://[2001:db8::2]:444/there"),
    );
    super::response(&mut fields, &origins, limits)?;
    assert!(
        fields
            .get_all(header::LOCATION)
            .iter()
            .map(HeaderValue::as_bytes)
            .eq([
                b"https://[2001:db8::1]/here".as_slice(),
                b"https://[2001:db8::2]:444/there",
            ])
    );
    Ok(())
}

#[test]
fn rewrites_only_matching_origins_and_keeps_repeated_values_in_order() -> Result<(), Error> {
    let limits = Limits::default();
    let origins = Origins::new(
        View {
            browser_host: "browser.gnu",
            upstream_host: "upstream.test",
            port: 8443,
            tls: true,
        },
        limits,
    )?;
    let mut request = Request::builder()
        .uri("https://browser.gnu:8443/path?q=1")
        .body(())
        .map_err(|_| Fault::InvalidInput)?;
    super::request(&mut request, &origins, limits)?;
    assert_eq!(request.uri(), "/path?q=1");
    assert_eq!(request.headers()[header::HOST], "upstream.test:8443");

    let mut fields = HeaderMap::new();
    fields.insert(
        header::LOCATION,
        HeaderValue::from_static("https://upstream.test:8443/other#part"),
    );
    fields.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("https://upstream.test:8443"),
    );
    fields.append(
        header::SET_COOKIE,
        HeaderValue::from_static("first=1; Domain=.upstream.test"),
    );
    fields.append(
        header::SET_COOKIE,
        HeaderValue::from_static("second=2; Domain=unrelated.test"),
    );
    fields.append(
        header::SET_COOKIE,
        HeaderValue::from_static("third=3; Domain=upstream.test; Secure"),
    );
    super::response(&mut fields, &origins, limits)?;
    assert_eq!(
        fields[header::LOCATION],
        "https://browser.gnu:8443/other#part"
    );
    assert_eq!(
        fields[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://browser.gnu:8443"
    );
    assert!(
        fields
            .get_all(header::SET_COOKIE)
            .iter()
            .map(HeaderValue::as_bytes)
            .eq([
                b"first=1; Domain=.browser.gnu".as_slice(),
                b"second=2; Domain=unrelated.test",
                b"third=3; Domain=browser.gnu; Secure",
            ])
    );
    Ok(())
}

#[test]
fn refuses_total_head_growth_even_when_each_new_value_fits() -> Result<(), Error> {
    let limits = Limits {
        maximum_head_bytes: 128,
        ..Limits::default()
    };
    let origins = Origins::new(
        View {
            browser_host: "long-browser-host.gnu",
            upstream_host: "short.test",
            port: 80,
            tls: false,
        },
        limits,
    )?;
    let mut fields = HeaderMap::new();
    fields.append(
        header::LOCATION,
        HeaderValue::from_static("http://short.test/long-directory/a"),
    );
    fields.append(
        header::LOCATION,
        HeaderValue::from_static("http://short.test/long-directory/b"),
    );
    fields.append(
        header::SERVER,
        HeaderValue::from_static("test-origin-server"),
    );
    head_size(&fields, limits)?;
    assert!(matches!(
        super::response(&mut fields, &origins, limits),
        Err(Error::Protocol(Fault::Capacity))
    ));
    Ok(())
}
