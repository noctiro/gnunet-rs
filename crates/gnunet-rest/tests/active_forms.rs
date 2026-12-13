//! One additional public pure format model. No key, crypto, native, file or
//! backend provider is constructed. This handoff prepares source, not a run.
use gnunet_rest::{
    form::{Form, Limits},
    http,
    route::{self, Endpoint, Resolution},
};
use gnunet_types::Error;

#[test]
fn query_and_form_share_strict_escapes_but_preserve_octets() -> Result<(), Error> {
    let media = b"application/x-www-form-urlencoded";
    let mut key = [0; 8];
    let mut out = [0xa5; 8];
    let body = b"&%6b=%ff+%2B=&flag&&";
    let query = route::Query::new(body);
    assert_eq!(query.get(b"k", &mut key, &mut out), Err(Error::Malformed));
    assert_eq!(query.get(b"flag", &mut key, &mut out)?, Some(0));
    let form = Form::new(
        media,
        body,
        Limits {
            work: 9,
            ..Limits::default()
        },
    )?;
    assert_eq!(form.get(b"k", &mut key, &mut out)?, Some(4));
    assert_eq!(&out[..4], b"\xff +=");
    assert!(matches!(
        Form::new(
            media,
            body,
            Limits {
                work: 8,
                ..Limits::default()
            }
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(route::decode(b"+%2b", &mut out, false)?, 2);
    assert_eq!(&out[..2], b"++");
    let before = out;
    for input in [b"k=%".as_slice(), b"k=%a", b"k=%+1", b"k=%00", b"k=%g0"] {
        assert!(matches!(
            Form::new(media, input, Limits::default()),
            Err(Error::Malformed)
        ));
        assert_eq!(
            route::Query::new(input).get_bytes(b"k", &mut key, &mut out),
            Err(Error::Malformed)
        );
    }
    assert_eq!(
        query.get_bytes(b"k", &mut key, &mut out[..3]),
        Err(Error::Capacity)
    );
    assert_eq!(out, before);
    Ok(())
}

#[test]
fn multipart_false_markers_preserve_the_value_and_work_budget() -> Result<(), Error> {
    let media = b"multipart/form-data; boundary=z";
    let body = b"--z\r\nContent-Disposition: form-data; name=x\r\n\r\na-b\r\n-z\r\n--z!\r\n--z--";
    let limits = Limits {
        work: 214,
        header_bytes: 42,
        ..Limits::default()
    };
    let form = Form::new(media, body, limits)?;
    let mut out = [0; 13];
    assert_eq!(form.get(b"x", &mut [], &mut out)?, Some(out.len()));
    assert_eq!(&out, b"a-b\r\n-z\r\n--z!");
    let short_work = Limits {
        work: 213,
        ..limits
    };
    let short_headers = Limits {
        header_bytes: 41,
        ..limits
    };
    assert!(matches!(
        Form::new(media, body, short_work),
        Err(Error::Capacity)
    ));
    assert!(matches!(
        Form::new(media, body, short_headers),
        Err(Error::TooLarge)
    ));
    Ok(())
}

#[test]
fn multipart_truncation_depends_on_the_remaining_scan_budget() {
    let media = b"multipart/form-data; boundary=z";
    for (body, work) in [
        (b"preamble".as_slice(), 8),
        (b"--z", 6),
        (b"prefix\r\n-", 12),
        (b"-\r\n-\r\n-", 16),
    ] {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        assert!(matches!(
            Form::new(media, body, limits),
            Err(Error::Truncated)
        ));
        let short = Limits {
            work: work - 1,
            ..limits
        };
        assert!(matches!(
            Form::new(media, body, short),
            Err(Error::Capacity)
        ));
    }
}

#[test]
fn forms_and_active_routes_remain_original_and_bounded() -> Result<(), Error> {
    let mut key = [0u8; 128];
    let mut out = [0u8; 128];
    let form = Form::new(
        b"application/x-www-form-urlencoded; charset=UTF-8",
        b"client_id=public&redirect_uri=https%3A%2F%2Fexample.invalid%2Frp-a&scope=openid+email",
        Limits::default(),
    )?;
    let n = form
        .get(b"redirect_uri", &mut key, &mut out)?
        .ok_or(Error::NotFound)?;
    assert_eq!(&out[..n], b"https://example.invalid/rp-a");
    assert!(matches!(
        Form::new(
            b"application/x-www-form-urlencoded",
            b"code=%00",
            Limits::default()
        ),
        Err(Error::Malformed | Error::InvalidInput)
    ));
    let body=b"preamble\r\n--public-boundary\r\nContent-Disposition: form-data; name=\"client_id\"\r\n\r\npublic\r\n--public-boundary\r\nContent-Disposition: form-data; name=\"code\"; filename=\"public\"\r\n\r\noriginal-code\r\n--public-boundary--\r\nepilogue";
    let form = Form::new(
        b"multipart/form-data; boundary=public-boundary",
        body,
        Limits::default(),
    )?;
    let n = form
        .get(b"code", &mut key, &mut out)?
        .ok_or(Error::NotFound)?;
    assert_eq!(&out[..n], b"original-code");
    let duplicate = Form::new(
        b"application/x-www-form-urlencoded",
        b"code=one&%63ode=two",
        Limits::default(),
    )?;
    assert!(matches!(
        duplicate.get(b"code", &mut key, &mut out),
        Err(Error::Conflict)
    ));
    let low = Limits {
        work: 1,
        ..Limits::default()
    };
    assert!(matches!(
        Form::new(b"multipart/form-data; boundary=public-boundary", body, low),
        Err(Error::Capacity)
    ));
    for (target, method, endpoint) in [
        (
            b"/config/REST".as_slice(),
            b"POST".as_slice(),
            Endpoint::ConfigPost,
        ),
        (b"/gns/public.example", b"GET", Endpoint::GnsGet),
        (b"/openid/authorize", b"POST", Endpoint::Authorize),
        (b"/openid/token", b"POST", Endpoint::Token),
        (b"/openid/userinfo", b"GET", Endpoint::Userinfo),
        (b"/jwks.json", b"GET", Endpoint::Jwks),
        (
            b"/.well-known/openid-configuration",
            b"GET",
            Endpoint::Discovery,
        ),
    ] {
        let mut input = Vec::new();
        input.extend_from_slice(method);
        input.extend_from_slice(b" ");
        input.extend_from_slice(target);
        input.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");
        let request = http::Request::parse(&input, http::Limits::default())?;
        let mut path = [0u8; 128];
        assert!(
            matches!(route::resolve(&request,&mut path)?,Resolution::Found(route) if route.endpoint()==endpoint)
        );
    }
    Ok(())
}
