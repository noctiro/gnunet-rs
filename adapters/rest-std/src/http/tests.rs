use super::{Authorization, Cors, Event, Limits, Policy, Progress, Report, Server};
use crate::{
    ConsumeProfile,
    test_support::{Failure, MissingIdna, Setup},
};
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{Listener, ServiceOptions, ShutdownMode},
};
use std::{
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, SocketAddr},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[test]
fn io_slices_handle_short_writes_without_overflow() {
    assert_eq!(super::slice_end(1, usize::MAX, 25), 25);
    assert_eq!(super::slice_end(1, 1, 25), 2);
    assert_eq!(super::slice_end(25, usize::MAX, 25), 25);
}

#[test]
fn http_rejects_oversize_config_and_static_results_before_delivery() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), bounded_http()).await? })
}

async fn bounded_http() -> Result<(), Failure> {
    let setup = Setup::new()?;
    let mut config = gnunet_config::Configuration::default();
    config.set_value(b"audit", b"test", Some(&[b'x'; 128]))?;
    let path = setup.directory().join("config");
    let (port, mut driver) = crate::config::Driver::start(
        gnunet_client_host::LiveConfiguration::new(config),
        path.clone(),
        setup.clock.clone(),
        Default::default(),
    )?;
    let policy = Policy {
        authorization: Authorization::disabled(),
        cors: Cors::new(None, false, false, None)?,
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let exact = gnunet_rest::COPYING.len();
    for (output_bytes, request, status) in [
        (
            exact,
            "GET /copying HTTP/1.1\r\nHost: localhost\r\n\r\n",
            200,
        ),
        (
            exact - 1,
            "GET /copying HTTP/1.1\r\nHost: localhost\r\n\r\n",
            413,
        ),
        (
            exact,
            "GET /config/audit HTTP/1.1\r\nHost: localhost\r\n\r\n",
            413,
        ),
        (
            exact,
            "POST /config/audit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
            413,
        ),
    ] {
        let mut handlers = setup.context(ConsumeProfile::Canonical, Duration::from_secs(2))?;
        handlers.limits.output_bytes = output_bytes;
        handlers.limits.json.nodes = 1;
        let handlers = handlers.with_configuration(&port)?;
        let mut server = Server::new(
            &handlers,
            &policy,
            Limits::default(),
            ServiceOptions::default(),
            UnixAccess::default(),
        )?;
        let mut client = accept(&mut server, &listener).await?;
        client.write_all(request.as_bytes()).await?;
        let mut output = Vec::new();
        let mut reports = Vec::new();
        drive_io(&mut server, &mut reports, client.read_to_end(&mut output)).await?;
        assert!(output.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
        let body = output
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .ok_or("missing headers")?
            + 4;
        assert!(output.len() - body <= output_bytes);
        if status == 200 {
            assert_eq!(&output[body..], gnunet_rest::COPYING);
        }
    }
    assert!(!path.try_exists()?);
    driver.shutdown().await?;
    Ok(())
}

#[test]
fn fragmented_requests_finish_independently_and_reuse_connection_capacity() -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), fragmented_requests()).await?
    })
}

async fn fragmented_requests() -> Result<(), Failure> {
    let setup = Setup::new()?;
    let handlers = setup.context(ConsumeProfile::Canonical, Duration::from_secs(10))?;
    let policy = Policy {
        authorization: Authorization::basic(b"u", b"p")?,
        cors: Cors::new(None, false, false, None)?,
    };
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let mut server = Server::new(
        &handlers,
        &policy,
        Limits {
            clients: 2,
            io_bytes: 32,
            ..Limits::default()
        },
        ServiceOptions::default(),
        UnixAccess::default(),
    )?;
    let mut reports = Vec::new();
    let mut parked = accept(&mut server, &listener).await?;
    let mut fixed = accept(&mut server, &listener).await?;
    fixed
        .write_all(b"GET /copying HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\nExpect: 100-continue\r\nContent-Length: 192\r\n\r\n")
        .await?;
    let mut interim = [0; 25];
    drive_io(&mut server, &mut reports, fixed.read_exact(&mut interim)).await?;
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    assert!(reports.is_empty(), "the fixed-length body is still missing");

    fixed.write_all(&[b'x'; 192]).await?;
    let mut output = Vec::new();
    drive_io(&mut server, &mut reports, fixed.read_to_end(&mut output)).await?;
    assert!(output.starts_with(b"HTTP/1.1 200 "));
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].continue_written, interim.len());

    // A new connection can take the completed slot while the first remains idle.
    let mut chunked = accept(&mut server, &listener).await?;
    chunked
        .write_all(b"GET /copying HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nabcde")
        .await?;
    chunked.write_all(b"fg\r\n2\r\nhi\r\n0\r\n\r\n").await?;
    output.clear();
    drive_io(&mut server, &mut reports, chunked.read_to_end(&mut output)).await?;
    assert!(output.starts_with(b"HTTP/1.1 200 "));
    assert_eq!(reports.len(), 2);

    server.request_shutdown(ShutdownMode::Soft);
    parked
        .write_all(b"GET /copying HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\n\r\n")
        .await?;
    output.clear();
    drive_io(&mut server, &mut reports, parked.read_to_end(&mut output)).await?;
    assert!(output.starts_with(b"HTTP/1.1 200 "));
    assert_eq!(reports.len(), 3, "soft stop drains the parked connection");
    assert!(
        reports
            .iter()
            .all(|report| report.status == Some(200) && report.failure.is_none())
    );
    assert_eq!(server.drive(&[], None, |_| {}).await?, Progress::Stopped);
    Ok(())
}

#[cfg(feature = "oidc")]
#[test]
fn oidc_issuer_path_dispatches_advertised_urls_and_scopes_the_login_cookie() -> Result<(), Failure>
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), oidc_issuer_path()).await? })
}

#[cfg(feature = "oidc")]
async fn oidc_issuer_path() -> Result<(), Failure> {
    use crate::oidc::{Provider, Signer};

    let setup = Setup::new()?;
    let provider = Provider::new(
        setup.clock.clone(),
        Signer::Hs512(gnunet_oidc_signing_host::Hs512::new(
            b"test signing key",
            Default::default(),
        )?),
        b"https://issuer.test:9443/tenant%20name/",
        b"https://login.test/ui",
        None,
        Default::default(),
    )?;
    let handlers = setup
        .context(ConsumeProfile::Canonical, Duration::from_secs(10))?
        .with_oidc(&provider)?;
    let policy = Policy {
        authorization: Authorization::disabled(),
        cors: Cors::new(None, false, false, None)?,
    };
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let mut server = Server::new(
        &handlers,
        &policy,
        Limits::default(),
        ServiceOptions::default(),
        UnixAccess::default(),
    )?;
    let mut reports = Vec::new();

    for (method, path, status, body) in [
        (
            "GET",
            "/tenant%20name/.well-known/openid-configuration",
            200,
            Some(r#""issuer":"https://issuer.test:9443/tenant%20name/""#),
        ),
        (
            "GET",
            "/tenant%20name/jwks.json",
            200,
            Some(r#"{"keys":[]}"#),
        ),
        ("OPTIONS", "/tenant%20name/openid/token", 200, None),
        ("GET", "/tenant%20names/jwks.json", 404, None),
        ("GET", "/.well-known/openid-configuration", 404, None),
        ("GET", "/copying", 200, None),
    ] {
        let mut client = accept(&mut server, &listener).await?;
        client
            .write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await?;
        let mut output = String::new();
        drive_io(
            &mut server,
            &mut reports,
            client.read_to_string(&mut output),
        )
        .await?;
        assert!(
            output.starts_with(&format!("HTTP/1.1 {status} ")),
            "{method} {path}: {output}"
        );
        if let Some(body) = body {
            assert!(output.contains(body), "{path}: {output}");
        }
        if path.ends_with("openid-configuration") && status == 200 {
            for endpoint in [
                "openid/authorize",
                "openid/token",
                "openid/userinfo",
                "jwks.json",
            ] {
                assert!(output.contains(&format!(
                    "\"https://issuer.test:9443/tenant%20name/{endpoint}\""
                )));
            }
        }
    }

    let mut login = accept(&mut server, &listener).await?;
    let body = b"{\"identity\":\"Denied\"}";
    login.write_all(format!("POST /tenant%20name/openid/login HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await?;
    let mut interim = [0; 25];
    drive_io(&mut server, &mut reports, login.read_exact(&mut interim)).await?;
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    login.write_all(body).await?;
    let mut output = String::new();
    drive_io(&mut server, &mut reports, login.read_to_string(&mut output)).await?;
    assert!(output.starts_with("HTTP/1.1 200 "), "{output}");
    assert!(output.contains("Set-Cookie: Identity=Denied;Max-Age=3;Path=/tenant%20name/openid;HttpOnly;SameSite=Lax;Secure\r\n"));
    Ok(())
}

async fn accept(
    server: &mut Server<'_, '_, MissingIdna>,
    listener: &TcpListener,
) -> Result<TcpStream, Failure> {
    let stream = TcpStream::connect(listener.local_addr()?).await?;
    match server
        .drive(&[Listener::Tcp(listener)], None, |_| {})
        .await?
    {
        Progress::Activity => Ok(stream),
        other => Err(format!("expected connection admission, got {other:?}").into()),
    }
}

async fn drive_io<T>(
    server: &mut Server<'_, '_, MissingIdna>,
    reports: &mut Vec<Report>,
    io: impl Future<Output = io::Result<T>>,
) -> Result<T, Failure> {
    let mut io = std::pin::pin!(io);
    poll_fn(|cx| {
        if let Poll::Ready(result) = io.as_mut().poll(cx) {
            return Poll::Ready(result.map_err(Into::into));
        }
        match server.poll(cx, &[], None, &mut |event| {
            if let Event::Closed(report) = event {
                reports.push(report);
            }
        }) {
            Poll::Ready(Ok(Progress::Activity)) => cx.waker().wake_by_ref(),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            _ => {}
        }
        Poll::Pending
    })
    .await
}
