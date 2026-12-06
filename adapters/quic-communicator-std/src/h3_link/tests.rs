//! Actual HTTP/3 request completion and responses driven by deadlines.
use super::*;
use crate::{Bindings, Fault, Profile, credentials::Tls, endpoint::Endpoints};
use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
};
use tokio::task::{LocalSet, spawn_local};

type TestError = Box<dyn std::error::Error>;
const SOURCE_LIFETIME: Duration = Duration::from_secs(8);
const WAIT: Duration = Duration::from_millis(400);

#[test]
fn link_local_authority_uses_the_official_numeric_label() -> Result<(), TestError> {
    let target = Target::new("[fe80::1%7]:2086".parse()?)?;
    let request = target.request(profile::Kind::Get, 0)?;
    assert_eq!(
        request.uri().authority().map(http::uri::Authority::as_str),
        Some("[fe80::1]:2086")
    );
    Ok(())
}

fn mono(elapsed: Duration) -> Result<MonoInstant, Protocol> {
    u64::try_from(elapsed.as_micros())
        .map(MonoInstant)
        .map_err(|_| Protocol::Overflow)
}

fn drive(
    cx: &mut Context<'_>,
    server: &mut Endpoints,
    client: &mut Endpoints,
) -> Result<(), Fault> {
    if server.poll_drivers(cx).map_err(Fault::from)?
        | client.poll_drivers(cx).map_err(Fault::from)?
    {
        cx.waker().wake_by_ref();
    }
    Ok(())
}

async fn loopback(
    server: &mut Endpoints,
    client: &mut Endpoints,
    target: SocketAddr,
) -> Result<(quinn::Connection, quinn::Connection), Fault> {
    let mut incoming = None;
    let mut outgoing = client
        .dial(target, |_| Ok(()))
        .map_err(Fault::from)?
        .connecting;
    let mut accepted = None;
    let mut connected = None;
    poll_fn(|cx| {
        drive(cx, server, client)?;
        if incoming.is_none()
            && let Poll::Ready(attempt) = server.poll_accept(cx, |_| Ok(()))
        {
            incoming = Some(attempt.map_err(Fault::from)?.connecting);
        }
        if accepted.is_none()
            && let Some(attempt) = &mut incoming
            && let Poll::Ready(connection) = Pin::new(attempt).poll(cx)
        {
            accepted = Some(connection.map_err(Fault::Connection)?);
        }
        if connected.is_none()
            && let Poll::Ready(connection) = Pin::new(&mut outgoing).poll(cx)
        {
            connected = Some(connection.map_err(Fault::Connection)?);
        }
        if accepted.is_some() && connected.is_some() {
            return Poll::Ready(Ok((
                accepted.take().ok_or(Protocol::Stale)?,
                connected.take().ok_or(Protocol::Stale)?,
            )));
        }
        Poll::Pending
    })
    .await
}

async fn serve(epoch: Instant, connection: quinn::Connection) -> Result<(), Failure> {
    let instance = Instance::new();
    let mut loan = Some(profile::SlotLoan::Deferred(profile::SlotReservation::new(
        4, 1452,
    )?));
    let mut link = Link::adopt(
        &connection,
        &instance,
        mono(epoch.elapsed())?,
        &mut loan,
        Options {
            local: [1; 32],
            profile: profile::Options {
                role: Role::Acceptor,
                until: mono(SOURCE_LIFETIME)?,
                limits: profile::Limits {
                    max_body: 1452,
                    header_bytes: 4096,
                    polls: 2,
                },
            },
            hard: epoch + SOURCE_LIFETIME,
            request_timeout: WAIT,
            max_requests: 8,
        },
    )?;
    poll_fn(|cx| {
        match link.poll(cx, mono(epoch.elapsed())?)? {
            Step::Pending => {}
            Step::Fin => return Poll::Ready(Ok(())),
            _ => cx.waker().wake_by_ref(),
        }
        Poll::Pending
    })
    .await
}

async fn no_content(mut stream: ClientRequest) -> Result<(), TestError> {
    let status = stream.recv_response().await?.status();
    if status != http::StatusCode::NO_CONTENT || stream.recv_data().await?.is_some() {
        return Err(format!("expected an empty 204 long-poll response, got {status}").into());
    }
    Ok(())
}

async fn staggered_gets() -> Result<(), TestError> {
    let epoch = Instant::now();
    let endpoints = || -> Result<Endpoints, TestError> {
        Ok(Endpoints::bind(
            Bindings::try_from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?.into(),
            Tls::fresh(Profile::Http3, vec!["gnunet".into()])?,
            crate::BackendLimits::default(),
            epoch + SOURCE_LIFETIME,
            &Default::default(),
        )
        .map_err(Fault::from)?)
    };
    let (mut server_endpoints, mut client_endpoints) = (endpoints()?, endpoints()?);
    let address = server_endpoints
        .local_addresses()
        .first()
        .copied()
        .ok_or(Protocol::Stale)?;
    let target = Target::new(address)?;
    let (server, client) = loopback(&mut server_endpoints, &mut client_endpoints, address).await?;
    let backend = spawn_local(poll_fn(move |cx| {
        drive(cx, &mut server_endpoints, &mut client_endpoints)?;
        Poll::<Result<(), Fault>>::Pending
    }));
    // Network driver wakes cannot stand in for the application timer.
    let server = spawn_local(serve(epoch, server));
    let (mut control, mut sender) = h3::client::new(Backend::new(client)).await?;
    let control = spawn_local(poll_fn(move |cx| control.poll_close(cx)));
    let mut identity = sender
        .send_request(target.request(profile::Kind::IdentityPost, 32)?)
        .await?;
    identity.send_data(Bytes::from_static(&[2; 32])).await?;
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::HeaderName::from_static("x-profile-test"),
        http::HeaderValue::from_static("complete"),
    );
    identity.send_trailers(trailers).await?;
    identity.finish().await?;
    if identity.recv_response().await?.status() != http::StatusCode::OK {
        return Err("identity POST was not acknowledged".into());
    }
    let get = || target.request(profile::Kind::Get, 0);
    let mut first = sender.send_request(get()?).await?;
    first.finish().await?;
    tokio::time::sleep(WAIT / 3).await;
    let mut second = sender.send_request(get()?).await?;
    second.finish().await?;
    no_content(first).await?;
    no_content(second).await?;
    control.abort();
    server.abort();
    backend.abort();
    Ok(())
}

#[test]
fn quiet_staggered_gets_each_send_their_original_empty_response() -> Result<(), TestError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(LocalSet::new().run_until(async {
            tokio::time::timeout(SOURCE_LIFETIME / 2, staggered_gets()).await?
        }))
}
