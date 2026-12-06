//! Retirement when startup fails before the driver owns its sources.

use super::{Errors, Failure, LifecycleFailure, Report, Resolver, disconnect_broker, poll_broker};
use crate::{reporting::Diagnostics, statistics};
use gnunet_regex_server_host::{Server, dht::Provider, driver::ConstructionFailure, pils::Signer};
use std::{future::poll_fn, task::Poll, time::Duration};

pub(super) struct Rejected<'p, D: Provider> {
    error: Failure,
    server: Server,
    signer: Signer<'p, gnunet_regex_service::JobId>,
    provider: Option<D>,
}

impl<'p, D: Provider> Rejected<'p, D> {
    pub(super) fn before_provider(
        error: Failure,
        server: Server,
        signer: Signer<'p, gnunet_regex_service::JobId>,
    ) -> Self {
        Self {
            error,
            server,
            signer,
            provider: None,
        }
    }
}

impl<'p, D: Provider> From<ConstructionFailure<'p, D>> for Rejected<'p, D> {
    fn from(failure: ConstructionFailure<'p, D>) -> Self {
        Self {
            error: failure.error,
            server: failure.server,
            signer: failure.signer,
            provider: Some(failure.dht),
        }
    }
}

impl<D: Provider> Rejected<'_, D> {
    pub(super) async fn retire(
        self,
        mut stats: Option<&mut statistics::Owner<'_>>,
        broker: &mut Resolver,
        diagnostics: &Diagnostics,
        statistics_grace: Duration,
        initial_statistics: Option<Failure>,
    ) -> Failure {
        let Self {
            error,
            mut server,
            mut signer,
            mut provider,
        } = self;
        let mut errors = Errors {
            original: Some(error),
            statistics: initial_statistics,
            ..Default::default()
        };
        errors.stop[0] = server
            .close_all(|event| diagnostics.host(event))
            .err()
            .map(|e| Box::new(e) as Failure);
        let _original = signer.close();
        if let Some(provider) = &mut provider {
            errors.stop[2] = provider.close().err();
        }
        if let Some(stats) = &mut stats
            && let Err(error) = stats.begin_close(server.core().metrics(), statistics_grace)
            && errors.statistics.is_none()
        {
            errors.statistics = Some(Box::new(error));
        }
        loop {
            let done = poll_fn(|cx| {
                let mut changed = false;
                if let Some(provider) = &mut provider
                    && !provider.is_closed()
                {
                    match provider.poll_native_guard(cx) {
                        Ok(p) => changed |= p,
                        Err(error) => {
                            if errors.retirement.is_none() {
                                errors.retirement = Some(error);
                            }
                            changed = true;
                        }
                    }
                    match provider.poll_next(cx) {
                        Poll::Ready(Ok(_)) => {
                            match provider.consume() {
                                Ok(Some(error)) | Err(error) if errors.retirement.is_none() => {
                                    errors.retirement = Some(error)
                                }
                                _ => {}
                            }
                            changed = true;
                        }
                        Poll::Ready(Err(error)) => {
                            if errors.retirement.is_none() {
                                errors.retirement = Some(error);
                            }
                            changed = true;
                        }
                        Poll::Pending => {}
                    }
                }
                if let Some(stats) = &mut stats
                    && !stats.is_closed()
                {
                    match stats.poll_native_guard(cx) {
                        Poll::Ready(Ok(_)) => changed = true,
                        Poll::Ready(Err(error)) => {
                            if errors.statistics.is_none() {
                                errors.statistics = Some(Box::new(error));
                            }
                            changed = true;
                        }
                        Poll::Pending => {}
                    }
                    match stats.poll(cx, None) {
                        Poll::Ready(Ok(_)) => changed = true,
                        Poll::Ready(Err(error)) => {
                            if errors.statistics.is_none() {
                                errors.statistics = Some(Box::new(error));
                            }
                            changed = true;
                        }
                        Poll::Pending => {}
                    }
                }
                match poll_broker(broker, cx, diagnostics) {
                    Poll::Ready(Ok(_)) => changed = true,
                    Poll::Ready(Err(error)) => {
                        if errors.resolver.is_none() {
                            errors.resolver = Some(Box::new(error));
                        }
                        if let Some(stats) = &mut stats
                            && !stats.is_closed()
                            && let Err(error) = stats.abort()
                            && errors.statistics_cleanup.is_none()
                        {
                            errors.statistics_cleanup = Some(Box::new(error));
                        }
                        changed = true;
                    }
                    Poll::Pending => {}
                }
                let done = provider.as_ref().is_none_or(|p| p.is_closed())
                    && stats.as_ref().is_none_or(|s| s.is_closed());
                if done || changed {
                    Poll::Ready(done)
                } else {
                    Poll::Pending
                }
            })
            .await;
            if done {
                break;
            }
            tokio::task::yield_now().await;
        }
        disconnect_broker(broker, &mut errors);
        let report = Report {
            host: server.report(),
            metrics: server.core().metrics(),
            statistics: stats.as_ref().map(|s| s.report()),
            driver_drained: provider.as_ref().is_none_or(|p| p.is_closed()) && server.is_drained(),
        };
        Box::new(LifecycleFailure {
            errors,
            report: Some(report),
        })
    }
}
