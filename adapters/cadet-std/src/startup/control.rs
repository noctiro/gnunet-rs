//! Stop and once-only readiness for the owner of a CADET invocation.
use super::Ready;
use std::{
    error::Error,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll},
};

type Stop<'a> = Pin<&'a mut dyn Future<Output = io::Result<()>>>;

enum Owner<'a> {
    Embedded {
        stop: Stop<'a>,
        notify: Option<&'a mut dyn FnMut(Ready) -> io::Result<()>>,
    },
    #[cfg(feature = "program")]
    Program(super::program::Control<'a>),
}

pub(super) struct Control<'a> {
    owner: Owner<'a>,
    requested: bool,
}

impl<'a> Control<'a> {
    pub(super) fn embedded(
        stop: Stop<'a>,
        notify: &'a mut dyn FnMut(Ready) -> io::Result<()>,
    ) -> Self {
        Self {
            owner: Owner::Embedded {
                stop,
                notify: Some(notify),
            },
            requested: false,
        }
    }

    #[cfg(feature = "program")]
    pub(super) fn program(owner: super::program::Control<'a>) -> Self {
        Self {
            owner: Owner::Program(owner),
            requested: false,
        }
    }

    pub(super) fn waits_for_core(&self) -> bool {
        matches!(
            &self.owner,
            Owner::Embedded {
                notify: Some(_),
                ..
            }
        )
    }

    pub(super) async fn announce(
        &mut self,
        peer: [u8; 32],
        payload: Option<usize>,
    ) -> Result<(), Box<dyn Error>> {
        match &mut self.owner {
            Owner::Embedded { stop, notify } => {
                if let Some(notify) = notify.take()
                    && !self.requested
                {
                    match poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await {
                        Poll::Ready(result) => {
                            result?;
                            self.requested = true;
                        }
                        Poll::Pending => notify(Ready { peer })?,
                    }
                }
            }
            #[cfg(feature = "program")]
            Owner::Program(owner) => owner.announce(peer, payload, self.requested).await?,
        }
        #[cfg(not(feature = "program"))]
        let _ = payload;
        Ok(())
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.requested {
            return Poll::Ready(Ok(()));
        }
        let result = match &mut self.owner {
            Owner::Embedded { stop, .. } => stop.as_mut().poll(cx),
            #[cfg(feature = "program")]
            Owner::Program(owner) => owner.poll_stop(cx),
        };
        result.map(|result| {
            if result.is_ok() {
                self.requested = true;
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[tokio::test]
    async fn embedded_control_announces_once_and_honors_an_earlier_stop()
    -> Result<(), Box<dyn Error>> {
        let mut published = Vec::new();
        let mut notify = |ready: Ready| {
            published.push(ready.peer);
            Ok(())
        };
        {
            let mut stop = std::pin::pin!(pending());
            let mut control = Control::embedded(stop.as_mut(), &mut notify);
            control.announce([37; 32], None).await?;
            control.announce([38; 32], None).await?;
        }
        {
            let mut stop = std::pin::pin!(ready(Ok(())));
            let mut control = Control::embedded(stop.as_mut(), &mut notify);
            control.announce([39; 32], None).await?;
            poll_fn(|cx| control.poll(cx)).await?;
        }
        assert_eq!(published, [[37; 32]]);
        Ok(())
    }
}
