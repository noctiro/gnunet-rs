//! Original-clock control and real authenticated SKS resolution.
use super::TreeDownloadProgress;
use crate::{
    Control, Error, Result,
    network::{DownloadContent, DownloadOptions, FetchTarget},
    search::{self, ManagedLimits},
    time_limit::control::OBSERVATION_INTERVAL,
};
use gnunet_client_host::EndpointSource;
use gnunet_fs::{Content, Location, Namespace, Uri, metadata, ublock};
use gnunet_types::{AbsoluteTime, Error as ProtocolError};
pub(crate) fn checkpoint(
    source: &EndpointSource,
    options: &super::super::DownloadOptions,
    last: &mut Option<AbsoluteTime>,
    progress: TreeDownloadProgress,
    control: &mut impl FnMut(TreeDownloadProgress) -> Control,
) -> Result<()> {
    let elapsed = || {
        options
            .native_deadline
            .is_some_and(|hard| tokio::time::Instant::now() >= hard)
    };
    if elapsed() {
        return Err(ProtocolError::Deadline.into());
    }
    let now = source.clock().sample()?.now;
    if elapsed() {
        return Err(ProtocolError::Deadline.into());
    }
    if last.is_some_and(|previous| now < previous) {
        return Err(ProtocolError::TimeUncertain.into());
    }
    *last = Some(now);
    if now >= options.deadline {
        return Err(ProtocolError::Deadline.into());
    }
    if control(progress) == Control::Cancel {
        return Err(Error::Cancelled);
    }
    if elapsed() {
        return Err(ProtocolError::Deadline.into());
    }
    Ok(())
}

pub(crate) struct ResolvedChild {
    target: FetchTarget,
    inline: Option<Vec<u8>>,
}
impl ResolvedChild {
    // Both live selection and replay authenticate this exact CHK or LOC before
    // projecting the optional hint. The hint still needs whole-CHK validation.
    pub(crate) fn new<'hint>(
        content: Content,
        location: Option<Location>,
        items: impl IntoIterator<Item = metadata::Item<'hint>>,
        available: usize,
    ) -> Result<Self> {
        let target = match location {
            Some(location) if location.content() == content => FetchTarget::Location(location),
            Some(_) => return Err(Error::Corrupt),
            None => FetchTarget::Content(content),
        };
        Self::project(target, items, available)
    }

    fn project<'hint>(
        target: FetchTarget,
        items: impl IntoIterator<Item = metadata::Item<'hint>>,
        available: usize,
    ) -> Result<Self> {
        let input = DownloadContent::from_metadata(target.content(), items);
        Ok(Self {
            target,
            inline: input.retain_hint(available)?,
        })
    }

    pub(crate) fn content(&self) -> Content {
        self.target.content()
    }

    pub(crate) fn location(&self) -> Option<Location> {
        self.target.location()
    }

    pub(super) fn peer(&self) -> [u8; 32] {
        self.target.peer()
    }

    pub(super) fn into_hint(self) -> Option<Vec<u8>> {
        self.inline
    }
}

pub(crate) struct Request<'a> {
    pub(crate) source: &'a EndpointSource,
    pub(crate) namespace: Namespace<'a>,
    pub(crate) transfer: DownloadOptions,
    pub(crate) directory_uri: gnunet_fs::Limits,
    pub(crate) limits: ManagedLimits,
    pub(crate) progress: TreeDownloadProgress,
    pub(crate) inline_available: usize,
    pub(crate) last: &'a mut Option<AbsoluteTime>,
    pub(crate) cleanup: &'a mut Option<search::Error>,
}

pub(crate) struct RecordedSelection {
    pub(crate) child: ResolvedChild,
    pub(crate) proof: search::proof::NamespaceProof,
}

impl Request<'_> {
    pub(crate) fn block_limits(&self) -> ublock::Limits {
        ublock::Limits {
            uri: self.directory_uri,
            ..Default::default()
        }
    }

    pub(super) async fn resolve(
        mut self,
        control: &mut impl FnMut(TreeDownloadProgress) -> Control,
    ) -> Result<ResolvedChild> {
        self.select(false, control, |mut session, _, child| {
            session.cancel()?;
            Ok(child)
        })
        .await
    }

    pub(crate) async fn resolve_recorded(
        &mut self,
        control: &mut impl FnMut(TreeDownloadProgress) -> Control,
    ) -> Result<RecordedSelection> {
        let (child, selection) = self
            .select(true, control, |session, result, child| {
                let selection = session.finish_namespace_selection(result)?;
                Ok((child, selection))
            })
            .await?;
        *self.cleanup = selection.cleanup;
        Ok(RecordedSelection {
            child,
            proof: selection.proof,
        })
    }

    async fn select<T>(
        &mut self,
        retain_proof: bool,
        control: &mut impl FnMut(TreeDownloadProgress) -> Control,
        finish: impl FnOnce(search::Session<'_, 32>, search::ResultId, ResolvedChild) -> Result<T>,
    ) -> Result<T> {
        let mut identities = ManagedLimits::identities();
        let policy = search::Options {
            anonymity: self.transfer.anonymity,
            local_only: self.transfer.local_only,
            deadline: self.transfer.deadline,
            limits: self.limits.get(),
            block: self.block_limits(),
            protocol: Default::default(),
            native: Default::default(),
        };
        let query = Uri::Namespace(self.namespace);
        let source = self
            .source
            .duplicate()
            .map_err(crate::network::Error::from)?;
        let mut session = if retain_proof {
            search::Session::<32>::new_with_namespace_proof(query, &mut identities, source, policy)?
        } else {
            search::Session::<32>::new(query, &mut identities, source, policy)?
        };
        let result = async {
            loop {
                checkpoint(
                    self.source,
                    &self.transfer,
                    self.last,
                    self.progress,
                    control,
                )?;
                let observation = tokio::time::Instant::now() + OBSERVATION_INTERVAL;
                let step = session
                    .drive(Some(
                        self.transfer
                            .native_deadline
                            .map_or(observation, |hard| observation.min(hard)),
                    ))
                    .await?;
                checkpoint(
                    self.source,
                    &self.transfer,
                    self.last,
                    self.progress,
                    control,
                )?;
                match step {
                    search::Step::Result { result } | search::Step::Update { result } => {
                        let record = session.result(result).ok_or(Error::Corrupt)?;
                        let Some(target) = record.transfer_target() else {
                            continue;
                        };
                        let items = record.metadata().iter().map(search::MetadataItem::item);
                        let child = ResolvedChild::project(target, items, self.inline_available)?;
                        return Ok((result, child));
                    }
                    search::Step::Failed { cause, .. } => {
                        return Err(search::Error::Transport(cause).into());
                    }
                    _ => {}
                }
            }
        }
        .await;
        match result {
            Ok((result, child)) => finish(session, result, child),
            Err(error) => {
                *self.cleanup = session.cancel().err();
                Err(error)
            }
        }
    }
}
