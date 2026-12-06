//! Streaming native directory publication and parent-authenticated inspection.
use super::{Download, DownloadContent, DownloadRequest, DownloadSink, Error, Lookup};
use crate::{Buffers, Control, Progress, Repository, directory::DirectoryContents};
use gnunet_fs::{
    content::VerifiedChunk,
    directory::{self as dir, VerifiedDirectory, VerifiedEntry},
};
#[cfg(feature = "network")]
use {
    super::{PublishOptions, StoredFile, publish::PutProgress},
    gnunet_datastore_host::Client,
    std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    },
    tokio::io::{AsyncRead, ReadBuf},
};

impl<Visit> DownloadSink for DirectoryContents<'_, Visit>
where
    Visit: FnMut(VerifiedEntry<'_>) -> crate::Result<()>,
{
    async fn chunk(&mut self, chunk: VerifiedChunk<'_>, _reused: bool) -> Result<(), Error> {
        Ok(self.parse(&chunk)?)
    }

    async fn finish(&mut self) -> Result<(), Error> {
        Ok(self.completion().map(|_| ())?)
    }
}

#[cfg(feature = "network")]
struct PlannedInput<'plan, 'source> {
    plan: &'plan dir::BuildPlan<'source>,
    offset: u64,
}
#[cfg(feature = "network")]
impl AsyncRead for PlannedInput<'_, '_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let length = this
            .plan
            .read_at(this.offset, output.initialize_unfilled())
            .map_err(io::Error::other)?;
        this.offset += length as u64;
        output.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl Buffers {
    /// Retrieve an actual directory CHK through the ordinary network download
    /// owner and lend strict parent-authenticated entries to the caller. Cache,
    /// original deadline, MQ cancellation and block authentication are shared
    /// with `download`. No directory-sized plaintext collection is created.
    ///
    /// Entry callbacks establish only authenticated membership in this parent;
    /// later syntax/transfer failure can leave a valid delivered prefix. The
    /// returned receipt requires both the whole CHK tree and complete strict
    /// directory syntax. It makes no recursive-child or filesystem claim.
    pub async fn download_directory<'hint>(
        &mut self,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>>,
        cache: Option<&mut Repository>,
        directory_limits: dir::Limits,
        mut control: impl FnMut(Progress) -> Control,
        visit: impl FnMut(VerifiedEntry<'_>) -> crate::Result<()>,
    ) -> Result<VerifiedDirectory, Error> {
        let DownloadRequest {
            source,
            input,
            options,
        } = request;
        let input = input.into();
        let content = input.content();
        if content.size > directory_limits.max_extent {
            return Err(crate::Error::from(dir::Error::Limit).into());
        }
        self.prepare(content.size, options.limits)?;
        let mut lookup = Lookup::new(source, options)?;
        let inline = lookup.prepare_inline(self, input, &mut control)?;
        let mut transfer =
            Download::with_lookup(lookup, content, cache, &mut self.keys, &mut self.block)?;
        transfer.inline = inline;
        let mut sink = DirectoryContents::new(
            content,
            directory_limits,
            &mut self.record,
            &mut self.metadata_plain,
            visit,
        )?;
        transfer.run(&mut sink, control).await?;
        Ok(sink.completion()?)
    }

    /// Stream a checked directory plan through the ordinary real DATASTORE
    /// publication owner. This retains its exact ACK/uncertainty, reservation,
    /// deadline and cleanup semantics. Only protocol-sized buffers are used.
    /// Known partial-plan selection stays visible in `plan.report()`; the
    /// returned StoredFile describes exactly that selected artifact.
    #[cfg(feature = "network")]
    pub async fn store_directory<'id>(
        &mut self,
        plan: &dir::BuildPlan<'_>,
        store: Client<'id, '_>,
        options: PublishOptions,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<StoredFile, Error> {
        self.store_directory_tracked(plan, store, options, &mut PutProgress::default(), control)
            .await
    }

    // The recursive publisher must retain the real acknowledged prefix on an
    // error before the next callback. The shared publisher owns those counters.
    #[cfg(feature = "network")]
    pub(super) async fn store_directory_tracked<'id>(
        &mut self,
        plan: &dir::BuildPlan<'_>,
        store: Client<'id, '_>,
        options: PublishOptions,
        puts: &mut PutProgress,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<StoredFile, Error> {
        let mut input = PlannedInput { plan, offset: 0 };
        self.store_file_tracked(
            &mut input,
            plan.report().wire_bytes,
            store,
            options,
            puts,
            control,
        )
        .await
    }
}
