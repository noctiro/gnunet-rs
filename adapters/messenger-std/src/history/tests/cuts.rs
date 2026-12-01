use super::*;
use crate::core::{
    OriginalLayout, ReceiveMeta, Room, Source, SourceRole,
    crypto::signature::{SigningHeader, encode_signed_peer},
    wire::{SensitiveBytes, body::Body, padding, profile::Profile},
};
use gnunet_types::AbsoluteTime;
use std::future::poll_fn;

mod membership;

const PROFILE: Profile = Profile::NATIVE_255;
const ROOM: Hash = [41; 64];

struct Feed<'id> {
    room: Room<'id>,
    source: Source<'id>,
    signer: EddsaPrivateKey,
    last: Hash,
    count: u64,
}

impl<'id> Feed<'id> {
    async fn start(core: &mut core::Core<'id>, history: &mut History) -> Result<Self, Error> {
        let signer = EddsaPrivateKey::from_seed([42; 32]);
        let peer = *signer.public_key().as_bytes();
        core.configure_local_peer(peer)?;
        history.identity_changed()?;
        let room = core.room(ROOM, None)?;
        let source =
            core.attach_source(room, SourceRole::Peer(peer), padding::Decode::Absent, None)?;
        history.flush(core, &mut |_| {}).await?;
        Ok(Self {
            room,
            source,
            signer,
            last: [0; 64],
            count: 0,
        })
    }

    fn next(&mut self, core: &mut core::Core<'id>, history: &mut History) -> Result<Hash, Error> {
        let peer = *self.signer.public_key().as_bytes();
        let body = if self.count == 0 {
            Body::Peer { peer: &peer }
        } else {
            Body::Connection {
                amount: self.count as u32,
                flags: 0,
            }
        };
        self.count += 1;
        let mut encoded = [0; 64];
        let len = body
            .encode(PROFILE, &mut encoded)
            .map_err(core::Error::from)?;
        let mut raw = Zeroizing::new([0; 512]);
        let len = encode_signed_peer(
            &self.signer,
            SigningHeader {
                timestamp: AbsoluteTime::from_micros(self.count),
                sender_id: &peer,
                previous: &self.last,
            },
            body.kind(),
            SensitiveBytes::new(&encoded[..len]),
            PROFILE,
            padding::Encode::Absent,
            &mut raw[..],
        )
        .map_err(core::Error::from)?;
        let meta = ReceiveMeta {
            epoch: [0; 64],
            flags: 4,
            requested: false,
            sender_hash: None,
            context: None,
        };
        self.last = if let Some(view) = history.room(&ROOM) {
            core.receive_borrowed_with_history(
                self.source,
                meta,
                OriginalLayout::same(PROFILE),
                &raw[..len],
                view,
            )?
        } else {
            core.receive_borrowed(
                self.source,
                meta,
                OriginalLayout::same(PROFILE),
                &raw[..len],
            )?
        };
        history.advance_room(core, self.room, self.count)?;
        while core.pop_event().is_some() {}
        history.changed()?;
        Ok(self.last)
    }
}

fn limits() -> core::Limits {
    core::Limits {
        messages_per_room: 4,
        ..core::Limits::default()
    }
}

fn location(history: &History, hash: &Hash) -> Result<GraphOriginal, Fault> {
    history
        .room(&ROOM)
        .and_then(|view| view.detached_original_location(hash))
        .ok_or(Fault::NotFound)
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Compare working and selected custody across real worker receipts"
)]
async fn working_slots_release_only_after_a_selected_cut() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits(), PROFILE, Limits::default())?;
    if history.directory_sync == backend::DirectorySync::Unavailable {
        return Ok(());
    }
    let mut core = restored.into_core();
    let mut feed = Feed::start(&mut core, &mut history).await?;
    let first = feed.next(&mut core, &mut history)?;
    feed.next(&mut core, &mut history)?;
    feed.next(&mut core, &mut history)?;

    // Simulate original output retaining both candidate rows until a plain
    // checkpoint commits. Releasing those pins produces no Core event.
    let pinned = |_, _: &Hash, _| true;
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, pinned)).await?,
        Progress::Queued { .. }
    ));
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, pinned)).await?,
        Progress::Committed { .. }
    ));
    assert_eq!(core.working_messages(feed.room)?, 3);
    assert!(history.room(&ROOM).is_none());

    let unpinned = |_, _: &Hash, _| false;
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, false, unpinned)).await?,
        Progress::Queued { .. }
    ));
    assert!(core.retained_id(feed.room, &first)?.is_some());
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, false, unpinned)).await?,
        Progress::Committed { .. }
    ));
    assert!(core.retained_id(feed.room, &first)?.is_none());
    let initial = location(&history, &first)?;
    let mut subsequent = Vec::new();
    for _ in 0..12 {
        subsequent.push(feed.next(&mut core, &mut history)?);
        history.flush(&mut core, &mut |_| {}).await?;
    }
    let selected = location(&history, &first)?;
    let later = location(&history, &subsequent[0])?;
    assert!(core.working_messages(feed.room)? < 4);
    assert_ne!(selected.page(), initial.page());
    assert_eq!(selected.sequence(), initial.sequence());
    assert_eq!(later.page(), selected.page());
    assert!(history.original_view(initial)?.is_none());
    assert!(history.pages.object(initial.page()).is_none());
    history.shutdown_with_core(Some(&mut core)).await?;
    drop(history);

    let mut fresh = core::Instance::new();
    let (mut history, _) = History::open(&mut fresh, &path, limits(), PROFILE, Limits::default())?;
    assert_eq!(location(&history, &first)?, selected);
    assert_eq!(location(&history, &subsequent[0])?, later);
    assert!(history.request_page(selected.page())?);
    poll_fn(|cx| history.poll_read(cx)).await?;
    let page = history
        .cached_page(selected.page())
        .ok_or(Fault::NotFound)?;
    for original in [selected, later] {
        let row = page.get(original.hash())?.ok_or(Fault::NotFound)?;
        assert!(row.original().is_some());
        assert!(history.original_view(original)?.is_some());
    }
    history.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "A physical publication error must preserve the selected page and working originals"
)]
async fn failed_page_replacement_keeps_both_generations_of_originals()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits(), PROFILE, Limits::default())?;
    if history.directory_sync == backend::DirectorySync::Unavailable {
        return Ok(());
    }
    let mut core = restored.into_core();
    let mut feed = Feed::start(&mut core, &mut history).await?;
    let first = feed.next(&mut core, &mut history)?;
    feed.next(&mut core, &mut history)?;
    feed.next(&mut core, &mut history)?;
    history.flush(&mut core, &mut |_| {}).await?;
    let selected = location(&history, &first)?;
    assert_eq!(core.working_messages(feed.room)?, 1);
    let working = feed.last;
    feed.next(&mut core, &mut history)?;
    feed.next(&mut core, &mut history)?;
    let next = history.next_generation()?;
    fs::write(path.join(format!("snapshot.object.{next:016x}")), [])?;

    assert!(matches!(
        history.flush(&mut core, &mut |_| {}).await,
        Err(Error::Store(_))
    ));
    assert!(core.retained_id(feed.room, &working)?.is_some());
    assert_eq!(core.working_messages(feed.room)?, 3);
    assert_eq!(location(&history, &first)?, selected);
    assert!(history.original_view(selected)?.is_some());
    assert!(location(&history, &working).is_err());
    assert!(!history.ready());
    assert!(history.shutdown_with_core(Some(&mut core)).await.is_err());
    Ok(())
}
