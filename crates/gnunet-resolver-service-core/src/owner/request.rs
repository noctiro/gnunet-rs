//! Evaluate datagram lookups and route their replies under the original IPC request.

use super::{
    ClientId, Evaluation, LookupId, LookupIntent, LookupName, PairId, ReplyTo, Resolver, Scratch,
    State, StoredPayload, UdpLookup, cache_reply::CachedRequest,
};
use crate::{
    cache::{Cache, Hit, NameRef, Recency},
    lookup::{Expansion, expand_in},
    pool::BlobId,
};
use gnunet_client::resolver::{Family, Query as ResolverQuery, Request};
use gnunet_dns::{AbsoluteTime, Idna, Type};
use gnunet_types::Error;

#[derive(Clone, Copy)]
enum InitialCache {
    Check,
    OriginalMiss,
}

#[derive(Clone, Copy)]
enum LookupStart<'a> {
    Client { name: &'a [u8], cache: InitialCache },
    Cname { original: BlobId, target: BlobId },
}

enum NameDecision {
    Answered,
    Redirect(BlobId),
    Query(Expansion<()>),
    NameTooLong,
}

enum Cursor<'a> {
    Client { name: &'a [u8], cache: InitialCache },
    Alias(BlobId),
}

impl<'a> Cursor<'a> {
    fn probe(&self) -> (NameRef<'a>, InitialCache) {
        match *self {
            Self::Client { name, cache } => (NameRef::External(name), cache),
            Self::Alias(target) => (NameRef::Stored(target), InitialCache::Check),
        }
    }

    fn release(self, cache: &mut Cache<'_>) -> Result<(), Error> {
        if let Self::Alias(target) = self {
            cache.pool.release(target)?;
        }
        Ok(())
    }

    fn into_query_name(
        self,
        expansion: Expansion<()>,
        work: &[u8],
        cache: &mut Cache<'_>,
    ) -> Result<BlobId, Error> {
        match expansion {
            Expansion::Original(()) => match self {
                Self::Client { name, .. } => cache.text(name),
                Self::Alias(target) => Ok(target),
            },
            Expansion::Search(len) => {
                self.release(cache)?;
                cache.text(&work[..len])
            }
        }
    }
}

impl State<'_> {
    fn expanded<'name>(
        &self,
        name: NameRef<'name>,
        out: &mut [u8],
    ) -> Result<Expansion<NameRef<'name>>, Error> {
        let original = self.cache.name(name)?;
        let search = self.search.map(|id| self.cache.pool.get(id)).transpose()?;
        Ok(expand_in(original, search, out)?.map_original(|_| name))
    }
    fn evaluate_name(
        &mut self,
        reply: ReplyTo,
        cursor: &Cursor<'_>,
        desired: u16,
        now: AbsoluteTime,
        work: &mut [u8],
    ) -> Result<NameDecision, Error> {
        let (name, initial) = cursor.probe();
        if matches!(initial, InitialCache::Check) {
            match self.cached(reply, name, desired, now)? {
                Hit::Rows => return Ok(NameDecision::Answered),
                Hit::Follow(target) => return Ok(NameDecision::Redirect(target)),
                Hit::Miss => {}
            }
        }
        let expanded = match self.expanded(name, work) {
            Ok(expanded) => expanded,
            Err(Error::TooLarge) => return Ok(NameDecision::NameTooLong),
            Err(error) => return Err(error),
        };
        if let Expansion::Search(len) = expanded {
            match self.cached(reply, NameRef::External(&work[..len]), desired, now)? {
                Hit::Rows => return Ok(NameDecision::Answered),
                Hit::Follow(target) => return Ok(NameDecision::Redirect(target)),
                Hit::Miss => {}
            }
        }
        Ok(NameDecision::Query(expanded.map_original(|_| ())))
    }

    fn process<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        scope: PairId,
        reply: ReplyTo,
        start: LookupStart<'_>,
        mut intent: LookupIntent,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        let mut cursor = match start {
            LookupStart::Client { name, cache } => Cursor::Client { name, cache },
            LookupStart::Cname { target, .. } => Cursor::Alias(target),
        };
        loop {
            let followed = matches!(cursor, Cursor::Alias(_));
            if followed {
                let Some(next) = intent.redirected() else {
                    cursor.release(&mut self.cache)?;
                    self.output(reply.client, reply.wire, StoredPayload::End)?;
                    return Ok(None);
                };
                intent = next;
            }
            match self.evaluate_name(reply, &cursor, intent.desired, p.utc, p.text.work)? {
                NameDecision::Answered => {
                    cursor.release(&mut self.cache)?;
                    return Ok(None);
                }
                NameDecision::NameTooLong => {
                    cursor.release(&mut self.cache)?;
                    self.disconnect(scope, reply.client, Some(Error::TooLarge))?;
                    return Ok(None);
                }
                NameDecision::Redirect(target) => {
                    cursor.release(&mut self.cache)?;
                    cursor = Cursor::Alias(target);
                }
                NameDecision::Query(expansion) => {
                    let effective =
                        cursor.into_query_name(expansion, p.text.work, &mut self.cache)?;
                    let name = match start {
                        LookupStart::Client { name: original, .. } if followed => {
                            let expanded = self
                                .expanded(NameRef::External(original), p.text.work)?
                                .map_original(|_| original);
                            LookupName::Cname {
                                original: self.cache.text(expanded.bytes(p.text.work))?,
                                target: effective,
                            }
                        }
                        LookupStart::Client { .. } => LookupName::Original(effective),
                        LookupStart::Cname { original, .. } => {
                            self.cache.pool.retain(original)?;
                            LookupName::Cname {
                                original,
                                target: effective,
                            }
                        }
                    };
                    return self.start(reply, name, intent, p);
                }
            }
        }
    }
    pub(super) fn complete_cache<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        scope: PairId,
        reply: ReplyTo,
        udp: UdpLookup,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<(), Error> {
        match self.cached(
            reply,
            NameRef::Stored(udp.name.current()),
            udp.intent.desired,
            p.utc,
        )? {
            Hit::Rows => {}
            Hit::Miss => self.output(reply.client, reply.wire, StoredPayload::End)?,
            Hit::Follow(target) => {
                self.process(
                    scope,
                    reply,
                    LookupStart::Cname {
                        original: udp.name.original(),
                        target,
                    },
                    udp.intent,
                    p,
                )?;
            }
        }
        udp.name.release(&mut self.cache.pool)
    }
}

impl<'a> Resolver<'a> {
    /// Admit one decoded request, preserving each original wire ID.
    ///
    /// Cache responses and starts can publish recency without a snapshot.
    /// Cache expiry and alias traversal can use scratch.
    ///
    /// # Errors
    /// Foreign scratch, stale clients and failed storage or evaluation leave
    /// the owner unchanged.
    pub fn request<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        s: &mut Scratch<'a>,
        client: ClientId,
        request: Request<'_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        self.check_scratch(s)?;
        self.state.client(self.scope, client)?;
        let reply = ReplyTo {
            client,
            wire: request.id(),
        };
        let mut reverse = [0; 80];
        let (name, desired) = match request.query() {
            ResolverQuery::Forward { family, hostname } => (
                hostname,
                match family {
                    Family::Any => Type::ALL.0,
                    Family::V4 => Type::A.0,
                    Family::V6 => Type::AAAA.0,
                },
            ),
            ResolverQuery::Reverse(address) => {
                let n = crate::lookup::reverse_name(address, &mut reverse)?;
                (&reverse[..n], Type::PTR.0)
            }
        };

        let intent = LookupIntent {
            desired,
            redirects_left: self.limits.cname_hops,
        };
        let original = NameRef::External(name);
        let cache = match self.state.try_cached_request(
            reply,
            original,
            desired,
            p.utc,
            Recency::default(),
        )? {
            CachedRequest::Answered => return Ok(None),
            CachedRequest::Deferred => InitialCache::Check,
            CachedRequest::Miss(original_recency) => {
                match self.state.expanded(original, p.text.work) {
                    Ok(Expansion::Search(n)) => {
                        // The original match has no earlier expiry to process.
                        // Moving it forward cannot change the suffix probe's
                        // answer or which expired buckets precede that answer.
                        match self.state.try_cached_request(
                            reply,
                            NameRef::External(&p.text.work[..n]),
                            desired,
                            p.utc,
                            original_recency,
                        )? {
                            CachedRequest::Answered => return Ok(None),
                            CachedRequest::Deferred if !original_recency.matched() => {
                                InitialCache::OriginalMiss
                            }
                            CachedRequest::Deferred => InitialCache::Check,
                            CachedRequest::Miss(search_recency) => {
                                return self.state.start_uncached(
                                    reply,
                                    Expansion::Search(n),
                                    intent,
                                    [original_recency, search_recency],
                                    p,
                                );
                            }
                        }
                    }
                    Ok(Expansion::Original(_)) => {
                        return self.state.start_uncached(
                            reply,
                            Expansion::Original(name),
                            intent,
                            [original_recency, Recency::default()],
                            p,
                        );
                    }
                    // Replaying the original probe keeps its promotion and
                    // disconnect atomic if cleanup admission fails.
                    Err(Error::TooLarge) if original_recency.matched() => InitialCache::Check,
                    Err(Error::TooLarge) => {
                        self.state
                            .disconnect(self.scope, client, Some(Error::TooLarge))?;
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        self.stage_matching(s, |v, scope, _| {
            v.process(scope, reply, LookupStart::Client { name, cache }, intent, p)
        })
    }
}
