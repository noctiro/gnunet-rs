//! Intrusive name index with the earliest UTC expiration in each subtree.
//!
//! Rotations change only name links; bucket IDs and the independent LRU never
//! move. The AVL height bounds traversal even for sorted incoming names.

use super::{Bucket, BucketId, RecordChain, Table};
use crate::pool::BytePool;
use core::cmp::Ordering;
use gnunet_types::Error;

type Branch = Option<BucketId>;
type Children = [Branch; 2];
type Buckets<'a> = Table<'a, Bucket>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Links {
    children: Children,
    earliest: u64,
    height: u8,
}

impl Links {
    pub(super) const fn leaf(earliest: u64) -> Self {
        Self {
            children: [None; 2],
            earliest,
            height: 1,
        }
    }

    const EMPTY: Self = Self {
        children: [None; 2],
        earliest: u64::MAX,
        height: 0,
    };

    fn of(buckets: &Buckets<'_>, branch: Branch) -> Result<Self, Error> {
        branch.map_or(Ok(Self::EMPTY), |id| Ok(buckets.get(id)?.name_links))
    }
}

#[derive(Clone, Copy)]
enum Side {
    Left = 0,
    Right = 1,
}

impl Side {
    fn from_order(order: Ordering) -> Option<Self> {
        match order {
            Ordering::Less => Some(Self::Left),
            Ordering::Greater => Some(Self::Right),
            Ordering::Equal => None,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

fn compare(name: &[u8], bucket: &Bucket, pool: &BytePool<'_>) -> Result<Ordering, Error> {
    let key = pool.get_key(bucket.key)?;
    Ok(name
        .iter()
        .map(u8::to_ascii_lowercase)
        .cmp(key.iter().map(u8::to_ascii_lowercase)))
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Names {
    root: Branch,
}

impl Names {
    pub(super) fn find(
        &self,
        buckets: &Buckets<'_>,
        pool: &BytePool<'_>,
        name: &[u8],
    ) -> Result<Branch, Error> {
        let mut cursor = self.root;
        while let Some(id) = cursor {
            let bucket = buckets.get(id)?;
            let Some(side) = Side::from_order(compare(name, bucket, pool)?) else {
                return Ok(Some(id));
            };
            cursor = bucket.name_links.children[side as usize];
        }
        Ok(None)
    }

    pub(super) fn expiry_due(&self, buckets: &Buckets<'_>, now: u64) -> Result<bool, Error> {
        Ok(Links::of(buckets, self.root)?.earliest < now)
    }

    pub(super) fn insert(
        &mut self,
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        id: BucketId,
    ) -> Result<(), Error> {
        let name = pool.get_key(buckets.get(id)?.key)?;
        self.root = Some(Self::insert_at(buckets, pool, self.root, name, id)?);
        Ok(())
    }

    fn insert_at(
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        root: Branch,
        name: &[u8],
        id: BucketId,
    ) -> Result<BucketId, Error> {
        let Some(root) = root else {
            return Ok(id);
        };
        let bucket = buckets.get(root)?;
        let side = Side::from_order(compare(name, bucket, pool)?).ok_or(Error::Conflict)? as usize;
        let mut children = bucket.name_links.children;
        children[side] = Some(Self::insert_at(buckets, pool, children[side], name, id)?);
        Self::balance(buckets, root, children)
    }

    pub(super) fn remove(
        &mut self,
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        id: BucketId,
    ) -> Result<(), Error> {
        let name = pool.get_key(buckets.get(id)?.key)?;
        self.root = Self::remove_at(buckets, pool, self.root, name, id)?;
        Ok(())
    }

    fn remove_at(
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        root: Branch,
        name: &[u8],
        id: BucketId,
    ) -> Result<Branch, Error> {
        let root = root.ok_or(Error::Malformed)?;
        let bucket = buckets.get(root)?;
        let mut children = bucket.name_links.children;
        if let Some(side) = Side::from_order(compare(name, bucket, pool)?) {
            let side = side as usize;
            children[side] = Self::remove_at(buckets, pool, children[side], name, id)?;
            return Self::balance(buckets, root, children).map(Some);
        }
        if root != id {
            return Err(Error::Malformed);
        }
        let [left, right] = children;
        match (left, right) {
            (Some(left), Some(right)) => {
                let (successor, right) = Self::take_first(buckets, right)?;
                Self::balance(buckets, successor, [Some(left), right]).map(Some)
            }
            _ => Ok(left.or(right)),
        }
    }

    fn take_first(buckets: &mut Buckets<'_>, root: BucketId) -> Result<(BucketId, Branch), Error> {
        let [left, right] = buckets.get(root)?.name_links.children;
        let Some(left) = left else {
            return Ok((root, right));
        };
        let (first, left) = Self::take_first(buckets, left)?;
        Ok((first, Some(Self::balance(buckets, root, [left, right])?)))
    }

    pub(super) fn replace_records(
        &self,
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        id: BucketId,
        records: RecordChain,
    ) -> Result<(), Error> {
        let bucket = buckets.get_mut(id)?;
        if bucket.records.earliest_expiry == records.earliest_expiry {
            bucket.records = records;
            return Ok(());
        }
        let name = pool.get_key(bucket.key)?;
        Self::replace_at(buckets, pool, self.root, name, id, records)
    }

    fn replace_at(
        buckets: &mut Buckets<'_>,
        pool: &BytePool<'_>,
        root: Branch,
        name: &[u8],
        id: BucketId,
        records: RecordChain,
    ) -> Result<(), Error> {
        let root = root.ok_or(Error::Malformed)?;
        let bucket = buckets.get(root)?;
        let children = bucket.name_links.children;
        if let Some(side) = Side::from_order(compare(name, bucket, pool)?) {
            Self::replace_at(buckets, pool, children[side as usize], name, id, records)?;
        } else if root == id {
            buckets.get_mut(root)?.records = records;
        } else {
            return Err(Error::Malformed);
        }
        Self::refresh(buckets, root, children)
    }

    fn refresh(buckets: &mut Buckets<'_>, root: BucketId, children: Children) -> Result<(), Error> {
        let left = Links::of(buckets, children[0])?;
        let right = Links::of(buckets, children[1])?;
        let bucket = buckets.get_mut(root)?;
        bucket.name_links = Links {
            children,
            height: left.height.max(right.height) + 1,
            earliest: bucket
                .records
                .earliest_expiry
                .min(left.earliest)
                .min(right.earliest),
        };
        Ok(())
    }

    fn balance(
        buckets: &mut Buckets<'_>,
        root: BucketId,
        mut children: Children,
    ) -> Result<BucketId, Error> {
        let left = Links::of(buckets, children[0])?;
        let right = Links::of(buckets, children[1])?;
        if left.height.abs_diff(right.height) <= 1 {
            Self::refresh(buckets, root, children)?;
            return Ok(root);
        }
        let heavy = if left.height > right.height {
            Side::Left
        } else {
            Side::Right
        };
        let pivot = children[heavy as usize].ok_or(Error::Malformed)?;
        let links = buckets.get(pivot)?.name_links;
        let outer = Links::of(buckets, links.children[heavy as usize])?;
        let inner = Links::of(buckets, links.children[heavy.other() as usize])?;
        if outer.height < inner.height {
            children[heavy as usize] =
                Some(Self::rotate(buckets, pivot, links.children, heavy.other())?);
        }
        Self::rotate(buckets, root, children, heavy)
    }

    fn rotate(
        buckets: &mut Buckets<'_>,
        root: BucketId,
        mut children: Children,
        side: Side,
    ) -> Result<BucketId, Error> {
        let pivot = children[side as usize].ok_or(Error::Malformed)?;
        let mut pivots = buckets.get(pivot)?.name_links.children;
        let opposite = side.other() as usize;
        children[side as usize] = pivots[opposite];
        Self::refresh(buckets, root, children)?;
        pivots[opposite] = Some(root);
        Self::refresh(buckets, pivot, pivots)?;
        Ok(pivot)
    }
}
