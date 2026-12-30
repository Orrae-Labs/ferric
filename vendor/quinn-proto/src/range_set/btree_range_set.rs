use std::{
    cmp,
    cmp::Ordering,
    collections::{BTreeMap, btree_map},
    ops::{
        Bound::{Excluded, Included},
        Range,
    },
};

/// A set of u64 values optimized for long runs and random insert/delete/contains
#[derive(Debug, Default, Clone)]
pub struct RangeSet(BTreeMap<u64, u64>);

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, value: u64) -> bool {
        self.pred(value).is_some_and(|(_, end)| end > value)
    }

    pub fn insert_one(&mut self, value: u64) -> bool {
        if let Some((start, end)) = self.pred(value) {
            match end.cmp(&value) {
                // Wholly contained
                Ordering::Greater => {
                    return false;
                }
                Ordering::Equal => {
                    // Extend existing
                    self.0.remove(&start);
                    let mut new_end = value + 1;
                    if let Some((next_start, next_end)) = self.succ(value)
                        && next_start == new_end
                    {
                        self.0.remove(&next_start);
                        new_end = next_end;
                    }
                    self.0.insert(start, new_end);
                    return true;
                }
                Ordering::Less => {}
            }
        }
        let mut new_end = value + 1;
        if let Some((next_start, next_end)) = self.succ(value)
            && next_start == new_end
        {
            self.0.remove(&next_start);
            new_end = next_end;
        }
        self.0.insert(value, new_end);
        true
    }

    pub fn insert(&mut self, mut added: Range<u64>) -> bool {
        if added.is_empty() {
            return false;
        }
        if let Some((start, end)) = self.pred(added.start) {
            if end >= added.end {
                // Wholly contained
                return false;
            } else if end >= added.start {
                // Extend overlapping predecessor
                self.0.remove(&start);
                added.start = start;
            }
        }
        while let Some((next_start, next_end)) = self.succ(added.start) {
            if next_start > added.end {
                break;
            }
            // Overlaps with successor
            self.0.remove(&next_start);
            added.end = cmp::max(next_end, added.end);
        }
        self.0.insert(added.start, added.end);
        true
    }

    /// Find closest range to `value` that begins at or before it
    fn pred(&self, value: u64) -> Option<(u64, u64)> {
        self.0
            .range((Included(0), Included(value)))
            .next_back()
            .map(|(&start, &end)| (start, end))
    }

    /// Find the closest range to `value` that begins after it
    fn succ(&self, value: u64) -> Option<(u64, u64)> {
        self.0
            .range((Excluded(value), Included(u64::MAX)))
            .next()
            .map(|(&start, &end)| (start, end))
    }

    pub fn remove(&mut self, removed: Range<u64>) -> bool {
        if removed.is_empty() {
            return false;
        }

        let before = match self.pred(removed.start) {
            Some((start, end)) if end > removed.start => {
                self.0.remove(&start);
                if start < removed.start {
                    self.0.insert(start, removed.start);
                }
                if end > removed.end {
                    self.0.insert(removed.end, end);
                }
                // Short-circuit if we cannot possibly overlap with another range
                if end >= removed.end {
                    return true;
                }
                true
            }
            Some(_) | None => false,
        };
        let mut after = false;
        while let Some((start, end)) = self.succ(removed.start) {
            if start >= removed.end {
                break;
            }
            after = true;
            self.0.remove(&start);
            if end > removed.end {
                self.0.insert(removed.end, end);
                break;
            }
        }
        before || after
    }

    pub fn add(&mut self, other: &Self) {
        for (&start, &end) in &other.0 {
            self.insert(start..end);
        }
    }

    pub fn subtract(&mut self, other: &Self) {
        for (&start, &end) in &other.0 {
            self.remove(start..end);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn min(&self) -> Option<u64> {
        self.0.first_key_value().map(|(&start, _)| start)
    }

    pub fn max(&self) -> Option<u64> {
        self.0.last_key_value().map(|(_, &end)| end - 1)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn iter(&self) -> Iter<'_> {
        Iter(self.0.iter())
    }
    pub fn elts(&self) -> EltIter<'_> {
        EltIter {
            inner: self.0.iter(),
            next: 0,
            end: 0,
        }
    }

    pub fn peek_min(&self) -> Option<Range<u64>> {
        let (&start, &end) = self.0.iter().next()?;
        Some(start..end)
    }

    pub fn pop_min(&mut self) -> Option<Range<u64>> {
        let result = self.peek_min()?;
        self.0.remove(&result.start);
        Some(result)
    }
}

pub struct Iter<'a>(btree_map::Iter<'a, u64, u64>);

impl Iterator for Iter<'_> {
    type Item = Range<u64>;
    fn next(&mut self) -> Option<Range<u64>> {
        let (&start, &end) = self.0.next()?;
        Some(start..end)
    }
}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Range<u64>> {
        let (&start, &end) = self.0.next_back()?;
        Some(start..end)
    }
}

impl<'a> IntoIterator for &'a RangeSet {
    type Item = Range<u64>;
    type IntoIter = Iter<'a>;
    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

pub struct EltIter<'a> {
    inner: btree_map::Iter<'a, u64, u64>,
    next: u64,
    end: u64,
}

impl Iterator for EltIter<'_> {
    type Item = u64;
    fn next(&mut self) -> Option<u64> {
        if self.next == self.end {
            let (&start, &end) = self.inner.next()?;
            self.next = start;
            self.end = end;
        }
        let x = self.next;
        self.next += 1;
        Some(x)
    }
}

impl DoubleEndedIterator for EltIter<'_> {
    fn next_back(&mut self) -> Option<u64> {
        if self.next == self.end {
            let (&start, &end) = self.inner.next_back()?;
            self.next = start;
            self.end = end;
        }
        self.end -= 1;
        Some(self.end)
    }
}
