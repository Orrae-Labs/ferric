use std::ops::Range;

use tinyvec::TinyVec;

/// A set of u64 values optimized for long runs and random insert/delete/contains
///
/// `ArrayRangeSet` uses an array representation, where each array entry represents
/// a range.
///
/// The array-based `RangeSet` provides 2 benefits:
/// - There exists an inline representation, which avoids the need of heap
///   allocating ACK ranges for `SentFrames` for small ranges.
/// - Iterating over ranges should usually be faster since there is only
///   a single cache-friendly contiguous range.
///
/// `ArrayRangeSet` is especially useful for tracking ACK ranges where the amount
/// of ranges is usually very low (since ACK numbers are in consecutive fashion
/// unless reordering or packet loss occur).
#[derive(Debug, Default)]
pub(crate) struct ArrayRangeSet(TinyVec<[Range<u64>; ARRAY_RANGE_SET_INLINE_CAPACITY]>);

/// The capacity of elements directly stored in [`ArrayRangeSet`]
///
/// An inline capacity of 2 is chosen to keep `SentFrame` below 128 bytes.
const ARRAY_RANGE_SET_INLINE_CAPACITY: usize = 2;

impl Clone for ArrayRangeSet {
    fn clone(&self) -> Self {
        // tinyvec keeps the heap representation after clones.
        // We rather prefer the inline representation for clones if possible,
        // since clones (e.g. for storage in `SentFrames`) are rarely mutated
        if self.0.is_inline() || self.0.len() > ARRAY_RANGE_SET_INLINE_CAPACITY {
            return Self(self.0.clone());
        }

        let mut vec = TinyVec::new();
        vec.extend_from_slice(self.0.as_slice());
        Self(vec)
    }
}

impl ArrayRangeSet {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + '_ {
        self.0.iter().cloned()
    }

    pub(crate) fn elts(&self) -> impl Iterator<Item = u64> + '_ {
        self.iter().flatten()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, value: u64) -> bool {
        for range in &self.0 {
            if range.start > value {
                // We only get here if there was no prior range that contained value
                return false;
            } else if range.contains(&value) {
                return true;
            }
        }
        false
    }

    pub(crate) fn insert_one(&mut self, value: u64) -> bool {
        self.insert(value..value + 1)
    }

    pub(crate) fn insert(&mut self, added: Range<u64>) -> bool {
        let mut result = false;

        if added.is_empty() {
            // Don't try to deal with ranges where added.end <= added.start
            return false;
        }

        let mut index = 0;
        while let Some(range) = self.0.get_mut(index) {
            if range.start > added.end {
                // The range is fully before this range and therefore not extensible.
                // Add a new range to the left
                self.0.insert(index, added);
                return true;
            } else if range.start > added.start {
                // The new range starts before this range but overlaps.
                // Extend the current range to the left
                // Note that we don't have to merge a potential left range, since
                // this case would have been captured by merging the right range
                // in the previous loop iteration
                result = true;
                range.start = added.start;
            }

            // At this point we have handled all parts of the new range which
            // are in front of the current range. Now we handle everything from
            // the start of the current range

            if added.end <= range.end {
                // Fully contained
                return result;
            } else if added.start <= range.end {
                // Extend the current range to the end of the new range.
                // Since it's not contained it must be bigger
                let start = range.start;
                let mut end = added.end;

                // Merge all follow-up ranges which overlap
                while let Some(next) = self.0.get(index + 1)
                    && end >= next.start
                {
                    end = end.max(next.end);
                    self.0.remove(index + 1);
                }
                self.replace(index, start..end);

                return true;
            }

            index += 1;
        }

        // Insert a range at the end
        self.0.push(added);
        true
    }

    pub(crate) fn remove(&mut self, removed: Range<u64>) -> bool {
        let mut result = false;

        if removed.is_empty() {
            // Don't try to deal with ranges where removed.end <= removed.start
            return false;
        }

        let mut idx = 0;
        while let Some(range) = self.0.get(idx).cloned() {
            if removed.end <= range.start {
                // The range is fully before this range
                return result;
            } else if removed.start >= range.end {
                // The range is fully after this range
                idx += 1;
                continue;
            }

            // The range overlaps with this range
            result = true;

            let left = range.start..removed.start;
            let right = removed.end..range.end;
            if left.is_empty() && right.is_empty() {
                self.0.remove(idx);
            } else if left.is_empty() {
                self.replace(idx, right);
                idx += 1;
            } else if right.is_empty() {
                self.replace(idx, left);
                idx += 1;
            } else {
                self.replace(idx, right);
                self.0.insert(idx, left);
                idx += 2;
            }
        }

        result
    }

    fn replace(&mut self, idx: usize, range: Range<u64>) {
        if let Some(slot) = self.0.get_mut(idx) {
            *slot = range;
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn pop_min(&mut self) -> Option<Range<u64>> {
        if self.0.is_empty() {
            None
        } else {
            Some(self.0.remove(0))
        }
    }

    #[cfg(test)]
    pub(crate) fn min(&self) -> Option<u64> {
        self.iter().next().map(|range| range.start)
    }

    pub(crate) fn max(&self) -> Option<u64> {
        self.iter().next_back().map(|range| range.end - 1)
    }
}
