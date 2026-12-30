//! Tables with one entry for each value of a small enum
//!
//! In place of arrays, whose indexing could panic.

use std::ops::{Index, IndexMut};

use crate::{Dir, packet::SpaceId};

/// One value for each direction of streams
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub(crate) struct PerDir<T> {
    pub(crate) bi: T,
    pub(crate) uni: T,
}

impl<T> Index<Dir> for PerDir<T> {
    type Output = T;
    fn index(&self, dir: Dir) -> &T {
        match dir {
            Dir::Bi => &self.bi,
            Dir::Uni => &self.uni,
        }
    }
}

impl<T> IndexMut<Dir> for PerDir<T> {
    fn index_mut(&mut self, dir: Dir) -> &mut T {
        match dir {
            Dir::Bi => &mut self.bi,
            Dir::Uni => &mut self.uni,
        }
    }
}

/// One value for each packet number space
pub(crate) struct PerSpace<T> {
    pub(crate) initial: T,
    pub(crate) handshake: T,
    pub(crate) data: T,
}

impl<T> Index<SpaceId> for PerSpace<T> {
    type Output = T;
    fn index(&self, space: SpaceId) -> &T {
        match space {
            SpaceId::Initial => &self.initial,
            SpaceId::Handshake => &self.handshake,
            SpaceId::Data => &self.data,
        }
    }
}

impl<T> IndexMut<SpaceId> for PerSpace<T> {
    fn index_mut(&mut self, space: SpaceId) -> &mut T {
        match space {
            SpaceId::Initial => &mut self.initial,
            SpaceId::Handshake => &mut self.handshake,
            SpaceId::Data => &mut self.data,
        }
    }
}
