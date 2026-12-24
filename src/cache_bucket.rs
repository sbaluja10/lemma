//! Completed entries for one IN name. Common A and AAAA pairs fit inline.
use std::collections::HashMap;

pub(super) enum Bucket<T> {
    Nx(T),
    Small((u16, T), Option<(u16, T)>),
    Typed(HashMap<u16, T>),
}

impl<T> Bucket<T> {
    pub(super) fn get(&self, ty: u16) -> Option<&T> {
        match self {
            Self::Nx(entry) => Some(entry),
            Self::Small((kind, entry), _) if *kind == ty => Some(entry),
            Self::Small(_, Some((kind, entry))) if *kind == ty => Some(entry),
            Self::Small(..) => None,
            Self::Typed(entries) => entries.get(&ty),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Nx(_) | Self::Small(_, None) => 1,
            Self::Small(_, Some(_)) => 2,
            Self::Typed(entries) => entries.len(),
        }
    }

    pub(super) fn any_type(&self) -> u16 {
        match self {
            Self::Nx(_) => 0, // All types match.
            Self::Small((ty, _), _) => *ty,
            Self::Typed(entries) => *entries.keys().next().unwrap(),
        }
    }

    // Called only for a matching entry. The caller drops the whole
    // bucket when the last value is removed.
    pub(super) fn remove(&mut self, ty: u16) -> (T, bool)
    where
        T: Clone,
    {
        match self {
            Self::Nx(entry) | Self::Small((_, entry), None) => (entry.clone(), true),
            Self::Small(first, second) => {
                let mut other = second.take().unwrap();
                if first.0 == ty {
                    std::mem::swap(first, &mut other);
                }
                debug_assert_eq!(other.0, ty);
                (other.1, false)
            }
            Self::Typed(entries) => (entries.remove(&ty).unwrap(), entries.is_empty()),
        }
    }

    // Publication has already cleared any conflicting NXDOMAIN. Only
    // one active lookup can own a question, so this type must be new.
    pub(super) fn add(&mut self, ty: u16, value: T)
    where
        T: Clone,
    {
        match self {
            Self::Nx(_) => unreachable!(),
            Self::Small(first, second) => {
                debug_assert_ne!(first.0, ty);
                if let Some(other) = second {
                    debug_assert_ne!(other.0, ty);
                    *self = Self::Typed(HashMap::from([first.clone(), other.clone(), (ty, value)]));
                } else {
                    *second = Some((ty, value));
                }
            }
            Self::Typed(entries) => {
                let previous = entries.insert(ty, value);
                debug_assert!(previous.is_none());
            }
        }
    }
}
