//! Ownership boundary for a single cache miss. Suspending a question saves
//! DNS state only. The query ledger stays here, outside the pending stack.
use crate::{
    iteration::{Attempt, ProbeResult},
    limits::NetworkLimits,
    machine::{Path, Question, Waiting, Walk},
    Name, ResolveError,
};

pub(super) struct Work<T> {
    path: Path<T>,
    limits: NetworkLimits<T>,
}

impl<T: Copy + Ord> Work<T> {
    pub(super) fn new(name: Name, ty: u16, limits: NetworkLimits<T>) -> Self {
        Self {
            path: Path::new(name, ty),
            limits,
        }
    }

    pub(super) fn path(&self) -> &Path<T> {
        &self.path
    }

    pub(super) fn end(&self) -> T {
        self.limits.end()
    }

    pub(super) fn suspend(&mut self, child: Question, waiting: Waiting<T>) {
        self.path.suspend(child, waiting)
    }

    pub(super) fn resume(&mut self) -> (Question, Waiting<T>) {
        self.path.resume().expect("nested path has a parent")
    }

    // Split the read-only question from the dispatch capability. The
    // caller can borrow a name from the path while issuing a request.
    pub(super) fn split(&mut self) -> (&Question, Dispatch<'_, T>) {
        (&self.path.current, Dispatch(&mut self.limits))
    }

    #[cfg(kani)]
    pub(super) fn remaining(&self) -> u16 {
        self.limits.remaining_queries()
    }
}

pub(super) struct Dispatch<'a, T>(&'a mut NetworkLimits<T>);

pub(super) enum Response<S> {
    Skip,
    Step(Option<S>),
}

impl<T: Copy + Ord> Dispatch<'_, T> {
    /// Only fresh requests may borrow the ledger. A non-replayable
    /// duplicate skips this server without invalidating a route.
    pub(super) fn run<S: Clone>(
        self,
        slot: Attempt<'_, Box<ProbeResult<S>>>,
        walk: &mut Walk<T>,
        probe: bool,
        request: impl FnOnce(&mut Walk<T>, &mut NetworkLimits<T>) -> Result<Option<S>, ResolveError>,
    ) -> Result<Response<S>, ResolveError> {
        match slot {
            Attempt::Repeated(prior) => {
                walk.observe(false, false);
                Ok(match prior.and_then(|p| p.replay(&walk.cut().zone)) {
                    Some(saved) => Response::Step(Some(saved)),
                    None => Response::Skip,
                })
            }
            Attempt::Fresh(entry) => {
                let step = request(walk, self.0)?;
                *entry = ProbeResult::save(probe, &walk.cut().zone, step.as_ref());
                Ok(Response::Step(step))
            }
        }
    }
}
