//! Pure transitions for one iterative lookup. The driver owns clocks,
//! network exchanges and caches. Path owns suspended lookups.
use crate::{
    iteration::{self, Next, Purpose},
    minimise::Progress,
    policy::Reachability,
    referral::add_server,
    Name, ResolveError, Status,
};
use std::net::IpAddr;

#[derive(Clone)]
pub(crate) struct Delegation<T> {
    pub zone: Name,
    pub attempted: bool,
    pub servers: Vec<IpAddr>,
    pub external: Vec<(Name, u16)>,
    pub reachability: Reachability,
    pub progress: Progress,
    pub expires: Option<T>,
}

impl<T> Delegation<T> {
    fn exhausted(&self) -> bool {
        self.servers.is_empty() && self.external.is_empty()
    }

    fn initial(zone: Name, servers: Vec<IpAddr>) -> Self {
        Self {
            zone,
            attempted: false,
            servers,
            external: Vec::new(),
            reachability: Reachability::default(),
            progress: Progress::default(),
            expires: None,
        }
    }
}

pub(crate) struct Walk<T> {
    cut: Delegation<T>,
    parents: Vec<Delegation<T>>,
    last: ResolveError,
}

pub(crate) enum Action {
    Query(IpAddr),
    Address(Box<Question>),
}

pub(crate) enum Outcome<A, T> {
    Continue,
    Answer(A),
    Follow(Box<Name>, T),
    Synthesize(Box<Name>, T),
}

impl<T: Copy + Ord> Walk<T> {
    pub fn start(
        mut roots: Vec<IpAddr>,
        rotation: usize,
        hint: Option<(&Name, Option<IpAddr>)>,
    ) -> Result<Self, ResolveError> {
        if roots.is_empty() {
            return Err(ResolveError::InvalidConfig);
        }
        let offset = rotation % roots.len();
        roots.rotate_left(offset);
        roots.reverse();
        let root = Delegation::initial(Name::ROOT, roots);
        match hint {
            None => Ok(Self::from_cut(root)),
            Some((_, None)) => Err(ResolveError::ZoneUnavailable),
            Some((zone, Some(server))) => {
                let mut walk = Self::from_cut(Delegation::initial(zone.clone(), vec![server]));
                walk.parents = vec![root];
                Ok(walk)
            }
        }
    }

    pub fn from_cut(cut: Delegation<T>) -> Self {
        Self {
            cut,
            parents: Vec::new(),
            last: ResolveError::NoNameserver,
        }
    }

    pub fn mark_attempted(&mut self) {
        self.cut.attempted = true;
    }

    pub fn cut(&self) -> &Delegation<T> {
        &self.cut
    }

    /// Prefer addresses already known. Saved parents have untried work.
    pub fn poll(&mut self, now: T, deadline: T) -> Result<Action, ResolveError> {
        if now >= deadline {
            return Err(ResolveError::Timeout);
        }
        // Only nonempty parents are saved. A single pop always suffices.
        if self.cut.exhausted() {
            self.cut = self.parents.pop().ok_or(self.last)?;
        }
        if let Some(server) = self.cut.servers.pop() {
            return Ok(Action::Query(server));
        }
        let (ns, ty) = self.cut.external.pop().ok_or(self.last)?;
        Ok(Action::Address(Box::new(Question::address(ns, ty))))
    }

    pub fn addresses(
        &mut self,
        ns: Name,
        ty: u16,
        status: Result<Status, ResolveError>,
        addresses: impl Iterator<Item = IpAddr>,
        expires: Option<T>,
        allow_private: bool,
    ) {
        if iteration::try_ipv6(ty, status) {
            self.cut.external.push((ns, 28));
        }
        if let Err(error) = status {
            self.last = error;
            return;
        }
        for ip in addresses {
            add_server(allow_private, &mut self.cut.servers, ip);
        }
        if !self.cut.servers.is_empty() {
            self.cut.expires = self
                .cut
                .expires
                .zip(expires)
                .map(|(cut, address)| cut.min(address));
        }
    }

    /// An expired local permit says nothing about the authority's availability.
    pub fn local_timeout(&mut self) {
        self.last = ResolveError::Timeout;
        self.cut.reachability.record(false);
    }

    /// Only upstream timeouts and refusals count towards a delegation outage.
    pub fn observe(&mut self, timed_out: bool, refused: bool) -> bool {
        if timed_out {
            self.last = ResolveError::Timeout;
        }
        self.cut.reachability.record(timed_out || refused)
    }

    pub fn advance(&mut self, server: IpAddr, seen: usize) {
        self.cut.progress = self.cut.progress.advance_here(seen);
        self.cut.servers.push(server);
    }

    /// The classifier and referral selector have already checked the answer
    /// and cut. The caller records any successful route before changing cuts.
    pub fn transition<A>(
        &mut self,
        server: IpAddr,
        probed: bool,
        next: Next<A, Box<Delegation<T>>, T>,
    ) -> Outcome<A, T> {
        match next {
            Next::Advance(seen) => {
                self.advance(server, seen);
                Outcome::Continue
            }
            Next::Delegate(mut child) => {
                child.progress = self.cut.progress.delegated(probed);
                let parent = std::mem::replace(&mut self.cut, *child);
                if !parent.exhausted() {
                    self.parents.push(parent);
                }
                self.last = ResolveError::NoNameserver;
                Outcome::Continue
            }
            Next::Return(answer) => Outcome::Answer(answer),
            Next::Follow(target, expires) => Outcome::Follow(target, expires),
            Next::Synthesize(target, expires) => Outcome::Synthesize(target, expires),
        }
    }
}

/// Resume the suspended question when a dependency finishes.
pub(crate) enum Waiting<T> {
    Alias(T),
    Address(Box<Walk<T>>),
}

pub(crate) struct Question {
    pub name: Name,
    pub ty: u16,
    pub purpose: Purpose,
}

impl Question {
    pub fn client(name: Name, ty: u16) -> Self {
        Self {
            name,
            ty,
            purpose: Purpose::Client,
        }
    }

    pub fn address(name: Name, ty: u16) -> Self {
        Self {
            name,
            ty,
            purpose: Purpose::Nameserver,
        }
    }
}

/// The current question is outside the stack. Each pending frame owns
/// one suspended caller, so cycles are checked against exactly those callers.
pub(crate) struct Path<T> {
    pub current: Question,
    pending: Vec<(Question, Waiting<T>)>,
}

impl<T> Path<T> {
    pub fn new(name: Name, ty: u16) -> Self {
        Self {
            current: Question::client(name, ty),
            pending: Vec::new(),
        }
    }

    pub fn admit(&self) -> Result<(), ResolveError> {
        iteration::admit(
            self.pending.iter().map(|(q, _)| (&q.name, q.ty)),
            &self.current.name,
            self.current.ty,
        )
    }

    pub fn nested(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn suspend(&mut self, child: Question, waiting: Waiting<T>) {
        let caller = std::mem::replace(&mut self.current, child);
        self.pending.push((caller, waiting));
    }

    pub fn resume(&mut self) -> Option<(Question, Waiting<T>)> {
        let (caller, waiting) = self.pending.pop()?;
        Some((std::mem::replace(&mut self.current, caller), waiting))
    }
}
