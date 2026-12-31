//! The requests `used` includes (ADR 0214): a caller that holds room for a create gives it back
//! once a report lists the create's token, so the two never count one machine twice.

use super::*;
use std::collections::VecDeque;

/// How long a token is listed after its request succeeded.
const KEPT: Duration = Duration::from_secs(60);
/// The most requests followed; past it the oldest is forgotten, and its caller counts it
/// itself for a while longer.
const MOST: usize = 4096;

pub(super) struct Requests {
    /// Set with the manager, so that a daemon that stops short of its start reports it too.
    since: chrono::DateTime<chrono::Utc>,
    seq: u64,
    last: u64,
    followed: VecDeque<Request>,
}

impl Default for Requests {
    fn default() -> Self {
        Self {
            since: chrono::Utc::now(),
            seq: 0,
            last: 0,
            followed: VecDeque::new(),
        }
    }
}

struct Request {
    id: u64,
    token: String,
    namespace: String,
    name: String,
    size: api::Size,
    answered: Option<std::time::Instant>,
}

/// A followed request, from before it is made until its answer. Dropped without `answered`
/// (it failed), its token is forgotten.
pub struct Counting {
    followed: Option<(Manager, u64)>,
}

impl Counting {
    pub fn answered(mut self) {
        if let Some((manager, id)) = self.followed.take() {
            let mut requests = manager.inner.requests.lock().unwrap();
            if let Some(r) = requests.followed.iter_mut().find(|r| r.id == id) {
                r.answered = Some(std::time::Instant::now());
            }
        }
    }
}

impl Drop for Counting {
    fn drop(&mut self) {
        if let Some((manager, id)) = self.followed.take() {
            let mut requests = manager.inner.requests.lock().unwrap();
            requests.followed.retain(|r| r.id != id);
        }
    }
}

impl Manager {
    /// Follows a request that makes the machine `name` of `namespace`, of `size`, for the sender
    /// of `token`. No token, or an invalid one: nothing is followed.
    pub fn counting(
        &self,
        token: Option<&str>,
        namespace: &str,
        name: &str,
        size: api::Size,
    ) -> Counting {
        let Some(token) = token.filter(|t| api::valid_count_token(t)) else {
            return Counting { followed: None };
        };
        let mut requests = self.inner.requests.lock().unwrap();
        requests.last += 1;
        let id = requests.last;
        if requests.followed.len() == MOST {
            requests.followed.pop_front();
        }
        requests.followed.push_back(Request {
            id,
            token: token.into(),
            namespace: namespace.into(),
            name: name.into(),
            size,
            answered: None,
        });
        Counting {
            followed: Some((self.clone(), id)),
        }
    }

    /// A gateway put, followed as a create of the namespace's gateway.
    pub fn counting_gateway(
        &self,
        token: Option<&str>,
        namespace: &str,
        size: api::Size,
    ) -> Counting {
        self.counting(token, namespace, GATEWAY_NAME, size)
    }

    /// What `usage` says is used and by how many machines of namespaces, with the requests
    /// that figure includes, all read under one lock of the machines.
    pub fn counted_usage(&self) -> (api::Capacity, usize, usize, api::Counted) {
        let machines = self.inner.machines.lock().unwrap();
        let (used, running) = self.committed_with_moves(&machines, None);
        let total = machines
            .values()
            .filter(|e| e.rec.lock().unwrap().is_namespaces())
            .count();
        let mut requests = self.inner.requests.lock().unwrap();
        requests
            .followed
            .retain(|r| r.answered.is_none_or(|at| at.elapsed() < KEPT));
        requests.seq += 1;
        // A request not answered yet is counted once `used` has a machine of its name at least as
        // large as it asks: a smaller one, a gateway about to be resized, does not cover it.
        let taken = |request: &Request| {
            machines.values().any(|e| {
                let r = e.rec.lock().unwrap();
                r.namespace == request.namespace
                    && r.name == request.name
                    && r.state != state::DESTROYING
                    && e.commits_memory(&r)
                    && r.size.memory_mb >= request.size.memory_mb
                    && r.size.cpu_millis() >= request.size.cpu_millis()
            })
        };
        let tokens = requests
            .followed
            .iter()
            .filter(|r| r.answered.is_some() || taken(r))
            .map(|r| r.token.clone())
            .collect();
        let counted = api::Counted {
            epoch: self.inner.observation_incarnation.clone(),
            since: requests.since,
            seq: requests.seq,
            tokens,
        };
        (used, running, total, counted)
    }
}
