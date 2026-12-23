//! Revertible apply: a LIFO journal of undo actions keyed by effect.

use std::fmt;
use std::io;

use crate::effect::EffectKey;

type Undo = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// Records how to revert each applied effect; rolls back in LIFO order.
#[derive(Default)]
pub struct Journal {
    undo: Vec<(EffectKey, Undo)>,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.undo.iter().map(|(k, _)| k))
            .finish()
    }
}

impl Journal {
    /// Records the undo action for an effect that was just applied.
    pub fn record(
        &mut self,
        key: EffectKey,
        undo: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        self.undo.push((key, Box::new(undo)));
    }

    /// Accepts all applied effects, dropping their undo actions.
    pub fn commit(self) -> Vec<EffectKey> {
        self.undo.into_iter().map(|(k, _)| k).collect()
    }

    /// Reverts applied effects newest-first; returns the undo failures.
    pub fn rollback(self) -> Vec<(EffectKey, io::Error)> {
        self.undo
            .into_iter()
            .rev()
            .filter_map(|(key, undo)| undo().err().map(|e| (key, e)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn rollback_is_lifo_and_reports_failures() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut journal = Journal::default();
        for id in ["a", "b"] {
            let log = Arc::clone(&log);
            journal.record(EffectKey::new("t", id), move || {
                log.lock().unwrap().push(id);
                Ok(())
            });
        }
        journal.record(EffectKey::new("t", "c"), || Err(io::Error::other("boom")));
        let failures = journal.rollback();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0.id, "c");
        assert_eq!(*log.lock().unwrap(), ["b", "a"]);
    }

    #[test]
    fn commit_returns_keys_without_running_undo() {
        let mut journal = Journal::default();
        journal.record(EffectKey::new("t", "a"), || panic!("must not run"));
        assert_eq!(journal.commit(), [EffectKey::new("t", "a")]);
    }
}
