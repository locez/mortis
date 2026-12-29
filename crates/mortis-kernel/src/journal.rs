//! Revertible apply: a LIFO journal of undo actions keyed by effect.

use std::any::Any;
use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};

use crate::effect::EffectKey;

type Undo = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// Records how to revert each applied effect; rolls back in LIFO order.
///
/// If dropped without calling [`Journal::commit`] or [`Journal::rollback`],
/// remaining undo actions run automatically on drop.
#[must_use = "uncommitted Journal rolls back automatically on drop; call commit() or rollback()"]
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

impl Drop for Journal {
    fn drop(&mut self) {
        if !self.undo.is_empty() {
            let _ = self.rollback_inner();
        }
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("undo panicked: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("undo panicked: {s}")
    } else {
        "undo panicked".to_owned()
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
    pub fn commit(mut self) -> Vec<EffectKey> {
        std::mem::take(&mut self.undo)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    }

    /// Reverts applied effects newest-first; returns the undo failures.
    ///
    /// Each undo step is isolated with [`panic::catch_unwind`] so a panic in
    /// one step is returned as an error and never skips earlier undos.
    pub fn rollback(mut self) -> Vec<(EffectKey, io::Error)> {
        self.rollback_inner()
    }

    fn rollback_inner(&mut self) -> Vec<(EffectKey, io::Error)> {
        std::mem::take(&mut self.undo)
            .into_iter()
            .rev()
            .filter_map(
                |(key, undo)| match panic::catch_unwind(AssertUnwindSafe(undo)) {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some((key, e)),
                    Err(payload) => Some((key, io::Error::other(panic_message(&*payload)))),
                },
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn record_logged(journal: &mut Journal, log: &Arc<Mutex<Vec<&'static str>>>, id: &'static str) {
        let log = Arc::clone(log);
        journal.record(EffectKey::new("t", id), move || {
            log.lock().unwrap().push(id);
            Ok(())
        });
    }

    #[test]
    fn rollback_is_lifo_and_reports_failures() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut journal = Journal::default();
        for id in ["a", "b"] {
            record_logged(&mut journal, &log, id);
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

    #[test]
    fn drop_without_commit_auto_rolls_back_in_lifo_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let mut journal = Journal::default();
            for id in ["first", "second", "third"] {
                record_logged(&mut journal, &log, id);
            }
        }
        assert_eq!(*log.lock().unwrap(), ["third", "second", "first"]);
    }

    #[test]
    fn rollback_isolates_panicking_undo_and_runs_earlier_steps() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut journal = Journal::default();
        record_logged(&mut journal, &log, "a");
        journal.record(EffectKey::new("t", "b"), || panic!("middle undo boom"));
        record_logged(&mut journal, &log, "c");

        let failures = journal.rollback();
        assert_eq!(*log.lock().unwrap(), ["c", "a"]);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0.id, "b");
        assert!(
            failures[0].1.to_string().contains("middle undo boom"),
            "{}",
            failures[0].1
        );
    }

    #[test]
    fn drop_during_unwind_with_panicking_undo_does_not_abort() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let log_inner = Arc::clone(&log);
        let res = panic::catch_unwind(AssertUnwindSafe(move || {
            let mut journal = Journal::default();
            record_logged(&mut journal, &log_inner, "a");
            journal.record(EffectKey::new("t", "b"), || panic!("drop undo boom"));
            record_logged(&mut journal, &log_inner, "c");
            panic!("caller failure");
        }));
        assert!(res.is_err());
        assert_eq!(*log.lock().unwrap(), ["c", "a"]);
    }
}
