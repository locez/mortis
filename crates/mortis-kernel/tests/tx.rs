//! Runtime ordering, drop-sequence, and error-propagation tests for
//! [`mortis_kernel::DurableTx`].

use std::cell::RefCell;
use std::rc::Rc;

use mortis_kernel::{DirectCommitToken, DurableTx};

#[derive(Debug)]
struct TraceGuard {
    name: &'static str,
    log: Rc<RefCell<Vec<String>>>,
}

impl TraceGuard {
    fn acquire(name: &'static str, log: &Rc<RefCell<Vec<String>>>) -> Self {
        log.borrow_mut().push(format!("lock:{name}"));
        Self {
            name,
            log: Rc::clone(log),
        }
    }
}

impl Drop for TraceGuard {
    fn drop(&mut self) {
        self.log.borrow_mut().push(format!("unlock:{}", self.name));
    }
}

fn store_with_token<const R: u8>(
    log: &Rc<RefCell<Vec<String>>>,
    label: &str,
    val: &str,
    _tok: DirectCommitToken<'_, TraceGuard, R>,
) -> Result<(), &'static str> {
    log.borrow_mut().push(format!("store:{label}={val}"));
    Ok(())
}

#[test]
fn repeatable_windows_and_unlocked_hooks_preserve_exact_order() {
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut tx = DurableTx::with_hook(Rc::clone(&log), "hook-handle");

    tx.with_locked(|scope, log| -> Result<(), &'static str> {
        let (_scope, vdb) = scope.lock::<3, _, _>(|| Ok(TraceGuard::acquire("vdb", log)))?;
        log.borrow_mut().push("work:window1".to_owned());
        vdb.unlock();
        Ok(())
    })
    .unwrap();

    tx.run_hook(|log, hook| -> Result<(), &'static str> {
        assert_eq!(*hook, "hook-handle");
        log.borrow_mut().push("hook:preinst".to_owned());
        Ok(())
    })
    .unwrap();

    tx.with_locked(|scope, log| -> Result<(), &'static str> {
        let (scope, mut d1) = scope.lock_direct::<1, _, _, _>(|| {
            Ok((String::from("init"), TraceGuard::acquire("d1", log)))
        })?;
        let (scope, d2) = scope.lock_direct::<2, _, _, _>(|| {
            Ok((String::from("ro"), TraceGuard::acquire("d2", log)))
        })?;
        let (_scope, r3) = scope.lock::<3, _, _>(|| Ok(TraceGuard::acquire("r3", log)))?;

        d1.push_str("+mut");
        assert_eq!(&*d2, "ro");
        d1.commit_and_unlock(|val, tok| store_with_token(log, "d1", val, tok))?;
        assert_eq!(d2.unchanged_unlock(), "ro");
        r3.unlock();
        Ok(())
    })
    .unwrap();

    let log_out = tx.into_inner();
    assert_eq!(
        *log_out.borrow(),
        vec![
            "lock:vdb",
            "work:window1",
            "unlock:vdb",
            "hook:preinst",
            "lock:d1",
            "lock:d2",
            "lock:r3",
            "store:d1=init+mut",
            "unlock:d1",
            "unlock:d2",
            "unlock:r3",
        ]
    );
}

#[test]
fn direct_commit_drops_guard_strictly_after_store_even_on_error() {
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut tx = DurableTx::new(Rc::clone(&log));

    let err = tx
        .with_locked(|scope, log| -> Result<(), &'static str> {
            let (_scope, d1) =
                scope.lock_direct::<1, _, _, _>(|| Ok((42u32, TraceGuard::acquire("d1", log))))?;
            d1.commit_and_unlock(|val, _tok| {
                log.borrow_mut().push(format!("store_fail:{val}"));
                Err("disk full")
            })
        })
        .unwrap_err();

    assert_eq!(err, "disk full");
    assert_eq!(*log.borrow(), vec!["lock:d1", "store_fail:42", "unlock:d1"]);
}

#[test]
fn lock_direct_if_advances_rank_in_both_branches() {
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut tx = DurableTx::new(Rc::clone(&log));

    for cond in [false, true] {
        tx.with_locked(|scope, log| -> Result<(), &'static str> {
            let (scope, opt_plib) = scope.lock_direct_if::<2, _, _, _>(cond, || {
                Ok((String::from("reg"), TraceGuard::acquire("plib", log)))
            })?;
            let (_scope, vdb) = scope.lock::<3, _, _>(|| Ok(TraceGuard::acquire("vdb", log)))?;
            if let Some(mut plib) = opt_plib {
                plib.push_str("+entry");
                plib.commit_and_unlock(|val, tok| store_with_token(log, "plib", val, tok))?;
            }
            log.borrow_mut().push(format!("vdb_commit:{cond}"));
            vdb.unlock();
            Ok(())
        })
        .unwrap();
    }

    assert_eq!(
        *log.borrow(),
        vec![
            "lock:vdb",
            "vdb_commit:false",
            "unlock:vdb",
            "lock:plib",
            "lock:vdb",
            "store:plib=reg+entry",
            "unlock:plib",
            "vdb_commit:true",
            "unlock:vdb",
        ]
    );
}

#[test]
fn advance_skips_ranks_and_acquire_error_unwinds_held_locks() {
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut tx = DurableTx::new(Rc::clone(&log));

    tx.with_locked(|scope, log| -> Result<(), &'static str> {
        let scope = scope.advance::<2>();
        let (_scope, vdb) = scope.lock::<3, _, _>(|| Ok(TraceGuard::acquire("vdb", log)))?;
        vdb.unlock();
        Ok(())
    })
    .unwrap();

    let err = tx
        .with_locked(|scope, log| -> Result<(), &'static str> {
            let (scope, _cm) =
                scope.lock_direct::<1, _, _, _>(|| Ok(((), TraceGuard::acquire("cm", log))))?;
            let (_scope, _vdb) = scope.lock::<3, TraceGuard, _>(|| Err("busy"))?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err, "busy");
    assert_eq!(
        *log.borrow(),
        vec!["lock:vdb", "unlock:vdb", "lock:cm", "unlock:cm"]
    );
}

#[test]
fn ctx_field_and_debug_impls_work() {
    let mut tx = DurableTx::new(7u32);
    assert_eq!(tx.ctx, 7);
    tx.ctx += 1;
    let dbg_tx = format!("{tx:?}");
    assert!(dbg_tx.contains("DurableTx"));
    tx.with_locked(|scope, ctx| -> Result<(), ()> {
        assert!(format!("{scope:?}").contains("LockScope"));
        let (scope, direct) = scope.lock_direct::<1, _, _, ()>(|| Ok((*ctx, ())))?;
        assert!(format!("{direct:?}").contains("DirectLock"));
        let (_scope, ranked) = scope.lock::<2, _, ()>(|| Ok(()))?;
        assert!(format!("{ranked:?}").contains("RankedLock"));
        direct.commit_and_unlock(|_, tok| {
            assert!(format!("{tok:?}").contains("DirectCommitToken"));
            Ok(())
        })?;
        ranked.unlock();
        Ok(())
    })
    .unwrap();
    assert_eq!(tx.into_inner(), 8);
}

#[test]
fn panic_unwind_releases_direct_and_ranked_locks_in_order() {
    let log = Rc::new(RefCell::new(Vec::<String>::new()));

    // 1. Panic mid-window unwinds held RankedLock then DirectLock cleanly.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut tx = DurableTx::new(Rc::clone(&log));
        let _: Result<(), ()> = tx.with_locked(|scope, log| {
            let (scope, _d1) = scope.lock_direct::<1, _, _, ()>(|| {
                Ok((String::from("cm"), TraceGuard::acquire("d1", log)))
            })?;
            let (_scope, _r3) = scope.lock::<3, _, ()>(|| Ok(TraceGuard::acquire("r3", log)))?;
            log.borrow_mut().push("panic:mid_window".to_owned());
            panic!("boom mid window");
        });
    }));
    assert!(res.is_err());

    // 2. Panic inside commit_and_unlock still releases the DirectLock guard cleanly.
    let res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut tx = DurableTx::new(Rc::clone(&log));
        let _: Result<(), ()> = tx.with_locked(|scope, log| {
            let (_scope, d2) = scope.lock_direct::<2, _, _, ()>(|| {
                Ok((String::from("plib"), TraceGuard::acquire("d2", log)))
            })?;
            d2.commit_and_unlock(|val, _tok| {
                log.borrow_mut().push(format!("panic:commit:{val}"));
                panic!("boom during store");
            })
        });
    }));
    assert!(res2.is_err());

    assert_eq!(
        *log.borrow(),
        vec![
            "lock:d1",
            "lock:r3",
            "panic:mid_window",
            "unlock:r3",
            "unlock:d1",
            "lock:d2",
            "panic:commit:plib",
            "unlock:d2",
        ]
    );
}
