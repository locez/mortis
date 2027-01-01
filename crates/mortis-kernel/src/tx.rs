//! Compile-time two-phase persistence transaction typestate enforcing monotonic
//! lock hierarchy, HRTB-branded non-escaping guards, unlocked-only external
//! hooks, and rank-bound [`DirectCommitToken`]-gated rename-before-unlock.

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

type Brand<'s> = PhantomData<fn(&'s ()) -> &'s ()>;

/// Rank- and guard-bound, lifetime-branded single-use commit proof minted
/// solely inside [`DirectLock::commit_and_unlock`]. Cannot be forged, escaped,
/// or smuggled across ranks or guard types:
/// ```compile_fail,E0423
/// let _ = mortis_kernel::DirectCommitToken::<(), 1>(core::marker::PhantomData);
/// ```
/// ```compile_fail,E0521
/// let mut stolen = None;
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| s.lock_direct::<1, _, _, ()>(|| Ok(((), ())))?.1.commit_and_unlock(|_, t| { stolen = Some(t); Ok(()) }));
/// ```
/// ```compile_fail,E0308
/// fn r2(_: mortis_kernel::DirectCommitToken<'_, (), 2>) -> Result<(), ()> { Ok(()) }
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| s.lock_direct::<1, _, _, ()>(|| Ok(((), ())))?.1.commit_and_unlock(|_, t| r2(t)));
/// ```
/// ```compile_fail,E0308
/// struct SecretGuard;
/// fn need(_: mortis_kernel::DirectCommitToken<'_, SecretGuard, 1>) -> Result<(), ()> { Ok(()) }
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| s.lock_direct::<1, _, _, ()>(|| Ok(((), ())))?.1.commit_and_unlock(|_, t| need(t)));
/// ```
#[derive(Debug)]
pub struct DirectCommitToken<'c, G, const R: u8>(PhantomData<fn(&'c (), G) -> &'c ()>);

/// Direct-locked resource owning `(data: T, guard: G)`, branded to `'s`.
/// `Deref`/`DerefMut` expose `&T`/`&mut T`, while locked persistence methods
/// requiring `DirectCommitToken<'_, G, R>` can only run inside `commit_and_unlock`.
#[must_use = "direct locks must exit via commit_and_unlock() or unchanged_unlock()"]
#[derive(Debug)]
pub struct DirectLock<'s, T, G, const R: u8>(T, G, Brand<'s>);

impl<T, G, const R: u8> Deref for DirectLock<'_, T, G, R> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T, G, const R: u8> DerefMut for DirectLock<'_, T, G, R> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T, G, const R: u8> DirectLock<'_, T, G, R> {
    /// Atomically persists `self` with a rank- and guard-bound, non-escaping
    /// [`DirectCommitToken`], releasing `guard` strictly after `store_atomic`.
    pub fn commit_and_unlock<E>(
        self,
        store_atomic: impl for<'c> FnOnce(&'c T, DirectCommitToken<'c, G, R>) -> Result<(), E>,
    ) -> Result<(), E> {
        let Self(data, guard, _) = self;
        let res = store_atomic(&data, DirectCommitToken(PhantomData));
        drop(guard);
        res
    }

    /// Releases the lock guard without persisting changes and returns `data`.
    pub fn unchanged_unlock(self) -> T {
        let Self(data, guard, _) = self;
        drop(guard);
        data
    }
}

/// Non-direct ranked lock guard branded to `'s`.
#[must_use = "lock guard is released immediately if not bound"]
#[derive(Debug)]
pub struct RankedLock<'s, G, const R: u8>(G, Brand<'s>);

impl<G, const R: u8> RankedLock<'_, G, R> {
    /// Explicitly releases the underlying lock guard.
    pub fn unlock(self) {
        drop(self.0);
    }
}

/// Monotonic lock-rank token (`MAX_RANK` = highest rank acquired in this window).
/// ```compile_fail,E0080
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| { let _ = s.lock::<0, _, ()>(|| Ok(()))?; Ok(()) });
/// ```
/// ```compile_fail,E0080
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| { let (s, _) = s.lock::<3, _, ()>(|| Ok(()))?; let _ = s.lock::<2, _, ()>(|| Ok(()))?; Ok(()) });
/// ```
/// ```compile_fail,E0080
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| { let (s, _) = s.lock::<1, _, ()>(|| Ok(()))?; let _ = s.lock::<1, _, ()>(|| Ok(()))?; Ok(()) });
/// ```
/// ```compile_fail,E0080
/// let _: Result<(), ()> = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| { let (s, _) = s.lock_direct_if::<2, _, _, ()>(false, || Ok(((), ())))?; let _ = s.lock::<2, _, ()>(|| Ok(()))?; Ok(()) });
/// ```
#[derive(Debug)]
pub struct LockScope<'s, const MAX_RANK: u8>(Brand<'s>);

impl<'s, const MAX_RANK: u8> LockScope<'s, MAX_RANK> {
    /// Advances the rank floor to `R` without locking (`R > MAX_RANK`).
    pub fn advance<const R: u8>(self) -> LockScope<'s, R> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        LockScope(PhantomData)
    }

    /// Acquires a ranked lock with compile-time proof `R > MAX_RANK`.
    pub fn lock<const R: u8, G, E>(
        self,
        acquire: impl FnOnce() -> Result<G, E>,
    ) -> Result<(LockScope<'s, R>, RankedLock<'s, G, R>), E> {
        let next = self.advance::<R>();
        Ok((next, RankedLock(acquire()?, PhantomData)))
    }

    /// Acquires a direct-locked `(T, G)` resource with compile-time proof `R > MAX_RANK`.
    pub fn lock_direct<const R: u8, T, G, E>(
        self,
        acquire: impl FnOnce() -> Result<(T, G), E>,
    ) -> Result<(LockScope<'s, R>, DirectLock<'s, T, G, R>), E> {
        let next = self.advance::<R>();
        let (data, guard) = acquire()?;
        Ok((next, DirectLock(data, guard, PhantomData)))
    }

    /// Conditionally acquires a direct lock while advancing rank to `R` in both branches.
    pub fn lock_direct_if<const R: u8, T, G, E>(
        self,
        cond: bool,
        acquire: impl FnOnce() -> Result<(T, G), E>,
    ) -> Result<(LockScope<'s, R>, Option<DirectLock<'s, T, G, R>>), E> {
        if cond {
            let (next, locked) = self.lock_direct::<R, _, _, _>(acquire)?;
            Ok((next, Some(locked)))
        } else {
            Ok((self.advance::<R>(), None))
        }
    }
}

/// Unlocked transaction handle gating repeatable locked windows and external hooks.
/// ```compile_fail,E0521
/// let _ = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| -> Result<_, ()> { Ok(s.lock::<1, _, ()>(|| Ok(()))?.1) });
/// ```
/// ```compile_fail,E0521
/// let _ = mortis_kernel::DurableTx::new(()).with_locked(|s, ()| -> Result<_, ()> { Ok(s) });
/// ```
/// ```compile_fail,E0521
/// let mut tx: mortis_kernel::DurableTx<Option<mortis_kernel::RankedLock<'_, (), 1>>> = mortis_kernel::DurableTx::new(None);
/// let _: Result<(), ()> = tx.with_locked(|s, slot| { *slot = Some(s.lock::<1, _, ()>(|| Ok(()))?.1); Ok(()) });
/// ```
/// ```compile_fail,E0499
/// let mut tx = mortis_kernel::DurableTx::new(0u32);
/// let _: Result<(), ()> = tx.with_locked(|_, _| tx.run_hook(|n, ()| { *n += 1; Ok(()) }));
/// ```
#[derive(Debug)]
pub struct DurableTx<Ctx, H = ()> {
    /// Transaction context shared across unlocked hooks and locked windows.
    pub ctx: Ctx,
    hook: H,
}

impl<Ctx> DurableTx<Ctx, ()> {
    /// Creates an unlocked transaction owning `ctx` without an external hook handle.
    pub fn new(ctx: Ctx) -> Self {
        Self { ctx, hook: () }
    }
}

impl<Ctx, H> DurableTx<Ctx, H> {
    /// Creates an unlocked transaction owning `ctx` and an unlocked-only `hook`.
    pub fn with_hook(ctx: Ctx, hook: H) -> Self {
        Self { ctx, hook }
    }

    /// Consumes the unlocked transaction and returns `ctx`.
    pub fn into_inner(self) -> Ctx {
        self.ctx
    }

    /// Executes an external hook strictly while zero locks are held.
    pub fn run_hook<R, E>(&mut self, f: impl FnOnce(&mut Ctx, &H) -> Result<R, E>) -> Result<R, E> {
        f(&mut self.ctx, &self.hook)
    }

    /// Opens a repeatable locked window; HRTB `'s` prevents escaping scopes or
    /// guards, and `hook` is inaccessible while locks are held.
    pub fn with_locked<R, E>(
        &mut self,
        f: impl for<'s> FnOnce(LockScope<'s, 0>, &mut Ctx) -> Result<R, E>,
    ) -> Result<R, E> {
        f(LockScope(PhantomData), &mut self.ctx)
    }
}
