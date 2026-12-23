//! mortis-kernel (L0): Cordis primitives shared by every higher layer.
//!
//! - [`EffectPlan`] / [`Effect`]: typed, canonically keyed effects with
//!   fail-fast collision detection, shared by dry-run planning and apply.
//! - [`Journal`]: revertible apply (LIFO undo).
//! - [`Capabilities`] / [`Fiber`] / [`order_fibers`]: reactive coeffects.
//!
//! Seams (provider/consumer traits) live at the module boundaries that own
//! them; the kernel stays generic and domain-free.

mod coeffect;
mod effect;
mod journal;

pub use coeffect::{Capabilities, CoeffectError, Fiber, order_fibers};
pub use effect::{Effect, EffectCollision, EffectKey, EffectPlan};
pub use journal::Journal;
