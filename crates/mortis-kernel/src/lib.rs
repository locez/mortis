//! `mortis-kernel`: Cordis primitives shared across the `mortis` workspace.
//!
//! - [`EffectPlan`] / [`Effect`]: typed, canonically keyed effects with
//!   fail-fast collision detection, shared by dry-run planning and apply.
//! - [`Journal`]: revertible apply (LIFO undo).
//! - [`Capabilities`] / [`Fiber`] / [`weave`]: reactive coeffects.
//!
//! Seams (provider/consumer traits) live at the module boundaries that own
//! them; the kernel stays generic and domain-free.

mod coeffect;
mod effect;
mod journal;

pub use coeffect::{CapId, Capabilities, CoeffectError, Fiber, weave};
pub use effect::{Effect, EffectCollision, EffectKey, EffectPlan};
pub use journal::Journal;
