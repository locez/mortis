//! Pure, stateless Portage solver policy rules (`docs/SEMANTICS.md` §§3–5).
//!
//! Quarantines candidate visibility (`VIS-01..10`), installed-VDB replacement
//! disposition (`TRG-01..09`), dependency-class routing (`DEP-01..06`), and
//! deterministic candidate/branch ranking (`RANK-01..02`) behind plain
//! functions, strong enums, and `#[derive(Ord)]` keys.

pub(crate) mod disposition;
pub(crate) mod rank;
pub(crate) mod routing;
pub(crate) mod visibility;

#[cfg(test)]
mod tests;
