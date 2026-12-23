//! Reactive coeffects: a typed capability context plus deterministic,
//! order-independent fiber scheduling by declared capability names.

use std::any::{Any, TypeId, type_name};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// Capability resolution failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoeffectError {
    /// A required capability has no provider.
    Missing {
        /// Fiber (or type) that required it.
        consumer: String,
        /// The missing capability.
        capability: String,
    },
    /// Two providers claim the same capability.
    Duplicate {
        /// The contested capability.
        capability: String,
    },
    /// The fibers' requirements form a cycle (names in deterministic order).
    Cycle(Vec<String>),
}

impl fmt::Display for CoeffectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing {
                consumer,
                capability,
            } => write!(f, "{consumer} requires missing capability {capability}"),
            Self::Duplicate { capability } => write!(f, "capability {capability} provided twice"),
            Self::Cycle(names) => write!(f, "capability cycle among: {}", names.join(", ")),
        }
    }
}

impl std::error::Error for CoeffectError {}

/// Typed capability context: `provide` once, then `inject` (required) or
/// `optional` (clean degradation when absent).
#[derive(Default)]
pub struct Capabilities {
    map: HashMap<TypeId, (&'static str, Box<dyn Any + Send + Sync>)>,
}

impl fmt::Debug for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: BTreeSet<_> = self.map.values().map(|(n, _)| *n).collect();
        f.debug_set().entries(names).finish()
    }
}

impl Capabilities {
    /// Registers a capability; providing the same type twice is an error.
    pub fn provide<T: Any + Send + Sync>(&mut self, value: T) -> Result<(), CoeffectError> {
        let name = type_name::<T>();
        if self.map.contains_key(&TypeId::of::<T>()) {
            return Err(CoeffectError::Duplicate {
                capability: name.to_owned(),
            });
        }
        self.map.insert(TypeId::of::<T>(), (name, Box::new(value)));
        Ok(())
    }

    /// Borrows a required capability.
    pub fn inject<T: Any + Send + Sync>(&self, consumer: &str) -> Result<&T, CoeffectError> {
        self.optional::<T>().ok_or_else(|| CoeffectError::Missing {
            consumer: consumer.to_owned(),
            capability: type_name::<T>().to_owned(),
        })
    }

    /// Borrows a capability if present.
    pub fn optional<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|(_, v)| v.downcast_ref())
    }
}

/// A unit of work declaring the capabilities it provides and consumes.
pub trait Fiber {
    /// Stable name used for deterministic ordering and diagnostics.
    fn name(&self) -> &str;
    /// Capabilities this fiber makes available.
    fn provides(&self) -> &[&'static str] {
        &[]
    }
    /// Capabilities that must be provided by another fiber.
    fn requires(&self) -> &[&'static str] {
        &[]
    }
    /// Capabilities used when present, skipped cleanly when absent.
    fn optional(&self) -> &[&'static str] {
        &[]
    }
}

/// Orders fibers so providers run before consumers. Independent of input
/// order (ties break by name), rejects missing/duplicate providers and cycles.
pub fn order_fibers<F: Fiber>(fibers: &[F]) -> Result<Vec<usize>, CoeffectError> {
    let mut provider = BTreeMap::new();
    for (i, fiber) in fibers.iter().enumerate() {
        for cap in fiber.provides() {
            if provider.insert(*cap, i).is_some() {
                return Err(CoeffectError::Duplicate {
                    capability: (*cap).to_owned(),
                });
            }
        }
    }
    let mut indegree = vec![0usize; fibers.len()];
    let mut consumers = vec![Vec::new(); fibers.len()];
    for (i, fiber) in fibers.iter().enumerate() {
        let required = fiber.requires().iter().map(|c| (c, true));
        for (cap, mandatory) in required.chain(fiber.optional().iter().map(|c| (c, false))) {
            match provider.get(cap) {
                Some(&p) if p != i => {
                    indegree[i] += 1;
                    consumers[p].push(i);
                }
                Some(_) => {}
                None if mandatory => {
                    return Err(CoeffectError::Missing {
                        consumer: fiber.name().to_owned(),
                        capability: (*cap).to_owned(),
                    });
                }
                None => {}
            }
        }
    }
    let mut ready: BTreeSet<(&str, usize)> = (0..fibers.len())
        .filter(|&i| indegree[i] == 0)
        .map(|i| (fibers[i].name(), i))
        .collect();
    let mut order = Vec::with_capacity(fibers.len());
    while let Some((_, i)) = ready.pop_first() {
        order.push(i);
        for &c in &consumers[i] {
            indegree[c] -= 1;
            if indegree[c] == 0 {
                ready.insert((fibers[c].name(), c));
            }
        }
    }
    if order.len() < fibers.len() {
        let mut stuck: Vec<String> = (0..fibers.len())
            .filter(|&i| indegree[i] > 0)
            .map(|i| fibers[i].name().to_owned())
            .collect();
        stuck.sort();
        return Err(CoeffectError::Cycle(stuck));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct F(
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    );

    impl Fiber for F {
        fn name(&self) -> &str {
            self.0
        }
        fn provides(&self) -> &[&'static str] {
            self.1
        }
        fn requires(&self) -> &[&'static str] {
            self.2
        }
        fn optional(&self) -> &[&'static str] {
            self.3
        }
    }

    fn names(fibers: &[F]) -> Result<Vec<&str>, CoeffectError> {
        Ok(order_fibers(fibers)?
            .into_iter()
            .map(|i| fibers[i].0)
            .collect())
    }

    #[test]
    fn order_is_input_independent_and_degrades_optional() {
        let a = || F("engine", &[], &["transport"], &["verifier"]);
        let b = || F("http", &["transport"], &[], &[]);
        let c = || F("cache", &[], &[], &[]);
        assert_eq!(
            names(&[a(), b(), c()]).unwrap(),
            ["cache", "http", "engine"]
        );
        assert_eq!(
            names(&[c(), a(), b()]).unwrap(),
            ["cache", "http", "engine"]
        );
    }

    #[test]
    fn rejects_missing_duplicate_and_cycle() {
        let missing = names(&[F("engine", &[], &["transport"], &[])]);
        assert!(matches!(missing, Err(CoeffectError::Missing { .. })));
        let dup = names(&[F("a", &["x"], &[], &[]), F("b", &["x"], &[], &[])]);
        assert!(matches!(dup, Err(CoeffectError::Duplicate { .. })));
        let cycle = names(&[F("b", &["y"], &["x"], &[]), F("a", &["x"], &[], &["y"])]);
        assert_eq!(
            cycle,
            Err(CoeffectError::Cycle(vec!["a".into(), "b".into()]))
        );
    }

    #[test]
    fn capabilities_inject_and_optional() {
        let mut caps = Capabilities::default();
        caps.provide(7u32).unwrap();
        assert!(matches!(
            caps.provide(8u32),
            Err(CoeffectError::Duplicate { .. })
        ));
        assert_eq!(*caps.inject::<u32>("t").unwrap(), 7);
        assert!(caps.optional::<String>().is_none());
        assert!(matches!(
            caps.inject::<String>("t"),
            Err(CoeffectError::Missing { .. })
        ));
    }
}
