//! Typed effects with canonical keys and fail-fast collision detection.
//!
//! An [`EffectPlan`] is the single artifact shared by dry-run planning and
//! real apply: producers insert effects, identical duplicates are absorbed,
//! and two producers emitting the same key with different content abort the
//! plan before anything touches the outside world.

use std::collections::BTreeMap;
use std::fmt;

/// Canonical identity of an effect. Totally ordered so plans are deterministic.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectKey {
    /// Effect family, e.g. `"file"`.
    pub kind: &'static str,
    /// Canonical id within the family, e.g. a normalized path.
    pub id: String,
}

impl EffectKey {
    /// Builds a key from a family and a canonical id.
    pub fn new(kind: &'static str, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
        }
    }
}

impl fmt::Display for EffectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// A typed, keyed unit of intended change.
pub trait Effect {
    /// Canonical key; equal keys must describe the same target.
    fn key(&self) -> EffectKey;

    /// Whether `other` (same key) describes identical content.
    fn same_content(&self, other: &Self) -> bool;

    /// Folds an identical duplicate into `self` (e.g. union of owners).
    fn absorb(&mut self, _duplicate: Self)
    where
        Self: Sized,
    {
    }
}

/// Two producers emitted the same key with different content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectCollision {
    /// The contested key.
    pub key: EffectKey,
    /// Producer that inserted the key first.
    pub first: String,
    /// Producer whose conflicting effect was rejected.
    pub second: String,
}

impl fmt::Display for EffectCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "effect collision on {}: {} and {} disagree",
            self.key, self.first, self.second
        )
    }
}

impl std::error::Error for EffectCollision {}

/// Deterministic, key-ordered set of effects with their first producer.
#[derive(Debug)]
pub struct EffectPlan<E> {
    entries: BTreeMap<EffectKey, (String, E)>,
}

impl<E> Default for EffectPlan<E> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<E: Effect> EffectPlan<E> {
    /// Inserts `effect` on behalf of `producer`, absorbing identical
    /// duplicates and failing fast on conflicting content.
    pub fn insert(&mut self, producer: &str, effect: E) -> Result<(), EffectCollision> {
        let key = effect.key();
        match self.entries.get_mut(&key) {
            None => {
                self.entries.insert(key, (producer.to_owned(), effect));
                Ok(())
            }
            Some((_, existing)) if existing.same_content(&effect) => {
                existing.absorb(effect);
                Ok(())
            }
            Some((first, _)) => Err(EffectCollision {
                key,
                first: first.clone(),
                second: producer.to_owned(),
            }),
        }
    }

    /// Looks up an effect by key.
    pub fn get(&self, key: &EffectKey) -> Option<&E> {
        self.entries.get(key).map(|(_, e)| e)
    }

    /// Number of distinct effects.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the plan is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Effects in canonical key order.
    pub fn iter(&self) -> impl Iterator<Item = &E> {
        self.entries.values().map(|(_, e)| e)
    }

    /// Consumes the plan, yielding effects in canonical key order.
    pub fn into_effects(self) -> Vec<E> {
        self.entries.into_values().map(|(_, e)| e).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Put {
        path: &'static str,
        body: &'static str,
        owners: Vec<&'static str>,
    }

    impl Effect for Put {
        fn key(&self) -> EffectKey {
            EffectKey::new("put", self.path)
        }
        fn same_content(&self, other: &Self) -> bool {
            self.body == other.body
        }
        fn absorb(&mut self, duplicate: Self) {
            self.owners.extend(duplicate.owners);
        }
    }

    fn put(path: &'static str, body: &'static str, owner: &'static str) -> Put {
        Put {
            path,
            body,
            owners: vec![owner],
        }
    }

    #[test]
    fn identical_duplicates_are_absorbed_in_key_order() {
        let mut plan = EffectPlan::default();
        plan.insert("b", put("/z", "1", "b")).unwrap();
        plan.insert("a", put("/a", "x", "a")).unwrap();
        plan.insert("c", put("/z", "1", "c")).unwrap();
        let effects = plan.into_effects();
        assert_eq!(effects.len(), 2);
        assert_eq!(effects[0].path, "/a");
        assert_eq!(effects[1].owners, ["b", "c"]);
    }

    #[test]
    fn conflicting_content_fails_fast() {
        let mut plan = EffectPlan::default();
        plan.insert("first", put("/z", "1", "first")).unwrap();
        let err = plan.insert("second", put("/z", "2", "second")).unwrap_err();
        assert_eq!(err.key, EffectKey::new("put", "/z"));
        assert_eq!(
            (err.first.as_str(), err.second.as_str()),
            ("first", "second")
        );
        assert_eq!(plan.get(&err.key).unwrap().body, "1");
    }
}
