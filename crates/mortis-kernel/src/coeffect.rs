//! Reactive coeffects: one typed capability context. Fibers declare which
//! capabilities they provide, require and optionally use; [`weave`] runs
//! them in a deterministic, input-order-independent order against the
//! context, rejecting missing providers, duplicates and cycles up front.

use std::any::{Any, TypeId, type_name};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// Identity of a capability: its Rust type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapId {
    id: TypeId,
    name: &'static str,
}

impl CapId {
    /// The capability carried by values of type `T`.
    pub fn of<T: Any>() -> Self {
        Self {
            id: TypeId::of::<T>(),
            name: type_name::<T>(),
        }
    }
}

/// Capability resolution failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoeffectError {
    /// A required capability has no provider.
    Missing {
        /// Fiber (or caller) that required it.
        consumer: String,
        /// The missing capability.
        capability: &'static str,
    },
    /// Two providers claim the same capability.
    Duplicate {
        /// The contested capability.
        capability: &'static str,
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
        let cap = CapId::of::<T>();
        if self.has(cap) {
            return Err(CoeffectError::Duplicate {
                capability: cap.name,
            });
        }
        self.map.insert(cap.id, (cap.name, Box::new(value)));
        Ok(())
    }

    /// Borrows a required capability.
    pub fn inject<T: Any + Send + Sync>(&self, consumer: &str) -> Result<&T, CoeffectError> {
        self.optional::<T>().ok_or_else(|| CoeffectError::Missing {
            consumer: consumer.to_owned(),
            capability: type_name::<T>(),
        })
    }

    /// Borrows a capability if present.
    pub fn optional<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|(_, v)| v.downcast_ref())
    }

    fn has(&self, cap: CapId) -> bool {
        self.map.contains_key(&cap.id)
    }
}

/// A wiring step that may provide capabilities from the ones it consumes.
/// A fiber may skip providing a declared capability (degradation); consumers
/// must then have declared it `optional`.
pub trait Fiber {
    /// Error type of [`Fiber::run`].
    type Error;
    /// Stable name used for deterministic ordering and diagnostics.
    fn name(&self) -> &str;
    /// Capabilities this fiber may provide.
    fn provides(&self) -> Vec<CapId> {
        Vec::new()
    }
    /// Capabilities that must exist before this fiber runs.
    fn requires(&self) -> Vec<CapId> {
        Vec::new()
    }
    /// Capabilities used when present; ordering only, never an error.
    fn optional(&self) -> Vec<CapId> {
        Vec::new()
    }
    /// Reads and extends the context.
    fn run(&self, caps: &mut Capabilities) -> Result<(), Self::Error>;
}

/// Orders fibers providers-first (ties by name) and runs them on `caps`.
/// Capabilities already in `caps` satisfy requirements without a provider.
pub fn weave<E: From<CoeffectError>>(
    caps: &mut Capabilities,
    fibers: &[&dyn Fiber<Error = E>],
) -> Result<(), E> {
    for i in order(caps, fibers)? {
        let fiber = fibers[i];
        for cap in fiber.requires() {
            if !caps.has(cap) {
                return Err(CoeffectError::Missing {
                    consumer: fiber.name().to_owned(),
                    capability: cap.name,
                }
                .into());
            }
        }
        fiber.run(caps)?;
    }
    Ok(())
}

fn order<E>(
    caps: &Capabilities,
    fibers: &[&dyn Fiber<Error = E>],
) -> Result<Vec<usize>, CoeffectError> {
    let mut provider = HashMap::new();
    for (i, fiber) in fibers.iter().enumerate() {
        for cap in fiber.provides() {
            if caps.has(cap) || provider.insert(cap.id, i).is_some() {
                return Err(CoeffectError::Duplicate {
                    capability: cap.name,
                });
            }
        }
    }
    let mut indegree = vec![0usize; fibers.len()];
    let mut consumers = vec![BTreeSet::new(); fibers.len()];
    for (i, fiber) in fibers.iter().enumerate() {
        let required = fiber.requires().into_iter().map(|c| (c, true));
        for (cap, mandatory) in required.chain(fiber.optional().into_iter().map(|c| (c, false))) {
            match provider.get(&cap.id) {
                Some(&p) if p != i => {
                    if consumers[p].insert(i) {
                        indegree[i] += 1;
                    }
                }
                Some(_) if mandatory && !caps.has(cap) => {
                    if consumers[i].insert(i) {
                        indegree[i] += 1;
                    }
                }
                Some(_) => {}
                None if mandatory && !caps.has(cap) => {
                    return Err(CoeffectError::Missing {
                        consumer: fiber.name().to_owned(),
                        capability: cap.name,
                    });
                }
                None => {}
            }
        }
    }
    let mut ready: BTreeMap<(&str, usize), usize> = (0..fibers.len())
        .filter(|&i| indegree[i] == 0)
        .map(|i| ((fibers[i].name(), i), i))
        .collect();
    let mut sorted = Vec::with_capacity(fibers.len());
    while let Some((_, i)) = ready.pop_first() {
        sorted.push(i);
        for &c in &consumers[i] {
            indegree[c] -= 1;
            if indegree[c] == 0 {
                ready.insert((fibers[c].name(), c), c);
            }
        }
    }
    if sorted.len() < fibers.len() {
        let mut stuck: Vec<String> = cyclic_nodes(&consumers)
            .into_iter()
            .map(|i| fibers[i].name().to_owned())
            .collect();
        stuck.sort();
        return Err(CoeffectError::Cycle(stuck));
    }
    Ok(sorted)
}

/// Returns indices of all fibers participating in a true cycle: any strongly
/// connected component of size > 1, or any node with a direct self-loop.
fn cyclic_nodes(consumers: &[BTreeSet<usize>]) -> Vec<usize> {
    let n = consumers.len();
    let mut index = vec![None; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack = Vec::new();
    let mut next_index = 0usize;
    let mut cyclic = Vec::new();
    let mut frames: Vec<(usize, usize, Vec<usize>)> = Vec::new();

    for start in 0..n {
        if index[start].is_some() {
            continue;
        }
        index[start] = Some(next_index);
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        frames.push((start, 0, consumers[start].iter().copied().collect()));

        while let Some((v, pos, neighbors)) = frames.last_mut() {
            let v = *v;
            if *pos < neighbors.len() {
                let w = neighbors[*pos];
                *pos += 1;
                if index[w].is_none() {
                    index[w] = Some(next_index);
                    lowlink[w] = next_index;
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    frames.push((w, 0, consumers[w].iter().copied().collect()));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(index[w].unwrap());
                }
            } else {
                frames.pop();
                if let Some((parent, _, _)) = frames.last() {
                    lowlink[*parent] = lowlink[*parent].min(lowlink[v]);
                }
                if lowlink[v] == index[v].unwrap() {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    if comp.len() > 1 || consumers[v].contains(&v) {
                        cyclic.extend(comp);
                    }
                }
            }
        }
    }
    cyclic
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Transport;
    struct Verifier;
    struct Engine;

    /// Test fiber: logs its run; `http`/`engine` provide, `keyring` degrades.
    struct F {
        name: &'static str,
        provides: Vec<CapId>,
        requires: Vec<CapId>,
        optional: Vec<CapId>,
        log: &'static Mutex<Vec<&'static str>>,
    }

    impl Fiber for F {
        type Error = CoeffectError;
        fn name(&self) -> &str {
            self.name
        }
        fn provides(&self) -> Vec<CapId> {
            self.provides.clone()
        }
        fn requires(&self) -> Vec<CapId> {
            self.requires.clone()
        }
        fn optional(&self) -> Vec<CapId> {
            self.optional.clone()
        }
        fn run(&self, caps: &mut Capabilities) -> Result<(), CoeffectError> {
            self.log.lock().unwrap().push(self.name);
            match self.name {
                "http" => caps.provide(Transport),
                "engine" => caps.provide(Engine),
                _ => Ok(()), // "keyring" degrades: provides nothing
            }
        }
    }

    fn fiber(
        name: &'static str,
        log: &'static Mutex<Vec<&'static str>>,
        caps: [Vec<CapId>; 3],
    ) -> F {
        let [provides, requires, optional] = caps;
        F {
            name,
            provides,
            requires,
            optional,
            log,
        }
    }

    #[test]
    fn weave_is_input_order_independent_and_degrades_optional() {
        static LOG: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        let t = CapId::of::<Transport>;
        let v = CapId::of::<Verifier>;
        let engine = fiber(
            "engine",
            &LOG,
            [vec![CapId::of::<Engine>()], vec![t()], vec![v()]],
        );
        let http = fiber("http", &LOG, [vec![t()], vec![], vec![]]);
        let keyring = fiber("keyring", &LOG, [vec![v()], vec![], vec![]]);
        for fibers in [[&engine, &http, &keyring], [&keyring, &engine, &http]] {
            LOG.lock().unwrap().clear();
            let mut caps = Capabilities::default();
            let dyns: Vec<&dyn Fiber<Error = CoeffectError>> =
                fibers.iter().map(|f| *f as &dyn Fiber<Error = _>).collect();
            weave(&mut caps, &dyns).unwrap();
            assert_eq!(*LOG.lock().unwrap(), ["http", "keyring", "engine"]);
            assert!(caps.optional::<Engine>().is_some() && caps.optional::<Verifier>().is_none());
        }
    }

    #[test]
    fn weave_rejects_missing_duplicate_and_cycle() {
        static LOG: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        let (t, v) = (CapId::of::<Transport>, CapId::of::<Verifier>);
        let run = |fibers: &[&F], caps: &mut Capabilities| {
            let dyns: Vec<&dyn Fiber<Error = CoeffectError>> =
                fibers.iter().map(|f| *f as &dyn Fiber<Error = _>).collect();
            weave(caps, &dyns)
        };
        let engine = fiber("engine", &LOG, [vec![], vec![t()], vec![]]);
        let missing = run(&[&engine], &mut Capabilities::default());
        assert!(matches!(missing, Err(CoeffectError::Missing { .. })));
        let mut preset = Capabilities::default();
        preset.provide(Transport).unwrap();
        assert_eq!(run(&[&engine], &mut preset), Ok(()));
        let http = fiber("http", &LOG, [vec![t()], vec![], vec![]]);
        let dup = run(&[&http], &mut preset);
        assert!(matches!(dup, Err(CoeffectError::Duplicate { .. })));
        let a = fiber("a", &LOG, [vec![t()], vec![], vec![v()]]);
        let b = fiber("b", &LOG, [vec![v()], vec![t()], vec![]]);
        let cycle = run(&[&b, &a], &mut Capabilities::default());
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

    #[test]
    fn weave_rejects_self_requiring_fiber_before_running_any_fiber() {
        static LOG: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        LOG.lock().unwrap().clear();
        struct SideEffect;
        struct SelfCap;
        struct Downstream;

        let side = fiber(
            "a_side_effect",
            &LOG,
            [vec![CapId::of::<SideEffect>()], vec![], vec![]],
        );
        let self_req = fiber(
            "self_req",
            &LOG,
            [
                vec![CapId::of::<SelfCap>()],
                vec![CapId::of::<SelfCap>()],
                vec![],
            ],
        );
        let downstream = fiber(
            "downstream",
            &LOG,
            [
                vec![CapId::of::<Downstream>()],
                vec![CapId::of::<SelfCap>()],
                vec![],
            ],
        );
        let dyns: Vec<&dyn Fiber<Error = CoeffectError>> = vec![&side, &self_req, &downstream];
        let mut caps = Capabilities::default();
        let err = weave(&mut caps, &dyns).unwrap_err();
        assert_eq!(err, CoeffectError::Cycle(vec!["self_req".into()]));
        assert!(
            LOG.lock().unwrap().is_empty(),
            "no side-effecting fiber may run before upfront cycle rejection"
        );
    }

    #[test]
    fn weave_allows_optional_self_capability() {
        static LOG: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        LOG.lock().unwrap().clear();
        let t = CapId::of::<Transport>();
        let http = fiber("http", &LOG, [vec![t], vec![], vec![t]]);
        let dyns: Vec<&dyn Fiber<Error = CoeffectError>> = vec![&http];
        let mut caps = Capabilities::default();
        weave(&mut caps, &dyns).unwrap();
        assert_eq!(*LOG.lock().unwrap(), ["http"]);
        assert!(caps.optional::<Transport>().is_some());
    }

    #[test]
    fn cycle_error_reports_only_true_cyclic_scc_members() {
        static LOG: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        LOG.lock().unwrap().clear();
        struct U;
        struct A;
        struct B;
        struct Bridge;
        struct C;
        struct D;
        struct Leaf;

        let u = fiber("u_root", &LOG, [vec![CapId::of::<U>()], vec![], vec![]]);
        let a = fiber(
            "cyc1_a",
            &LOG,
            [
                vec![CapId::of::<A>()],
                vec![CapId::of::<U>(), CapId::of::<B>()],
                vec![],
            ],
        );
        let b = fiber(
            "cyc1_b",
            &LOG,
            [vec![CapId::of::<B>()], vec![CapId::of::<A>()], vec![]],
        );
        let bridge = fiber(
            "bridge_noncyclic",
            &LOG,
            [vec![CapId::of::<Bridge>()], vec![CapId::of::<B>()], vec![]],
        );
        let c = fiber(
            "cyc2_c",
            &LOG,
            [
                vec![CapId::of::<C>()],
                vec![CapId::of::<Bridge>(), CapId::of::<D>()],
                vec![],
            ],
        );
        let d = fiber(
            "cyc2_d",
            &LOG,
            [vec![CapId::of::<D>()], vec![CapId::of::<C>()], vec![]],
        );
        let leaf = fiber(
            "leaf_noncyclic",
            &LOG,
            [vec![CapId::of::<Leaf>()], vec![CapId::of::<D>()], vec![]],
        );

        let dyns: Vec<&dyn Fiber<Error = CoeffectError>> = vec![&u, &a, &b, &bridge, &c, &d, &leaf];
        let mut caps = Capabilities::default();
        let err = weave(&mut caps, &dyns).unwrap_err();
        assert_eq!(
            err,
            CoeffectError::Cycle(vec![
                "cyc1_a".into(),
                "cyc1_b".into(),
                "cyc2_c".into(),
                "cyc2_d".into(),
            ])
        );
        assert!(LOG.lock().unwrap().is_empty());
    }
}
